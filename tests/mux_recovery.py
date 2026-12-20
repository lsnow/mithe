"""Mux recovery: use test-mux-transport for drain and trojan for outage."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
from queue import Queue
import select
import signal
import socket
import ssl
import tempfile
import time
from unittest.mock import patch

import mux_client as fixture
from loopback import (HOST, certificate, fd_count, listener, proxy, receive, roundtrip,
                      run_case, tunnel, wait_stats)
from mux_delay import delayed
from mux_client import OPEN, OK, DATA, FIN, RESET, UPDATE, TARGET, accept, client, read, reply, request
from mux_transport import ALPN, DIGEST, eof, frame, proxy as fixture_proxy, quiet, settings, wait_log, wait_mux


def goaway(last):
    return frame(10, 0, last.to_bytes(4, 'big'))


def confirm(peer, local, sid=1):
    assert read(peer) == (OPEN, sid, TARGET)
    peer.sendall(frame(OK, sid))
    reply(local)


def check_boundary():
    with client() as (port, srv), request(port) as a, accept(srv) as old:
        confirm(old, a)
        with request(port, early=b'never replay') as b:
            assert read(old) == (OPEN, 2, TARGET)
            old.sendall(goaway(1))
            reply(b, 1)
        with request(port) as c, accept(srv) as new:
            confirm(new, c)
            quiet(new)
            old.sendall(goaway(1) + frame(DATA, 1, b'old'))
            assert receive(a, 3) == b'old'
            old.sendall(goaway(2))  # An increase cannot reopen refused IDs.
            eof(a)
            eof(old)
            new.sendall(frame(DATA, 1, b'new'))
            assert receive(c, 3) == b'new'
            new.sendall(goaway(0))
            eof(c)
            eof(new)
    with client() as (port, srv), request(port) as a, accept(srv) as peer:
        confirm(peer, a)
        peer.sendall(goaway(1))
        a.shutdown(socket.SHUT_WR)
        assert read(peer) == (FIN, 1, b'')
        peer.sendall(frame(DATA, 1, b'final') + frame(FIN, 1))
        # unwrap requires an actual TLS close_notify, not just a TCP EOF.
        peer.unwrap().close()
        assert receive(a, 5) == b'final'
        eof(a)


def check_elastic_floor():
    # No eager dial. Three pending slots satisfy a custom floor; further
    # arrivals during authentication must not create a fourth transport.
    with listener() as srv, tempfile.TemporaryFile() as log, \
            fixture_proxy(work, 'client', fixture.tls, srv.getsockname()[1], stderr=log,
                  mux=dict(min_connections=3, max_connections=4, max_streams=4,
                           keepalive_interval=0)) as (port, proc):
        wait_stats(proc, log, dial_started=0)
        with request(port) as a, request(port) as b, request(port) as c:
            wait_stats(proc, log, active=3, dial_started=3)
            check_floor_peers(srv, proc, log, (a, b, c))


def check_floor_peers(srv, proc, log, locals_):
    with accept(srv) as one, accept(srv) as two, accept(srv) as three:
        for peer in (one, two, three):
            assert read(peer) == (OPEN, 1, TARGET)
            peer.sendall(frame(OK, 1))
        for local in locals_:
            reply(local)
        wait_stats(proc, log, dial_started=3, tls_ok=3)
        one.sendall(goaway(1))
        with accept(srv) as replacement:
            quiet(replacement)
            wait_stats(proc, log, dial_started=4, tls_ok=4)
            # Draining stream stays on its original transport, without replay.
            one.sendall(frame(DATA, 1, b'old'))
            ready = select.select(locals_, [], [], 3)[0]
            assert len(ready) == 1 and receive(ready[0], 3) == b'old'


def check_final_queue():
    # Hold the SOCKS receiver until the final FIN is queued behind DATA.
    # close_notify must not throw away the bytes still waiting for EPOLLOUT.
    window = 1 << 20
    with listener() as srv, tempfile.TemporaryFile() as log, socket.socket() as local, \
            patch.dict(os.environ, TEST_MUX_SMALL_SOCKET='1'), \
            fixture_proxy(work, 'client', fixture.tls, srv.getsockname()[1], stderr=log,
                  mux=dict(limits, stream_window=window)) as (port, proc):
        local.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        local.settimeout(6)
        local.connect((HOST, port))
        local.sendall(b'\x05\x01\x00\x05\x01\x00' + TARGET)
        assert receive(local, 2) == b'\x05\x00'
        with accept(srv, window=window) as peer:
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            confirm(peer, local)
            local.shutdown(socket.SHUT_WR)
            assert read(peer) == (FIN, 1, b'')
            wait_log(log, b'bounded SOCKS send buffer')
            peer.sendall(goaway(1))
            # More than both TCP buffers combined, less than one credit window.
            data = os.urandom(window // 2)
            for pos in range(0, len(data), 8192):
                peer.sendall(frame(DATA, 1, data[pos:pos + 8192]))
            # FIN itself triggers one more local flush. Account for any
            # resulting grants before switching from frames to TLS shutdown.
            peer.sendall(frame(FIN, 1) + frame(8, 0, bytes(8)))
            while True:
                head = receive(peer, 8)
                if head[1] == 9:
                    assert receive(peer, 8) == bytes(8)
                    break
                assert head[1] == UPDATE
                receive(peer, 4)
            while peer.pending() or select.select([peer], [], [], .08)[0]:
                assert read(peer)[0] == UPDATE
            peer.setblocking(False)
            try:
                peer.unwrap()
                raise AssertionError('TLS retired before the last local queue drained')
            except ssl.SSLWantReadError:
                assert not select.select([peer], [], [], .08)[0]
            peer.settimeout(5)
            wait_stats(proc, log, active=1)
            assert receive(local, len(data)) == data
            eof(local)
            peer.unwrap().close()
            wait_stats(proc, log, active=0)


def check_recovery():
    with listener() as srv, tempfile.TemporaryFile() as log:
        address = srv.getsockname()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with fixture_proxy(work, 'client', fixture.tls, address[1], stderr=log, mux=limits) as (port, proc):
            wait_stats(proc, log, active=0)
            baseline = fd_count(proc)
            with request(port, early=b'once') as a, accept(srv) as peer:
                confirm(peer, a)
                assert read(peer) == (DATA, 1, b'once')
                srv.close()
                start = time.monotonic()
                peer.close()
                eof(a)
            for _ in range(5):
                with request(port) as busy:
                    reply(busy, 1)
            wait_stats(proc, log, dial_started=1, active=0)
            wait_stats(proc, log, dial_started=2, dial_active=0, connect_failed=1)
            assert time.monotonic() - start >= .95
            with socket.socket() as recovered:
                recovered.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                recovered.bind(address)
                recovered.listen()
                recovered.settimeout(5)
                with accept(recovered) as fresh:
                    assert time.monotonic() - start >= 2.95
                    quiet(fresh)  # No OPEN or DATA replay after reconnect.
                    with request(port) as b:
                        confirm(fresh, b)
                        fresh.sendall(frame(DATA, 1, b'ok'))
                        assert receive(b, 2) == b'ok'
                        start = time.monotonic()
                        fresh.close()
                        eof(b)
                with accept(recovered) as again:
                    assert .95 <= time.monotonic() - start < 1.95  # Success reset the backoff.
                    quiet(again)
                    again.sendall(goaway(0))
                    eof(again)
                wait_stats(proc, log, active=0, dial_started=4, dial_active=0)
                assert fd_count(proc) == baseline
                assert not select.select([recovered], [], [], 1.3)[0]


def check_rejected_replacement():
    with client() as (port, srv), request(port) as local, accept(srv) as peer:
        confirm(peer, local)
        peer.close()
        eof(local)
        with srv.accept()[0] as raw:
            raw.settimeout(4)
            with fixture.server.wrap_socket(raw, server_side=True) as retry:
                retry.sendall(settings(version=2))
                eof(retry)
        # Incompatible application negotiation must stop automatic recovery.
        assert not select.select([srv], [], [], 2.5)[0]


def check_reload():
    with listener() as srv, tempfile.TemporaryFile() as log, \
            fixture_proxy(work, 'client', fixture.tls, srv.getsockname()[1], stderr=log, mux=limits) as (port, proc), \
            request(port) as a, accept(srv) as old:
        confirm(old, a)
        path = work / 'client.json'
        original = path.read_bytes()
        path.write_bytes(b'{')
        proc.send_signal(signal.SIGHUP)
        wait_stats(proc, log, reload_failed=1, reloads=0)
        quiet(old)
        path.write_bytes(original)
        proc.send_signal(signal.SIGHUP)
        assert receive(old, 12) == goaway(0)
        wait_stats(proc, log, reloads=1)
        with request(port) as b, accept(srv) as fresh:
            confirm(fresh, b)
            a.sendall(b'old')
            assert read(old) == (DATA, 1, b'old')
            old.sendall(frame(FIN, 1))
            eof(a)
            a.shutdown(socket.SHUT_WR)
            assert read(old) == (FIN, 1, b'')
            old.unwrap().close()
            fresh.sendall(frame(DATA, 1, b'new'))
            assert receive(b, 3) == b'new'
            fresh.sendall(frame(RESET, 1))
            eof(b)
            wait_stats(proc, log, active=0, dial_started=2)
    # Reload must also cancel unauthenticated dials, not transfer reservations.
    with listener() as srv, tempfile.TemporaryFile() as log, \
            fixture_proxy(work, 'client', fixture.tls, srv.getsockname()[1], stderr=log, mux=limits) as (port, proc), \
            request(port) as a, srv.accept()[0] as raw:
        proc.send_signal(signal.SIGHUP)
        reply(a, 1)
        wait_stats(proc, log, reloads=1, dial_active=0)
        with request(port) as b, accept(srv) as fresh:
            confirm(fresh, b)
            fresh.sendall(frame(RESET, 1))
            eof(b)


def check_shutdown():
    for force in (False, True):
        with listener() as srv, fixture_proxy(work, 'client', fixture.tls, srv.getsockname()[1],
                mux=limits, shutdown_timeout=1 if force else 4) as (port, proc), \
                request(port) as a, accept(srv) as peer:
            confirm(peer, a)
            start = time.monotonic()
            proc.terminate()
            assert receive(peer, 12) == goaway(0)
            assert proc.poll() is None
            if not force:
                peer.sendall(frame(DATA, 1, b'last') + frame(FIN, 1))
                assert receive(a, 4) == b'last'
                eof(a)
                a.sendall(b'tail')
                a.shutdown(socket.SHUT_WR)
                assert read(peer) == (DATA, 1, b'tail')
                assert read(peer) == (FIN, 1, b'')
                peer.unwrap().close()
            assert proc.wait(timeout=3) == 0
            if force:
                assert .95 <= time.monotonic() - start < 3
                eof(a)
    with fixture_proxy(work, 'server', server_tls, shutdown_timeout=4) as (upstream, sp), \
            fixture_proxy(work, 'client', fixture.tls, upstream, mux=limits) as (port, _), listener() as target, \
            tunnel(port, target) as (a, b):
        sp.terminate()
        b.sendall(b'response')
        b.shutdown(socket.SHUT_WR)
        assert receive(a, 8) == b'response'
        eof(a)
        a.sendall(b'final')
        a.shutdown(socket.SHUT_WR)
        assert receive(b, 5) == b'final'
        eof(b)
        assert sp.wait(timeout=3) == 0


def check_exhaustion():
    tls = ssl.create_default_context(cafile=cert)
    tls.set_alpn_protocols([ALPN])
    with fixture_proxy(work, 'server', server_tls) as (port, _), listener() as target, \
            socket.create_connection((HOST, port), timeout=4) as raw, \
            tls.wrap_socket(raw, server_hostname='localhost') as peer:
        assert receive(peer, 11) == settings()
        peer.sendall(settings() + DIGEST)
        assert receive(peer, 11) == settings()
        last = 0xffffffff
        addr = b'\x01' + socket.inet_aton(HOST) + target.getsockname()[1].to_bytes(2, 'big')
        peer.sendall(frame(OPEN, last, addr))
        assert receive(peer, 12) == goaway(last)
        assert read(peer) == (OK, last, b'')
        with target.accept()[0] as dest:
            dest.settimeout(4)
            peer.sendall(frame(DATA, last, b'last') + frame(FIN, last))
            assert receive(dest, 4) == b'last'
            eof(dest)
            dest.shutdown(socket.SHUT_WR)
            assert read(peer) == (FIN, last, b'')
            peer.unwrap().close()


def main(tmp):
    global work, cert, server_tls, limits
    work = Path(tmp)
    cert, key = fixture.setup(tmp)
    server_tls = dict(cert=cert, key=key, alpn=['http/1.1'])
    limits = dict(connections=1, keepalive_interval=0)
    check_boundary()
    check_elastic_floor()
    check_final_queue()
    check_recovery()
    check_rejected_replacement()
    check_reload()
    check_shutdown()
    check_exhaustion()
    print('Mux recovery: GOAWAY, 1s/2s backoff, no replay, reload, shutdown and ID exhaustion OK')


def check_drain():
    with tempfile.TemporaryDirectory() as tmp:
        main(tmp)


def recovered(path, count, streams, opened):
    wait_mux(path, count, streams, opened, timeout=6)


def check_cuts(work, cert, key):
    cuts = Queue()
    path = work / 'cuts.sock'
    limits = dict(enabled=True, idle_timeout=0)
    with listener() as target, tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, \
            proxy(work, 'server', dict(cert=cert, key=key), mux=limits, stderr=sl) as (server, sp), \
            delayed(server, 0, cuts.put) as upstream, \
            proxy(work, 'client', dict(cert=cert, sni='localhost'), upstream, stderr=cl,
                  control_socket=str(path), mux=dict(limits, max_connections=2)) as (port, cp):
        with ExitStack() as stack:
            pairs = [stack.enter_context(tunnel(port, target))]
            recovered(path, 2, 1, 1)
            pairs.append(stack.enter_context(tunnel(port, target)))
            recovered(path, 2, 2, 2)
            for i in range(3):
                for pair in pairs:
                    roundtrip(pair, os.urandom(4097))
                cut = cuts.get(timeout=2)
                started = time.monotonic()
                cut()
                ready = select.select([a for a, _ in pairs], [], [], 4)[0]
                assert len(ready) == 1, ready
                lost = next(pair for pair in pairs if pair[0] == ready[0])
                pairs.remove(lost)
                for sock in lost:
                    eof(sock)
                # The unaffected path must keep making progress during repair.
                roundtrip(pairs[0], b'survivor')
                recovered(path, 2, 1, i + 2)
                assert time.monotonic() - started >= .95
                wait_stats(cp, cl, tls_ok=i + 3, dial_started=i + 3, active=1)
                wait_stats(sp, sl, active=2, dial_started=i + 2, fallbacks=0)
                assert not select.select([target], [], [], .1)[0], 'replayed OPEN'
                pairs.append(stack.enter_context(tunnel(port, target)))
                recovered(path, 2, 2, i + 3)
                roundtrip(pairs[-1], b'new stream')
                counts = (fd_count(cp), fd_count(sp))
                if i == 0:
                    baseline = counts
                assert counts == baseline, (baseline, counts)
        recovered(path, 2, 0, 5)
        wait_stats(sp, sl, active=2, dial_started=5, fallbacks=0)


def check_silence(work, cert, key):
    path = work / 'silent.sock'
    limits = dict(enabled=True, idle_timeout=0, keepalive_interval=0)
    with listener() as target, tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, \
            proxy(work, 'server', dict(cert=cert, key=key), stderr=sl, mux=limits) as (server, sp), \
            proxy(work, 'client', dict(cert=cert, sni='localhost'), server, stderr=cl,
                  control_socket=str(path), mux=dict(limits, connections=1, keepalive_interval=1)) as (port, cp):
        with tunnel(port, target) as slow, tunnel(port, target) as sibling:
            # Force a real blocked receiver while another stream shares the TLS socket.
            source, dest = slow
            source.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            dest.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            source.settimeout(15)
            dest.settimeout(15)
            payload = os.urandom(8 * 1024 * 1024 + 37)
            with ThreadPoolExecutor(1) as pool:
                writer = pool.submit(source.sendall, payload)
                assert select.select([dest], [], [], 4)[0]
                for _ in range(16):
                    roundtrip(sibling, os.urandom(2049))
                assert not writer.done()
                assert receive(dest, len(payload)) == payload
                writer.result()
            # Pause only the server spawned by this test. An unresponsive TCP
            # peer need not produce a FIN or reset before the PONG deadline.
            sp.send_signal(signal.SIGSTOP)
            try:
                eof(source)
                eof(sibling[0])
                recovered(path, 0, 0, 2)
            finally:
                sp.send_signal(signal.SIGCONT)
            eof(dest)
            eof(sibling[1])
        recovered(path, 1, 0, 2)
        wait_stats(cp, cl, active=0, tls_ok=2, dial_started=2)
        wait_stats(sp, sl, active=1, dial_started=2, fallbacks=0)
        with tunnel(port, target) as new:
            roundtrip(new, b'after heartbeat timeout')
        recovered(path, 1, 0, 3)


def check_outage():
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        cert, key = certificate(work)
        check_cuts(work, cert, key)
        check_silence(work, cert, key)
    print('Mux outages: selective disconnects, no replay, backpressure and heartbeat recovery OK')


if __name__ == '__main__':
    run_case(drain=check_drain, outage=check_outage)
