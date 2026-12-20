"""Real mux peers and scripted authenticated streams, all on loopback."""
from contextlib import contextmanager, ExitStack
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import tempfile
import time
from unittest.mock import patch

from control import call
from loopback import (HOST, certificate, check_half_close, endpoint, fd_count, proxy,
                      receive, tunnel, udp_roundtrip, wait_stats)
from mux_client import OPEN, OK, ERROR, DATA, FIN, RESET, frame, read, reply, request
from mux_transport import ALPN, DIGEST, eof, listener, settings


@contextmanager
def server(**options):
    with tempfile.TemporaryFile() as log, proxy(work, 'server', server_tls, stderr=log, **options) as (port, proc):
        wait_stats(proc, log, active=0)
        baseline = fd_count(proc)
        yield port, proc, log
        wait_stats(proc, log, active=0, dial_active=0, dns_waiters=0, fallbacks=0)
        deadline = time.monotonic() + 3
        while fd_count(proc) != baseline:
            assert time.monotonic() < deadline, (baseline, fd_count(proc))
            time.sleep(.02)


@contextmanager
def transport(port, limit=8):
    tls = ssl.create_default_context(cafile=cert)
    tls.set_alpn_protocols([ALPN])
    with socket.create_connection((HOST, port), timeout=4) as raw, \
            tls.wrap_socket(raw, server_hostname='localhost') as peer:
        assert peer.selected_alpn_protocol() == ALPN
        assert receive(peer, 11) == settings()
        policy = settings(streams=limit)
        peer.sendall(policy + DIGEST)
        assert receive(peer, 11) == policy
        yield peer


def opening(sid, target, host=HOST):
    return frame(OPEN, sid, endpoint(host, target.getsockname()[1]))


def accept(target, peer, sid):
    assert read(peer) == (OK, sid, b'')
    conn = target.accept()[0]
    conn.settimeout(4)
    return conn


def check_authentication():
    with server() as (port, proc, log), listener() as target:
        tls = ssl.create_default_context(cafile=cert)
        tls.set_alpn_protocols([ALPN])
        with socket.create_connection((HOST, port), timeout=4) as raw, \
                tls.wrap_socket(raw, server_hostname='localhost') as peer:
            assert receive(peer, 11) == settings()
            peer.sendall(settings() + b'0' * 56 + opening(1, target))
            eof(peer)
        with transport(port) as peer:
            peer.sendall(frame(OPEN, 1, endpoint(HOST, 0)))
            eof(peer)
        wait_stats(proc, log, active=0, dial_started=0, fallbacks=0)
        assert not select.select([target], [], [], .05)[0]


def check_targets():
    with server() as (port, proc, log), listener() as target, transport(port) as peer, socket.socket() as refused:
        refused.bind((HOST, 0))
        peer.sendall(opening(1, target))
        with accept(target, peer, 1) as live:
            peer.sendall(opening(2, refused))
            assert read(peer) == (ERROR, 2, b'\x01')
            for sid in (3, 4):  # Async negative answer, then synchronous cache hit.
                peer.sendall(opening(sid, target, 'missing.test'))
                assert read(peer) == (ERROR, sid, b'\x04')
            wait_stats(proc, log, dns_queries=1, dns_negative_hits=1, dial_active=0)
            peer.sendall(opening(5, target, 'retry.test'))
            with accept(target, peer, 5) as other:
                peer.sendall(frame(DATA, 5, b'other') + frame(DATA, 1, b'alive'))
                assert receive(other, 5) == b'other' and receive(live, 5) == b'alive'
                peer.sendall(frame(RESET, 5))
                eof(other)
            live.sendall(b'reply')
            live.shutdown(socket.SHUT_WR)
            assert read(peer) == (DATA, 1, b'reply')
            assert read(peer) == (FIN, 1, b'')
            peer.sendall(frame(DATA, 1, b'after') + frame(FIN, 1))
            assert receive(live, 5) == b'after'
            eof(live)
        with socket.socket(socket.AF_INET6) as v6:
            v6.bind(('::1', 0))
            v6.listen()
            v6.settimeout(4)
            peer.sendall(opening(6, v6, '::1'))
            with accept(v6, peer, 6) as dest:
                dest.sendall(b'v6')
                assert read(peer) == (DATA, 6, b'v6')
                peer.sendall(frame(RESET, 6))
                eof(dest)
        wait_stats(proc, log, connect_retries=1, connect_ipv6=1, dial_active=0)


def check_collisions():
    # All four IDs occupy one bucket. Remove middle, head and tail entries
    # and interleave late frames with live traffic on the same transport.
    with server() as (port, _, _), listener() as target, transport(port, 4) as peer, ExitStack() as stack:
        sockets = {}
        for sid in (1, 5, 9, 13):
            peer.sendall(opening(sid, target))
            sockets[sid] = stack.enter_context(accept(target, peer, sid))
        for retired in (5, 13, 1):
            peer.sendall(frame(RESET, retired) + frame(DATA, retired, b'late'))
            eof(sockets.pop(retired))
            for sid, sock in sockets.items():
                token = bytes([retired, sid])
                peer.sendall(frame(DATA, sid, token))
                assert receive(sock, len(token)) == token
                sock.sendall(token)
                assert read(peer) == (DATA, sid, token)
        peer.sendall(frame(RESET, 9))
        eof(sockets[9])


def check_dns_cancel():
    gate = work / 'gate'
    with patch.dict(os.environ, TEST_DNS_GATE=str(gate)), server() as (port, proc, log), \
            listener() as target, transport(port) as peer:
        peer.sendall(opening(1, target, 'shared.test') + opening(2, target, 'shared.test'))
        try:
            wait_stats(proc, log, dns_waiters=2, dns_queries=1, dns_merged=1)
            assert not select.select([peer, target], [], [], .05)[0]
            peer.sendall(frame(RESET, 1))
            wait_stats(proc, log, dns_waiters=1, dial_active=1)
        finally:
            gate.touch()
        with accept(target, peer, 2) as dest:
            assert not select.select([target], [], [], .05)[0]
            peer.sendall(frame(DATA, 2, b'ok'))
            assert receive(dest, 2) == b'ok'
            peer.close()
            eof(dest)


def check_metrics(path, connections, streams, peak, opened, failed):
    expected = dict(mux_connections=connections, mux_streams=streams, mux_streams_peak=peak,
                    mux_streams_opened=opened, mux_streams_failed=failed)
    deadline = time.monotonic() + 3
    while True:
        values = call(path, b'performance')
        actual = {k: v for k, v in values.items() if k.startswith('mux_')}
        if actual == expected:
            return
        assert time.monotonic() < deadline, (expected, actual)
        time.sleep(.02)


def check_limits():
    path = work / 'limits.sock'
    with server(max_connections=2, control_socket=str(path)) as (port, proc, log), listener() as target, \
            transport(port, 1) as a, transport(port, 3) as b:
        a.sendall(opening(1, target))
        with accept(target, a, 1) as first:
            a.sendall(opening(2, target))
            assert read(a) == (ERROR, 2, b'\x01')
            b.sendall(opening(1, target))
            with accept(target, b, 1) as second:
                b.sendall(opening(2, target))
                assert read(b) == (ERROR, 2, b'\x01')
                wait_stats(proc, log, dial_started=2)
                check_metrics(path, 2, 2, 2, 2, 2)
                a.sendall(opening(2, target))  # A refused ID cannot be replayed.
                eof(a)
                eof(first)
                b.sendall(opening(3, target))
                with accept(target, b, 3) as third:
                    b.sendall(frame(DATA, 1, b'safe') + frame(DATA, 3, b'new'))
                    assert receive(second, 4) == b'safe' and receive(third, 3) == b'new'
                    b.close()
                    eof(second)
                    eof(third)
                    check_metrics(path, 0, 0, 2, 3, 2)


def check_monitor():
    spath, cpath = work / 'server.sock', work / 'client.sock'
    with server(control_socket=str(spath)) as (port, _, _), listener() as target, \
            proxy(work, 'client', dict(cert=cert, sni='localhost', alpn=['http/1.1']), port,
                  control_socket=str(cpath), mux=dict(connections=1)) as (client, _):
        for path in (cpath, spath):
            check_metrics(path, 0, 0, 0, 0, 0)
        with tunnel(client, target), tunnel(client, target):
            for path in (cpath, spath):
                check_metrics(path, 1, 2, 2, 2, 0)
            # A failed target dial leaves an OPEN_ERROR tombstone, not a second failure.
            with socket.socket() as refused:
                refused.bind((HOST, 0))
                with request(client, endpoint(HOST, refused.getsockname()[1])) as local:
                    reply(local, 1)
            for path in (cpath, spath):
                check_metrics(path, 1, 2, 2, 2, 1)
        for path in (cpath, spath):
            check_metrics(path, 1, 0, 2, 2, 1)


def check_elastic():
    # The server negotiates two streams per transport, not the client's 128.
    path = work / 'elastic.sock'
    with server(mux=dict(max_streams=2, idle_timeout=0)) as (port, _, _), listener() as target, \
            tempfile.TemporaryFile() as log, proxy(work, 'client', dict(cert=cert, sni='localhost'), port,
                stderr=log, control_socket=str(path), mux=dict(idle_timeout=1)) as (client, proc):
        wait_stats(proc, log, dial_started=0)
        with tunnel(client, target) as (a, b):
            check_metrics(path, 2, 1, 1, 1, 0)
            with ExitStack() as burst:
                for count, physical in enumerate((2, 2, 3, 4, 4, 4, 4), start=2):
                    burst.enter_context(tunnel(client, target))
                    check_metrics(path, physical, count, count, count, 0)
                with request(client, endpoint(HOST, target.getsockname()[1])) as extra:
                    reply(extra, 1)
                wait_stats(proc, log, dial_started=4, active=8)
            # Several slots expire together. Keep the busy stream and an idle spare.
            check_metrics(path, 2, 1, 8, 8, 1)
            a.sendall(b'live')
            assert receive(b, 4) == b'live'
        time.sleep(1.7)
        check_metrics(path, 2, 0, 8, 8, 1)
        with tunnel(client, target), ExitStack() as burst:
            check_metrics(path, 2, 1, 8, 9, 1)
            wait_stats(proc, log, dial_started=4, tls_ok=4)
            # Re-grow under a burst while TLS handshakes are pending. The
            # last negotiated limit prevents overbooking a single new dial.
            addr = endpoint(HOST, target.getsockname()[1])
            clients = [burst.enter_context(request(client, addr)) for _ in range(7)]
            for local in clients:
                reply(local)
                burst.enter_context(target.accept()[0])
            check_metrics(path, 4, 8, 8, 16, 1)
            wait_stats(proc, log, dial_started=6, tls_ok=6)


def check_deadlines():
    with patch.dict(os.environ, TEST_DIAL_STALL='v6'), \
            server(dial_timeout=1, tcp=dict(happy_eyeballs_delay=30)) as (port, proc, log), \
            listener() as target, transport(port) as peer:
        peer.sendall(opening(1, target, '127.0.0.2') + opening(2, target, 'dual.test'))
        with accept(target, peer, 2) as dest:
            wait_stats(proc, log, connect_parallel=1, connect_cancelled=1)
            assert read(peer) == (ERROR, 1, b'\x06')
            peer.sendall(frame(DATA, 2, b'live'))
            assert receive(dest, 4) == b'live'
            peer.sendall(opening(3, target, '127.0.0.2') + frame(DATA, 3, b'premature'))
            assert read(peer) == (ERROR, 3, b'\x01')
            wait_stats(proc, log, dial_active=0)
            proc.send_signal(signal.SIGHUP)
            wait_stats(proc, log, reloads=1)
            assert receive(peer, 12) == frame(10, 0, (3).to_bytes(4, 'big'))
            peer.sendall(opening(4, target))
            assert read(peer) == (ERROR, 4, b'\x01')
            peer.sendall(frame(DATA, 2, b'old'))
            assert receive(dest, 3) == b'old'
            peer.sendall(frame(RESET, 2))
            eof(dest)


def check_idle():
    with server(idle_timeout=1) as (port, _, _), listener() as target, transport(port) as peer:
        peer.sendall(opening(1, target))
        with accept(target, peer, 1) as idle:
            peer.sendall(opening(2, target))
            with accept(target, peer, 2) as live:
                for _ in range(6):
                    peer.sendall(frame(DATA, 2, b'x'))
                    assert receive(live, 1) == b'x'
                    time.sleep(.24)
                assert read(peer) == (RESET, 1, b'')
                eof(idle)
                live.sendall(b'still open')
                assert read(peer) == (DATA, 2, b'still open')
                peer.sendall(frame(RESET, 2))
                eof(live)


def check_pair():
    with server() as (port, sp, sl), tempfile.TemporaryFile() as cl, listener() as target, \
            proxy(work, 'client', dict(cert=cert, sni='localhost', alpn=['http/1.1']), port,
                  stderr=cl, mux=dict(connections=1)) as (client, cp):
        check_half_close(client, target)
        with ExitStack() as stack:
            addr = endpoint('cached-mux.test', target.getsockname()[1])
            src = [stack.enter_context(request(client, addr, bytes([i]))) for i in range(100)]
            for local in src:
                reply(local)
            seen = set()
            for _ in src:
                dest = stack.enter_context(target.accept()[0])
                dest.settimeout(4)
                tag = bytes(receive(dest, 1))
                seen.add(tag)
                dest.sendall(tag)
                dest.shutdown(socket.SHUT_WR)
            assert len(seen) == 100
            for i, local in enumerate(src):
                assert receive(local, 1) == bytes([i])
                eof(local)
                local.shutdown(socket.SHUT_WR)
            wait_stats(cp, cl, tls_ok=1, dial_started=1, active=0)
            wait_stats(sp, sl, tls_ok=1, active=1, dial_started=102, dial_active=0, dns_queries=1)
        with tunnel(client, target) as (a, b), ThreadPoolExecutor(4) as pool:
            up, down = os.urandom(1048576), os.urandom(1048576)
            readers = [pool.submit(receive, a, len(down)), pool.submit(receive, b, len(up))]
            writers = [pool.submit(a.sendall, up), pool.submit(b.sendall, down)]
            for writer in writers:
                writer.result()
            assert readers[0].result() == down and readers[1].result() == up
        udp_roundtrip(client, HOST, socket.AF_INET)
        wait_stats(cp, cl, tls_ok=2, active=0)


with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, TEST_MUX_CLIENT='1', TEST_DNS_LOG=tmp + '/dns'):
    work = Path(tmp)
    cert, key = certificate(work)
    server_tls = dict(cert=cert, key=key, alpn=[ALPN, 'http/1.1'])
    check_authentication()
    check_targets()
    check_collisions()
    check_dns_cancel()
    check_limits()
    check_monitor()
    check_elastic()
    check_deadlines()
    check_idle()
    check_pair()
    print('Mux server: DNS, dual-stack, limits, reload, 100 streams on one TLS socket, duplex and UDP OK')
