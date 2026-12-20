"""Exercise only the dedicated test-mux-transport executable on loopback."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from unittest.mock import patch

from control import call
from loopback import (BINARY, DIGEST, HOST, certificate, expect_quiet, fd_count, listener,
                      proxy as standard_proxy, receive, request, roundtrip, tunnel, wait_stats)

ALPN = 'mux/1'


def proxy(*args, mux=None, **kwargs):
    return standard_proxy(*args, mux=dict(mux or {}, enabled=True), **kwargs)


def settings(version=1, streams=128, window=65536, total=1048576):
    return struct.pack('!BHII', version, streams, window, total)


def frame(kind, sid, data=b''):
    return struct.pack('!BBHI', 1, kind, len(data), sid) + data


def quiet(peer):
    assert not peer.pending()
    expect_quiet(peer)


def wait_log(log, marker):
    end = time.monotonic() + 5
    while True:
        data = os.pread(log.fileno(), 32768, 0)
        if marker in data:
            return
        assert time.monotonic() < end, (marker, data)
        time.sleep(.01)


def eof(sock):
    try:
        assert sock.recv(1) == b''
    except ConnectionResetError:
        pass


def wait_mux(path, connections, streams, opened, *, failed=0, peak=None, timeout=4):
    expected = dict(mux_connections=connections, mux_streams=streams,
                    mux_streams_opened=opened, mux_streams_failed=failed)
    if peak is not None:
        expected['mux_streams_peak'] = peak
    deadline = time.monotonic() + timeout
    while True:
        stats = call(path, b'performance')
        actual = {k: v for k, v in stats.items() if k.startswith('mux_')}
        if peak is None:
            actual.pop('mux_streams_peak', None)
        if actual == expected:
            return
        assert time.monotonic() < deadline, (expected, actual)
        time.sleep(.02)


@contextmanager
def connect(port, proto=ALPN):
    tls = ssl.create_default_context(cafile=cert)
    tls.set_alpn_protocols([proto])
    with socket.create_connection((HOST, port), timeout=4) as raw, \
            tls.wrap_socket(raw, server_hostname='localhost') as peer:
        assert peer.selected_alpn_protocol() == proto
        yield peer


def check_init_rollback():
    # Fail once during loop initialization and once after it, before loop_run.
    control = work / 'init.sock'
    path = work / 'init.json'
    with listener() as occupied:
        path.write_text(json.dumps(dict(run_type='client', local_addr=HOST,
                                        local_port=occupied.getsockname()[1], remote_addr=HOST,
                                        password=['loopback'], mux=dict(enabled=True),
                                        control_socket=str(control), dns_workers=2)))
        for fault, message in [({'TEST_DNS_FAIL_WORKER': '2'}, b'DNS worker 2/2'),
                               ({}, b'Failed to create listening socket')]:
            result = subprocess.run([BINARY, '-c', path], env={**os.environ, **fault},
                                    capture_output=True, timeout=5)
            assert result.returncode == 1 and message in result.stderr, result
            assert b'Sanitizer' not in result.stderr and not control.exists(), result


def check_pair():
    with listener() as target, tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, \
            patch.dict(os.environ, TEST_DIAL_STALL='v6', TEST_DIAL_DEFER='1',
                       TEST_DNS_LOG=str(work / 'queries')), \
            proxy(work, 'server', server_tls, passwords=['other', 'loopback'], stderr=sl,
                  mux=dict(max_streams=2, keepalive_interval=1)) as (port, sp):
        wait_stats(sp, sl, active=0)
        baseline = fd_count(sp)
        with proxy(work, 'client', client_tls, port, upstream='dual.test', stderr=cl,
                   tcp=dict(happy_eyeballs_delay=30, fast_open=True), mux=dict(connections=2, max_streams=3,
                   keepalive_interval=1)) as (client, cp):
            wait_stats(cp, cl, dial_started=0)
            # Two transports, each limited to two streams by the server.
            with ExitStack() as stack:
                pairs = [stack.enter_context(tunnel(client, target)) for _ in range(4)]
                wait_log(sl, b'physical=2 ready=2')
                with socket.create_connection((HOST, client), timeout=4) as extra:
                    request(extra, target.getsockname()[1])
                    assert receive(extra, 10)[:2] == b'\x05\x01'
                    eof(extra)
                for i, pair in enumerate(pairs):
                    roundtrip(pair, bytes([i]))
                wait_stats(sp, sl, dial_started=4, fallbacks=0)
            wait_stats(cp, cl, dns_queries=1, dial_started=2, dial_active=0, connect_parallel=2,
                       connect_cancelled=2, tfo_attempts=4, tls_ok=2, preconnect_ready=0, preconnect_pending=0)
            time.sleep(2.65)  # Both peers must answer probes, not just pass the initial handshake.
            wait_stats(sp, sl, active=2, fallbacks=0, tls_ok=2)
            wait_stats(cp, cl, dial_started=2, dial_active=0, tls_ok=2)
        wait_stats(sp, sl, active=0)
        assert fd_count(sp) == baseline


def check_server():
    with tempfile.TemporaryFile() as log, listener() as backend, \
            proxy(work, 'server', server_tls, backend.getsockname()[1], stderr=log,
                  mux=dict(keepalive_interval=0), handshake_timeout=1) as (port, proc):
        wait_stats(proc, log, active=0)
        baseline = fd_count(proc)
        with connect(port, 'http/1.1') as web:
            request = b'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n'
            web.sendall(request)
            with backend.accept()[0] as dest:
                dest.settimeout(3)
                assert receive(dest, len(request)) == request
                reply = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
                dest.sendall(reply)
                assert receive(web, len(reply)) == reply
        for auth in (settings() + b'0' * 56, settings(version=2) + DIGEST, settings(streams=0) + DIGEST,
                     settings(streams=129) + DIGEST, settings(window=65537) + DIGEST,
                     settings(total=65535) + DIGEST, settings(total=0xffffffff) + DIGEST,
                     settings()[:3]):
            with connect(port) as peer:
                assert receive(peer, 11) == settings()
                peer.sendall(auth)
                eof(peer)
        with connect(port) as peer:
            policy = settings(streams=7, window=16384, total=32768)
            assert receive(peer, 11) == settings()
            auth = policy + DIGEST
            for i in range(0, len(auth) - 3, 8):
                peer.sendall(auth[i:i + 8])
            # The final auth fragment shares a record with more than one event budget of requests.
            tokens = [i.to_bytes(8, 'big') for i in range(150)]
            peer.sendall(auth[64:] + b''.join(frame(8, 0, t) for t in tokens))
            assert receive(peer, 11) == policy
            for token in tokens:
                assert receive(peer, 16) == frame(9, 0, token)
            peer.sendall(frame(10, 0, bytes(4)))
            eof(peer)
        for bad in (frame(9, 0, bytes(8)), frame(8, 0, b'bad'), b'\x01\x04\x00\x01\x00\x00\x00\x01x'):
            with connect(port) as peer:
                assert receive(peer, 11) == settings()
                peer.sendall(settings() + DIGEST)
                assert receive(peer, 11) == settings()
                peer.sendall(bad)
                eof(peer)
        wait_stats(proc, log, active=0, fallbacks=1)
        assert fd_count(proc) == baseline
        assert DIGEST not in os.pread(log.fileno(), 32768, 0)


def check_heartbeat():
    with tempfile.TemporaryFile() as log, proxy(work, 'server', server_tls, stderr=log,
            mux=dict(idle_timeout=3, keepalive_interval=1)) as (port, proc):
        with connect(port) as idle, connect(port) as silent, connect(port) as wrong:
            for peer in (idle, silent, wrong):
                assert receive(peer, 11) == settings()
                peer.sendall(settings() + DIGEST)
                assert receive(peer, 11) == settings()
            start = time.monotonic()
            for peer in (idle, silent, wrong):
                ping = receive(peer, 16)
                assert ping[:8] == frame(8, 0, bytes(8))[:8]
                if peer is idle:
                    peer.sendall(frame(9, 0, ping[8:]))
                elif peer is wrong:
                    peer.sendall(frame(9, 0, bytes(x ^ 1 for x in ping[8:])))
            eof(wrong)
            ping = receive(idle, 16)
            idle.sendall(frame(9, 0, ping[8:]))
            eof(silent)
            assert receive(idle, 12) == frame(10, 0, bytes(4))
            eof(idle)  # Probes do not extend the no-stream lifetime.
            assert 2.8 < time.monotonic() - start < 4.5
        wait_stats(proc, log, active=0, fallbacks=0)


def check_client():
    for mode in ('alpn', 'version', 'ack', 'timeout', 'dial_timeout', 'untrusted', 'hostname'):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        ctx.set_alpn_protocols(['http/1.1'] if mode == 'alpn' else [ALPN])
        tls = dict(client_tls)
        if mode == 'untrusted':
            tls.pop('cert')
        if mode == 'hostname':
            tls['sni'] = 'invalid.test'
        with tempfile.TemporaryFile() as log, listener() as srv, \
                proxy(work, 'client', tls, srv.getsockname()[1], stderr=log,
                      handshake_timeout=5 if mode == 'dial_timeout' else 1,
                      dial_timeout=1 if mode == 'dial_timeout' else 10,
                      mux=dict(connections=1, max_streams=5)) as (port, proc), \
                socket.create_connection((HOST, port), timeout=5) as local, ExitStack() as stack:
            request(local, 80)
            raw = stack.enter_context(srv.accept()[0])
            raw.settimeout(4)
            if mode in ('untrusted', 'hostname'):
                try:
                    ctx.wrap_socket(raw, server_side=True).close()
                    raise AssertionError('unverified server accepted')
                except ssl.SSLError:
                    pass
                wait_stats(proc, log, verify_failed=1, dial_active=0)
            else:
                with ctx.wrap_socket(raw, server_side=True) as peer:
                    if mode == 'version':
                        peer.sendall(settings(version=2))
                    elif mode == 'ack':
                        peer.sendall(settings())
                        assert receive(peer, 67) == settings(streams=5) + DIGEST
                        peer.sendall(settings(streams=6))
                    eof(peer)
            # The pending SOCKS stream and its transport share the dial deadline.
            # Either may expire first; both must reject the request.
            allowed = (1, 6) if mode == 'dial_timeout' else (1,)
            response = receive(local, 10)
            assert response[0] == 5 and response[1] in allowed, (mode, response)
            eof(local)
            wait_stats(proc, log, active=0, dial_started=1, dial_active=0, dial_timeouts=int(mode == 'dial_timeout'))
            assert b'ready=1' not in os.pread(log.fileno(), 32768, 0)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        cert, key = certificate(work)
        server_tls = dict(cert=cert, key=key, alpn=['http/1.1'])
        client_tls = dict(cert=cert, sni='localhost', alpn=['http/1.1'])
        check_init_rollback()
        check_pair()
        check_server()
        check_heartbeat()
        check_client()
