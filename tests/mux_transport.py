"""Exercise only the dedicated test-mux-transport executable on loopback."""
from contextlib import contextmanager
import hashlib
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

from loopback import BINARY, HOST, certificate, fd_count, proxy, receive, tunnel, wait_stats

ALPN = 'trojan-mux/1'
DIGEST = hashlib.sha224(b'loopback').hexdigest().encode()


def settings(version=1, streams=128, window=65536, total=1048576):
    return struct.pack('!BHII', version, streams, window, total)


def frame(kind, payload):
    return struct.pack('!BBHI', 1, kind, len(payload), 0) + payload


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


@contextmanager
def listener():
    with socket.socket() as s:
        s.bind((HOST, 0))
        s.listen()
        s.settimeout(4)
        yield s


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
                                        password=['loopback'], control_socket=str(control), dns_workers=2)))
        for fault, message in [({'TEST_DNS_FAIL_WORKER': '2'}, b'DNS worker 2/2'),
                               ({}, b'Failed to create listening socket')]:
            result = subprocess.run([BINARY, '-c', path], env={**os.environ, **fault},
                                    capture_output=True, timeout=5)
            assert result.returncode == 1 and message in result.stderr, result
            assert b'Sanitizer' not in result.stderr and not control.exists(), result


def check_pair():
    with tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, \
            patch.dict(os.environ, TEST_MUX_ADMISSION='1', TEST_DIAL_STALL='v6', TEST_DIAL_DEFER='1',
                       TEST_DNS_LOG=str(work / 'queries')), \
            proxy(work, 'server', server_tls, passwords=['other', 'loopback'], stderr=sl,
                  mux=dict(max_streams=2, keepalive_interval=1)) as (port, sp):
        wait_stats(sp, sl, active=0)
        baseline = fd_count(sp)
        with proxy(work, 'client', client_tls, port, upstream='dual.test', stderr=cl,
                   tcp=dict(happy_eyeballs_delay=30, fast_open=True), mux=dict(connections=2, max_streams=3,
                   keepalive_interval=1)) as (_, cp):
            wait_log(cl, b'admission OK')
            wait_log(sl, b'physical=2 ready=2')
            wait_stats(cp, cl, dns_queries=1, dial_started=2, dial_active=0, connect_parallel=2,
                       connect_cancelled=2, tfo_attempts=4, tls_ok=2, preconnect_ready=0, preconnect_pending=0)
            time.sleep(2.65)  # Both peers must answer probes, not just pass the initial handshake.
            wait_stats(sp, sl, active=2, fallbacks=0, tls_ok=2)
            wait_stats(cp, cl, dial_started=2, dial_active=0, tls_ok=2)
        wait_stats(sp, sl, active=0)
        assert fd_count(sp) == baseline


def check_isolation():
    with tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, listener() as target, \
            proxy(work, 'server', server_tls, stderr=sl) as (server, sp), \
            proxy(work, 'client', client_tls, server, stderr=cl, preconnect_size=1,
                  mux=dict(connections=1)) as (client, cp):
        wait_log(cl, b'physical=1 ready=1')
        wait_stats(cp, cl, tls_ok=2, preconnect_ready=1, dial_active=0)
        with tunnel(client, target) as (local, remote):
            local.sendall(b'standard')
            assert receive(remote, 8) == b'standard'
            remote.sendall(b'ok')
            assert receive(local, 2) == b'ok'
            wait_stats(cp, cl, preconnect_hits=1, preconnect_ready=1, tls_ok=3)
            wait_stats(sp, sl, active=3, fallbacks=0)
            assert b'physical=0 ready=0' not in os.pread(cl.fileno(), 32768, 0).split(b'physical=1 ready=1')[-1]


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
            peer.sendall(auth[64:] + b''.join(frame(8, t) for t in tokens))
            assert receive(peer, 11) == policy
            for token in tokens:
                assert receive(peer, 16) == frame(9, token)
            peer.sendall(frame(10, bytes(4)))
            eof(peer)
        for bad in (frame(9, bytes(8)), frame(8, b'bad'), b'\x01\x04\x00\x01\x00\x00\x00\x01x'):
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
                assert ping[:8] == frame(8, bytes(8))[:8]
                if peer is idle:
                    peer.sendall(frame(9, ping[8:]))
                elif peer is wrong:
                    peer.sendall(frame(9, bytes(x ^ 1 for x in ping[8:])))
            eof(wrong)
            ping = receive(idle, 16)
            idle.sendall(frame(9, ping[8:]))
            eof(silent)
            assert receive(idle, 12) == frame(10, bytes(4))
            eof(idle)  # Probes do not extend the no-stream lifetime.
            assert 2.8 < time.monotonic() - start < 4.5
        wait_stats(proc, log, active=0, fallbacks=0)


def check_client():
    for option in ('verify', 'verify_hostname'):
        with tempfile.TemporaryFile() as log, listener() as srv, \
                proxy(work, 'client', {**client_tls, option: False}, srv.getsockname()[1], stderr=log) as (_, proc):
            wait_log(log, b'physical=0 ready=0')
            wait_stats(proc, log, dial_started=0)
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
                      mux=dict(connections=1, max_streams=5)) as (_, proc), srv.accept()[0] as raw:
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
            wait_log(log, b'physical=0 ready=0')
            wait_stats(proc, log, dial_started=1, dial_active=0, dial_timeouts=int(mode == 'dial_timeout'))
            assert b'ready=1' not in os.pread(log.fileno(), 32768, 0)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        cert, key = certificate(work)
        server_tls = dict(cert=cert, key=key, alpn=[ALPN, 'http/1.1'])
        client_tls = dict(cert=cert, sni='localhost', alpn=['http/1.1'])
        check_init_rollback()
        check_pair()
        check_isolation()
        check_server()
        check_heartbeat()
        check_client()
