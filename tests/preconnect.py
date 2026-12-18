"""Real TCP/TLS preconnect checks on loopback only."""
import hashlib
import json
from pathlib import Path
import select
import signal
import socket
import ssl
import tempfile

from interop import check_udp
from loopback import HOST, certificate, check_half_close, endpoint, proxy, receive, request, tunnel, wait_stats


def listener():
    sock = socket.socket()
    sock.bind((HOST, 0))
    sock.listen()
    sock.settimeout(4)
    return sock


def accept_tls(server, context):
    raw = server.accept()[0]
    raw.settimeout(4)
    return context.wrap_socket(raw, server_side=True)


def check_wire(work, tls, context):
    header = hashlib.sha224(b'loopback').hexdigest().encode() + b'\r\n\x01' + endpoint(HOST, 80) + b'\r\n'
    with listener() as server, tempfile.TemporaryFile() as log, \
            proxy(work, 'client', tls, server.getsockname()[1], preconnect_size=1, stderr=log) as (client, proc):
        # Do not finish the speculative handshake yet. A normal request must not wait for it.
        with server.accept()[0] as pending, socket.create_connection((HOST, client), timeout=4) as sock:
            pending.settimeout(4)
            request(sock, 80, b'first')
            with accept_tls(server, context) as direct:
                assert receive(sock, 10)[:2] == b'\x05\x00'
                assert receive(direct, len(header) + 5) == header + b'first'
            wait_stats(proc, log, preconnect_misses=1, preconnect_pending=1)
            with context.wrap_socket(pending, server_side=True) as idle:
                wait_stats(proc, log, preconnect_ready=1)
                assert not idle.pending() and not select.select([idle], [], [], .1)[0]
                with socket.create_connection((HOST, client), timeout=4) as second:
                    request(second, 80, b'early')
                    assert receive(second, 10)[:2] == b'\x05\x00'
                    assert receive(idle, len(header) + 5) == header + b'early'
                    idle.sendall(b'reply')
                    assert receive(second, 5) == b'reply'
        # A replacement connects independently. Unexpected idle payload must never reach SOCKS.
        with accept_tls(server, context) as replacement:
            wait_stats(proc, log, preconnect_hits=1, preconnect_ready=1)
            replacement.sendall(b'unexpected')
            wait_stats(proc, log, preconnect_failed=1, preconnect_ready=0)
            assert not select.select([server], [], [], .15)[0], 'missing retry backoff'
        with accept_tls(server, context):
            wait_stats(proc, log, preconnect_ready=1)
        wait_stats(proc, log, preconnect_failed=2, preconnect_ready=0)


def check_lifecycle(work, tls, cert, key):
    with listener() as target, tempfile.TemporaryFile() as log, \
            proxy(work, 'server', dict(cert=cert, key=key, session_ticket=True)) as (server, _), \
            proxy(work, 'client', tls, server, preconnect_size=2, preconnect_timeout=1,
                  upstream='localhost', stderr=log) as (client, proc):
        wait_stats(proc, log, preconnect_ready=2)
        wait_stats(proc, log, preconnect_expired=2, preconnect_ready=2)
        with tunnel(client, target) as (sock, dest):
            check_udp(client)
            stats = wait_stats(proc, log, preconnect_hits=2, preconnect_ready=2)
            assert stats['tls_resumed'] and stats['dns_queries'], stats
            path = work / 'client.json'
            config = json.loads(path.read_text())
            path.write_text('{')
            proc.send_signal(signal.SIGHUP)
            wait_stats(proc, log, reload_failed=1, preconnect_ready=2)
            config.update(preconnect_size=0)
            path.write_text(json.dumps(config))
            proc.send_signal(signal.SIGHUP)
            wait_stats(proc, log, reloads=1, preconnect_ready=0, preconnect_pending=0)
            sock.sendall(b'still active')
            assert receive(dest, 12) == b'still active'
            config.update(preconnect_size=3, preconnect_timeout=5)
            path.write_text(json.dumps(config))
            proc.send_signal(signal.SIGHUP)
            wait_stats(proc, log, reloads=2, preconnect_ready=3)
            check_half_close(client, target)
            wait_stats(proc, log, preconnect_hits=4, preconnect_misses=0, preconnect_ready=3)
            # A trust policy change must retire all idle sockets before refilling.
            config.update(preconnect_size=1, ssl=dict(tls, sni='mismatch.invalid'))
            path.write_text(json.dumps(config))
            proc.send_signal(signal.SIGHUP)
            wait_stats(proc, log, reloads=3, preconnect_ready=0, verify_failed=1, preconnect_failed=1)
            dest.sendall(b'old tunnel')
            assert receive(sock, 10) == b'old tunnel'


def check_pending_reload(work, tls):
    with listener() as server, tempfile.TemporaryFile() as log, \
            proxy(work, 'client', tls, server.getsockname()[1], stderr=log, preconnect_size=1) as (_, proc):
        with server.accept()[0] as pending:
            pending.settimeout(4)
            assert pending.recv(4096)  # ClientHello
            path = work / 'client.json'
            path.write_text(json.dumps(dict(json.loads(path.read_text()), preconnect_size=0)))
            proc.send_signal(signal.SIGHUP)
            wait_stats(proc, log, reloads=1, preconnect_pending=0, preconnect_ready=0)
            while pending.recv(4096):
                pass


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    cert, key = certificate(work)
    tls = dict(cert=cert, sni='localhost', session_ticket=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    check_wire(work, tls, context)
    check_lifecycle(work, tls, cert, key)
    check_pending_reload(work, tls)
