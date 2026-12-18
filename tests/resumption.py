"""Check TLS handshakes on new loopback sockets, not just cache insertion."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import signal
import socket
import ssl
import tempfile
import time

from loopback import HOST, associate, certificate, endpoint, proxy, read_stats, receive, request, tunnel


def counters(proc, log):
    line = next(s for s in read_stats(proc, log).splitlines() if s.startswith(b'stats '))
    return dict((k, int(v)) for k, v in (p.split('=') for p in line.decode().split()[1:]))


def reload_proxy(proc, log):
    previous = counters(proc, log)['reloads']
    proc.send_signal(signal.SIGHUP)
    deadline = time.monotonic() + 4
    while counters(proc, log)['reloads'] == previous:
        assert time.monotonic() < deadline


def check_tls12(work, cert, key, tickets):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    if not tickets:
        ctx.options |= ssl.OP_NO_TICKET
    header = hashlib.sha224(b'loopback').hexdigest().encode() + b'\r\n\x01' + endpoint(HOST, 80) + b'\r\n'
    with socket.socket() as listener, tempfile.TemporaryFile() as log:
        listener.bind((HOST, 0))
        listener.listen()
        listener.settimeout(4)
        tls = dict(cert=cert, sni='localhost', session_ticket=tickets)
        with proxy(work, 'client', tls, listener.getsockname()[1], stderr=log) as (client, cp):
            for reused in [False, True, True]:
                with socket.create_connection((HOST, client), timeout=4) as sock:
                    request(sock, 80)
                    with listener.accept()[0] as raw:
                        raw.settimeout(4)
                        with ctx.wrap_socket(raw, server_side=True) as stream:
                            assert stream.version() == 'TLSv1.2'
                            assert stream.session_reused == reused, (tickets, counters(cp, log))
                            assert receive(sock, 10)[:2] == b'\x05\x00'
                            assert receive(stream, len(header)) == header
                            sock.shutdown(socket.SHUT_WR)
                            assert stream.recv(1) == b''
                            stream.unwrap().close()
                            assert sock.recv(1) == b''
            stats = counters(cp, log)
            assert stats['tls_resumed'] == 2 and stats['tls12'] == 3, stats
            assert stats['group_unknown'] >= 2 and stats['peer_expiring'] == 1, stats


def check_server_tls12(work, cert, key, tickets):
    ctx = ssl.create_default_context(cafile=cert)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    tls = dict(cert=cert, key=key, session_ticket=tickets)
    with tempfile.TemporaryFile() as log, proxy(work, 'server', tls, stderr=log) as (port, proc):
        session = None
        for reused in [False, True]:
            with socket.create_connection((HOST, port), timeout=4) as raw, \
                    ctx.wrap_socket(raw, server_hostname='localhost', session=session) as stream:
                assert stream.session_reused == reused
                session = stream.session
                assert session.has_ticket == tickets
                stream.unwrap().close()
        stats = counters(proc, log)
        assert stats['tls_resumed'] == 1 and stats['tls12'] == 2, stats
        assert 0 < stats['server_cert_remaining_s'] <= 86400, stats


def check_tls13(work, cert, key, target, client_opts, server_opts, expected):
    stls = dict(cert=cert, key=key, min_version='1.3', session_ticket=True)
    ctls = dict(cert=cert, sni='localhost', min_version='1.3', session_ticket=True)
    stls.update(server_opts)
    ctls.update(client_opts)
    with tempfile.TemporaryFile() as slog, tempfile.TemporaryFile() as clog, \
            proxy(work, 'server', stls, stderr=slog) as (server, sp), \
            proxy(work, 'client', ctls, server, stderr=clog) as (client, cp):
        def exchange(listener=target):
            with tunnel(client, listener) as (a, b):
                b.sendall(b'from server')
                assert receive(a, 11) == b'from server'
                a.sendall(b'ack')
                assert receive(b, 3) == b'ack'

        exchange()
        if client_opts.get('session_timeout') == 1:
            time.sleep(1.1)
        exchange()
        for proc, log in [(cp, clog), (sp, slog)]:
            stats = counters(proc, log)
            assert stats['tls_ok'] == 2 and stats['tls_resumed'] == expected, stats
            assert stats['tls_full'] == 2 - expected, stats
            assert stats['tls13'] == 2 and stats['tls12'] == 0, stats
            for prefix in ['group_', 'suite_']:
                assert sum(v for k, v in stats.items() if k.startswith(prefix)) == 2, stats
            assert sum(stats[k] for k in ('tls_aes128_gcm', 'tls_aes256_gcm', 'tls_chacha20', 'tls_cipher_other')) == 2, stats
            assert stats['peer_expiring'] == (2 - expected if proc is cp else 0), stats
        assert counters(cp, clog)['tls_offered'] == expected
        if not expected:
            return

        # A new UDP association also uses a new TLS connection and the same upstream.
        with associate(client) as (_, source, relay), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((HOST, 0))
            udp.settimeout(4)
            packet = bytes(3) + endpoint(HOST, udp.getsockname()[1]) + b'udp'
            source.sendto(packet, relay)
            payload, sender = udp.recvfrom(32)
            udp.sendto(payload, sender)
            assert source.recv(32) == packet
        assert counters(cp, clog)['tls_resumed'] == 2
        # A new server context rejects old tickets. OpenSSL must complete a full handshake.
        reload_proxy(sp, slog)
        exchange()
        stats = counters(cp, clog)
        assert stats['tls_offered'] == 3 and stats['tls_full'] == 2, stats
        # A new client generation cannot offer tickets from the previous generation.
        reload_proxy(cp, clog)
        exchange()
        stats = counters(cp, clog)
        assert stats['tls_offered'] == 3 and stats['tls_full'] == 3, stats
        exchange()
        assert counters(sp, slog)['tls_resumed'] == 3
        # Concurrent full handshakes produce more tickets than the bounded cache.
        reload_proxy(cp, clog)
        def concurrent_exchange():
            with socket.socket() as listener:
                listener.bind((HOST, 0))
                listener.listen()
                listener.settimeout(4)
                exchange(listener)

        with ThreadPoolExecutor(max_workers=12) as pool:
            jobs = [pool.submit(concurrent_exchange) for _ in range(24)]
            for job in jobs:
                job.result()
        before = counters(cp, clog)['tls_resumed']
        exchange()
        assert counters(cp, clog)['tls_resumed'] == before + 1


with tempfile.TemporaryDirectory() as tmp, socket.socket() as target:
    work = Path(tmp)
    cert, key = certificate(work)
    target.bind((HOST, 0))
    target.listen()
    target.settimeout(4)
    for tickets in [False, True]:
        check_tls12(work, cert, key, tickets)
        check_server_tls12(work, cert, key, tickets)
    check_tls13(work, cert, key, target, {}, {}, 1)
    for opts in [dict(reuse_session=False), dict(session_ticket=False), dict(session_timeout=0)]:
        check_tls13(work, cert, key, target, opts, {}, 0)
        check_tls13(work, cert, key, target, {}, opts, 0)
    check_tls13(work, cert, key, target, dict(session_timeout=1), {}, 0)
