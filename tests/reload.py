"""Exercise real SIGHUP transitions with active and partially negotiated sessions."""
import json
from pathlib import Path
import signal
import socket
import ssl
import tempfile
import time

from loopback import HOST, associate, certificate, endpoint, proxy, receive, request, tunnel


def wait_line(log, start, prefix):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        # Sanitizer interceptors may split one fprintf across multiple writes.
        lines = log.read_text()[start:].split('\n')[:-1]
        for line in lines:
            if line.startswith(prefix):
                return line
        time.sleep(.02)
    raise AssertionError((prefix, lines))


def reload_config(proc, log, cfg, valid=True):
    path = log.with_suffix('.json')
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(cfg) if isinstance(cfg, dict) else cfg)
    temp.replace(path)
    start = len(log.read_text())
    proc.send_signal(signal.SIGHUP)
    return wait_line(log, start, 'reload successful' if valid else 'reload failed')


def stats(proc, log, periodic=False):
    start = len(log.read_text())
    if not periodic:
        proc.send_signal(signal.SIGUSR1)
    report = wait_line(log, start, 'stats ')
    return {k: int(v) for k, v in (pair.split('=') for pair in report.split()[1:])}


def check(work, target, fallback, datagram):
    cert, key = certificate(work)
    rotated = work / 'rotated'
    rotated.mkdir()
    new_cert, new_key = certificate(rotated)
    server_log = work / 'server.log'
    client_log = work / 'client.log'
    with server_log.open('w') as serr, client_log.open('w') as cerr, \
            proxy(work, 'server', dict(cert=cert, key=key, alpn=['http/1.1']),
                  fallback.getsockname()[1], stderr=serr) as (server, sp), \
            proxy(work, 'client', dict(cert=cert, sni='localhost'), server, stderr=cerr) as (client, cp), \
            tunnel(client, target) as (sock, dest), associate(client) as (_, source, relay):
        scfg = json.loads((work / 'server.json').read_text())
        ccfg = json.loads((work / 'client.json').read_text())
        prefix = bytes(3) + endpoint(HOST, datagram.getsockname()[1])

        def roundtrip():
            sock.sendall(b'live')
            assert receive(dest, 4) == b'live'
            source.sendto(prefix + b'udp', relay)
            payload, sender = datagram.recvfrom(1024)
            assert payload == b'udp'
            datagram.sendto(payload, sender)
            assert source.recv(1024) == prefix + payload

        roundtrip()
        for bad in ['{', dict(scfg, stats_interval=-1), dict(scfg, ssl=dict(cert=cert, key=new_key)),
                    dict(scfg, local_port=1), dict(scfg, tcp={'reuse_port': True})]:
            reload_config(sp, server_log, bad, False)
        Path(key).chmod(0o660)
        assert 'TLS credentials' in reload_config(sp, server_log, scfg, False)
        Path(key).chmod(0o644)
        reload_config(sp, server_log, scfg)
        assert 'ssl.key allows read access to others' in server_log.read_text()
        Path(key).chmod(0o600)
        roundtrip()
        with tunnel(client, target):
            pass

        # Synchronize accept before HUP; defer ClientHello until the old TLS context is retired.
        accepted = stats(sp, server_log)['accepted']
        with socket.create_connection((HOST, server), timeout=3) as pending:
            deadline = time.monotonic() + 3
            while stats(sp, server_log)['accepted'] == accepted:
                assert time.monotonic() < deadline
            scfg.update(password=['rotated-secret'], ssl=dict(cert=new_cert, key=new_key, alpn=['h2']))
            reload_config(sp, server_log, scfg)
            old = ssl.create_default_context(cafile=cert)
            old.set_alpn_protocols(['h2', 'http/1.1'])
            with old.wrap_socket(pending, server_hostname='localhost') as wrapped:
                assert wrapped.selected_alpn_protocol() == 'http/1.1'

        # The old CA no longer validates new connections. The existing TCP/UDP flows survive.
        with socket.create_connection((HOST, client), timeout=3) as bad:
            request(bad, target.getsockname()[1])
            assert bad.recv(1) == b''
        assert stats(cp, client_log)['verify_failed'] == 1
        ccfg.update(ssl=dict(cert=new_cert, sni='localhost'), stats_interval=1)
        reload_config(cp, client_log, ccfg)
        # Trusted certificate but old password must go to fallback, not the target.
        with socket.create_connection((HOST, client), timeout=3) as stale:
            request(stale, target.getsockname()[1])
            assert receive(stale, 10)[:2] == b'\x05\x00'
            with fallback.accept()[0] as dest_fallback:
                dest_fallback.settimeout(3)
                assert receive(dest_fallback, 58).endswith(b'\r\n')
        ccfg.update(password=['rotated-secret'], max_connections=10)
        reload_config(cp, client_log, ccfg)
        roundtrip()
        with tunnel(client, target, host='localhost') as (a, b):
            a.sendall(b'new')
            assert receive(b, 3) == b'new'
        report = stats(cp, client_log, periodic=True)
        assert report['limit'] == 10 and report['reloads'] == 2 and report['peak'] >= 3, report
        assert report['tls_ok'] >= 3 and report['tls_failed'] >= 1, report
        report = stats(sp, server_log)
        assert report['reload_failed'] == 6 and report['reloads'] == 2, report
        assert report['fallbacks'] == 1 and report['dns_queries'] >= 1, report
        # A pending SOCKS request must still dial its original upstream after a reload.
        with socket.socket() as refused, socket.create_connection((HOST, client), timeout=3) as pending:
            refused.bind((HOST, 0))
            pending.sendall(b'\x05\x01\x00')
            assert receive(pending, 2) == b'\x05\x00'
            reload_config(cp, client_log, dict(ccfg, remote_port=refused.getsockname()[1], stats_interval=0))
            pending.sendall(b'\x05\x01\x00' + endpoint(HOST, target.getsockname()[1]))
            assert receive(pending, 10)[:2] == b'\x05\x00'
            with target.accept()[0], socket.create_connection((HOST, client), timeout=3) as failed:
                request(failed, target.getsockname()[1])
                assert failed.recv(1) == b''
            assert stats(cp, client_log)['connect_failed'] == 1
        roundtrip()
        assert 'rotated-secret' not in client_log.read_text() + server_log.read_text()


with tempfile.TemporaryDirectory() as tmp, socket.socket() as target, socket.socket() as fallback, \
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
    for s in (target, fallback, datagram):
        s.bind((HOST, 0))
        s.settimeout(4)
    target.listen()
    fallback.listen()
    check(Path(tmp), target, fallback, datagram)
