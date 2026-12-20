"""Exercise public mux configuration and ALPN on the unwrapped executable."""
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
from unittest.mock import patch

from control import call
from loopback import BINARY, HOST, certificate, endpoint, proxy, receive, tunnel, udp_roundtrip, wait_stats
from mux_client import request, reply
from mux_transport import ALPN, listener, settings

ROOT = Path(__file__).resolve().parents[1]


def check_config(work, cert, key):
    path = work / 'check.json'

    def check(value, valid=False, startup=False):
        path.write_text(value if isinstance(value, str) else json.dumps(value))
        args = [BINARY, '-c', path]
        if not startup:
            args.append('-t')
        result = subprocess.run(args, capture_output=True, timeout=4)
        assert result.returncode == (0 if valid else 1), (value, result.stderr)
        assert b'private-test-password' not in result.stderr
        return result.stderr

    for mode in ('client', 'server'):
        example = json.loads((ROOT / f'{mode}.json.example').read_text())
        if mode == 'server':
            example['ssl'].update(cert=cert, key=key)
        check(example, True)
        base = dict(run_type=mode, remote_addr=HOST, password=['private-test-password'])
        if mode == 'server':
            base['ssl'] = dict(cert=cert, key=key)
        check(base, True)
        check(dict(base, mux={}), True)
        check(dict(base, pool_size=3, mux=dict(enabled=False)), True)
        check(dict(base, mux=dict(max_streams=1, stream_window=16384, connection_window=16384,
                                  idle_timeout=0, keepalive_interval=0)), True)
        check(dict(base, mux=dict(max_streams=1024, stream_window=16777216, connection_window=16777216,
                                  idle_timeout=86400, keepalive_interval=3600)), True)
        enabled = dict(base, mux=dict(enabled=True))
        check(enabled, True)
        for cfg in (base, enabled):
            check(dict(cfg, ssl=dict(cfg.get('ssl', {}), alpn=['http/1.1', ALPN])))
        if mode == 'server':
            check(dict(enabled, ssl=dict(base['ssl'], alpn_port_override={ALPN: 8080})))
        else:
            for option in ('verify', 'verify_hostname'):
                for startup in (False, True):
                    bad = dict(enabled, ssl={option: False})
                    if startup:
                        bad = dict(base, ssl={option: False}, mux=dict(enabled=True))
                    error = check(bad, startup=startup)
                    assert b'mux.enabled requires' in error, error
        prefix = json.dumps(base)[:-1]
        check(prefix + ',"mux":{},"mux":{}}')
        check(prefix + ',"mux":{"enabled":false,"enabled":false}}')
        check(prefix + ',"mux":{"max_streams":1,"max_streams":2}}')
        for invalid in (None, True, [], 1, 'false', {'enabled': 0}, {'enabled': 'true'},
                        {'pool_size': 2}, {'unknown': False}, {'max_streams': 0}, {'max_streams': 1025},
                        {'max_streams': 1.5}, {'max_streams': 2147483648}, {'max_streams': True},
                        {'stream_window': 16383}, {'stream_window': 16777217, 'connection_window': 16777216},
                        {'stream_window': 1048577}, {'connection_window': 65535},
                        {'connection_window': 16777217}, {'connection_window': 65536, 'stream_window': 65537},
                        {'idle_timeout': -1}, {'idle_timeout': 86401}, {'keepalive_interval': 3601},
                        {'keepalive_interval': '30'}):
            check(dict(base, mux=invalid))
        for limits in (dict(min_connections=2), dict(max_connections=2),
                       dict(min_connections=3, max_connections=16)):
            check(dict(base, mux=limits), mode == 'client')
        for limits in (dict(min_connections=0), dict(min_connections=1), dict(max_connections=1),
                       dict(min_connections=3, max_connections=2), dict(max_connections=17),
                       dict(min_connections=True), dict(max_connections=2.5),
                       dict(connections=2, min_connections=2), dict(max_connections=4, connections=2)):
            check(dict(base, mux=limits))
        for n in (0, 1, 16, 17):
            check(dict(base, mux=dict(connections=n)), mode == 'client' and 1 <= n <= 16)


def check_live(work, cert, key):
    # Test-only environment switches must not install a driver in the real binary.
    path_client, path_server = work / 'client.sock', work / 'server.sock'
    with patch.dict(os.environ, TEST_MUX_CLIENT='1'), socket.socket() as target, \
            tempfile.TemporaryFile() as cl, tempfile.TemporaryFile() as sl, \
            proxy(work, 'server', dict(cert=cert, key=key), control_socket=str(path_server),
                  mux=dict(enabled=False), stderr=sl) as (server, sp), \
            proxy(work, 'client', dict(cert=cert, sni='localhost'), server, preconnect_size=1,
                  control_socket=str(path_client), mux=dict(enabled=False, connections=16), stderr=cl) as (client, cp):
        target.bind((HOST, 0))
        target.listen()
        target.settimeout(4)
        wait_stats(cp, cl, preconnect_ready=1, dial_started=1)
        with tunnel(client, target) as (local, peer):
            wait_stats(cp, cl, preconnect_hits=1)
            for mode, proc, log in [('client', cp, cl), ('server', sp, sl)]:
                path = work / f'{mode}.json'
                cfg = json.loads(path.read_text())
                path.write_text(json.dumps(dict(cfg, mux=dict(enabled=True), max_connections=7)))
                proc.send_signal(signal.SIGHUP)
                wait_stats(proc, log, reload_failed=1, reloads=0, limit=4096)
                assert b'mux.enabled change requires restart' in os.pread(log.fileno(), 32768, 0)
                local.sendall(b'live')
                assert receive(peer, 4) == b'live'
                path.write_text(json.dumps(dict(cfg, pool_size=3, mux=dict(enabled=False, max_streams=1))))
                proc.send_signal(signal.SIGHUP)
                wait_stats(proc, log, reload_failed=1, reloads=1)
                peer.sendall(b'back')
                assert receive(local, 4) == b'back'
            for control in (path_client, path_server):
                assert not any(k.startswith('mux_') for k in call(control, b'performance'))
            # Disabled mux limits cannot restrict independent standard connections.
            with tunnel(client, target) as (other, dest):
                other.sendall(b'next')
                assert receive(dest, 4) == b'next'
                udp_roundtrip(client, HOST, socket.AF_INET)


def check_enabled(work, cert, key):
    paths = [work / 'mux-client.sock', work / 'mux-server.sock']
    with listener() as target, tempfile.TemporaryFile() as cl, tempfile.TemporaryFile() as sl, \
            proxy(work, 'server', dict(cert=cert, key=key), mux=dict(enabled=True),
                  control_socket=str(paths[1]), stderr=sl) as (port, sp), \
            proxy(work, 'client', dict(cert=cert, sni='localhost', alpn=['http/1.1']), port,
                  control_socket=str(paths[0]), mux=dict(enabled=True, connections=1), stderr=cl) as (client, cp):
        # No ssl.alpn on the server: the mux callback must still be installed.
        for path in paths:
            assert call(path, b'performance')['mux_connections'] == 0
        with tunnel(client, target) as (a, b), tunnel(client, target) as (c, d):
            for path in paths:
                p = call(path, b'performance')
                assert (p['mux_connections'], p['mux_streams']) == (1, 2), p
            for mode, proc, log in [('client', cp, cl), ('server', sp, sl)]:
                config = work / f'{mode}.json'
                saved = config.read_bytes()
                config.write_text(json.dumps(dict(json.loads(saved), mux=dict(enabled=False))))
                proc.send_signal(signal.SIGHUP)
                wait_stats(proc, log, reload_failed=1, reloads=0)
                assert b'mux.enabled change requires restart' in os.pread(log.fileno(), 32768, 0)
                config.write_bytes(saved)
                proc.send_signal(signal.SIGHUP)
                wait_stats(proc, log, reload_failed=1, reloads=1)
            a.sendall(b'first')
            d.sendall(b'second')
            assert receive(b, 5) == b'first' and receive(c, 6) == b'second'
            with tunnel(client, target) as (new, dest):
                new.sendall(b'new')
                assert receive(dest, 3) == b'new'
                assert call(paths[0], b'performance')['mux_connections'] == 2
        udp_roundtrip(client, HOST, socket.AF_INET)
        wait_stats(cp, cl, tls_ok=3, active=0)


def check_negotiation(work, cert, key):
    tls = dict(cert=cert, key=key, alpn=['http/1.1'])
    with proxy(work, 'server', tls, mux=dict(enabled=True)) as (port, _):
        context = ssl.create_default_context(cafile=cert)
        for offer, selected in [([ALPN], ALPN), ([ALPN, 'http/1.1'], 'http/1.1'), (['http/1.1'], 'http/1.1')]:
            context.set_alpn_protocols(offer)
            with socket.create_connection((HOST, port), timeout=3) as sock, \
                    context.wrap_socket(sock, server_hostname='localhost') as peer:
                assert peer.selected_alpn_protocol() == selected
                if selected == ALPN:
                    assert receive(peer, 11) == settings()


def check_no_downgrade(work, cert, key, enabled):
    # Neither a missing ALPN nor a credential rejection may trigger a plain retry.
    with listener() as target, listener() as backend, tempfile.TemporaryFile() as cl, tempfile.TemporaryFile() as sl, \
            proxy(work, 'server', dict(cert=cert, key=key), backend.getsockname()[1], stderr=sl,
                  passwords=['different'] if enabled else None, mux=dict(enabled=enabled)) as (port, sp), \
            proxy(work, 'client', dict(cert=cert, sni='localhost'), port, stderr=cl,
                  mux=dict(enabled=True, connections=1)) as (client, cp):
        with request(client, endpoint(HOST, target.getsockname()[1])) as local:
            reply(local, 1)
        wait_stats(cp, cl, active=0, dial_started=1)
        wait_stats(sp, sl, active=0, dial_started=0, fallbacks=0, tls_ok=1)
        if not enabled:
            assert b'refusing protocol downgrade' in os.pread(cl.fileno(), 32768, 0)


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    cert, key = certificate(work)
    check_config(work, cert, key)
    check_live(work, cert, key)
    check_enabled(work, cert, key)
    check_negotiation(work, cert, key)
    for enabled in (False, True):
        check_no_downgrade(work, cert, key, enabled)
