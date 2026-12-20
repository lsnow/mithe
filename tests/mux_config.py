"""Reserved mux configuration must not alter standard TCP, UDP or reloads."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
from unittest.mock import patch

from control import call
from loopback import BINARY, HOST, certificate, proxy, receive, tunnel, udp_roundtrip, wait_stats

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
        for startup in (False, True):
            error = check(dict(base, mux=dict(enabled=True)), startup=startup)
            assert b'mux.enabled' in error and b'not supported' in error, error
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
                local.sendall(b'live')
                assert receive(peer, 4) == b'live'
                path.write_text(json.dumps(dict(cfg, pool_size=3, mux=dict(enabled=False, max_streams=1))))
                proc.send_signal(signal.SIGHUP)
                wait_stats(proc, log, reload_failed=1, reloads=1)
                peer.sendall(b'back')
                assert receive(local, 4) == b'back'
            for control in (path_client, path_server):
                assert not any(k.startswith('mux_') for k in call(control, b'performance'))
            # The reserved stream limit cannot restrict independent standard connections.
            with tunnel(client, target) as (other, dest):
                other.sendall(b'next')
                assert receive(dest, 4) == b'next'
                udp_roundtrip(client, HOST, socket.AF_INET)


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    cert, key = certificate(work)
    check_config(work, cert, key)
    check_live(work, cert, key)
