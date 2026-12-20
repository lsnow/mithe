"""Management socket lifecycle, local protocol and live proxy regression checks."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import time

from loopback import (BINARY, HOST, associate, certificate, fd_count, proxy, read_stats,
                      receive, request, tunnel, wait_stats)


def connect(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    sock.settimeout(4)
    sock.connect(str(path))
    return sock


def call(path, command, error=None):
    with connect(path) as sock:
        sock.sendall(command)
        packet = sock.recv(4096)
        assert b'local-test-secret' not in packet and b'password' not in packet, packet
        assert sock.recv(1) == b''
    result = json.loads(packet)
    assert result['v'] == 1 and result['ok'] == (error is None), result
    if error:
        assert result['error'] == error, result
    return result.get('data')


def startup_failure(work, path):
    cfg = work / 'bad.json'
    cfg.write_text(json.dumps(dict(run_type='client', remote_addr=HOST,
                                   password=['test'], control_socket=str(path))))
    result = subprocess.run([BINARY, '-c', cfg], capture_output=True, timeout=4)
    assert result.returncode == 1 and b'control' in result.stderr, result.stderr


def check(work):
    client_path, server_path = work / 'client.sock', work / 'server.sock'
    client_path.write_text('do not replace')
    startup_failure(work, client_path)
    assert client_path.read_text() == 'do not replace'
    client_path.unlink()
    unsafe = work / 'unsafe'
    unsafe.mkdir()
    unsafe.chmod(0o777)
    startup_failure(work, unsafe / 'test.sock')
    assert not list(unsafe.iterdir())
    cert, key = certificate(work)
    passwords = ['local-test-secret']
    with socket.socket() as target, tempfile.TemporaryFile() as log, \
            proxy(work, 'server', dict(cert=cert, key=key), passwords=passwords,
                  control_socket=str(server_path)) as (server, sp), \
            proxy(work, 'client', dict(cert=cert, sni='localhost'), server, passwords=passwords,
                  control_socket=str(client_path), stderr=log) as (client, cp):
        for path, proc, mode in [(server_path, sp, 'server'), (client_path, cp, 'client')]:
            assert path.is_socket() and stat.S_IMODE(path.stat().st_mode) == 0o600
            assert call(path, b'ping') == 'pong'
            status = call(path, b'status')
            assert status['pid'] == proc.pid and status['mode'] == mode and status['state'] == 'running'
            assert 'version' in status and status['uptime_s'] >= 0
            r = call(path, b'resources')
            assert r['pid'] == proc.pid and r['rss_kib'] > 0 and r['threads'] >= 1, r
            assert r['virtual_kib'] >= r['rss_kib'] and r['peak_rss_kib'] >= r['rss_kib']
            assert 0 < r['fds'] <= r['fd_limit'] and r['cpu_us'] >= 0
            assert r == call(path, b'resources'), 'repeated reads must use the cached sample'
            p = call(path, b'performance')
            assert p['tcp_active'] == p['udp_active'] == 0 and 'connect_avg_us' not in p
            assert 'preconnect_hit_bp' not in p and 'connect_failure_bp' not in p
            assert p['dial_started'] == p['dial_active'] == p['dial_samples'] == 0
            assert not {'dial_avg_us', 'dial_timeout_bp', 'dns_cache_hit_bp', 'dns_merge_bp'} & p.keys()
        startup_failure(work, client_path)
        for cmd in [b'stop', b'reload config.json', b'PING', b'ping\n']:
            call(client_path, cmd, 'unknown_command')
        for cmd in [b'reload\0ignored', b'x' * 1024]:
            call(client_path, cmd, 'bad_request')
        target.bind((HOST, 0))
        target.listen()
        target.settimeout(4)
        with tunnel(client, target, host='localhost') as (a, b):
            a.sendall(b'hello')
            assert receive(b, 5) == b'hello'
            data = call(client_path, b'stats')
            assert data['active'] == 1 and data['tcp_up'] == 5 and data['reloads'] == 0, data
            line = next(s for s in read_stats(cp, log).splitlines() if s.startswith(b'stats '))
            assert set(data) == {p.split('=')[0] for p in line.decode().split()[1:]}
            time.sleep(1.05)
            for path in (client_path, server_path):
                r = call(path, b'resources')
                assert r['active'] == 1 and r['rss_per_active_bytes'] == r['rss_kib'] * 1024, r
                p = call(path, b'performance')
                assert p['tcp_active'] == 1 and p['tcp_up_bytes_s'] > 0 and p['accepts_milli_s'] > 0, p
                assert p['tls_samples'] == p['connect_samples'] == 1 and p['connect_failure_bp'] == 0
                assert p['tls_max_us'] == p['tls_avg_us'] and p['connect_max_us'] == p['connect_avg_us']
                assert p['dns_samples'] == p['dns_lookups'] == int(path == server_path), p
                assert p['dial_started'] == p['dial_samples'] == p['connect_ipv4'] == 1
                assert p['dial_active'] == p['dial_timeout_bp'] == p['connect_ipv6'] == 0
                assert p['dial_max_us'] == p['dial_avg_us'] >= p['connect_avg_us']
                if path == client_path:
                    assert p['dial_avg_us'] >= p['tls_avg_us'] and 'dns_cache_hit_bp' not in p
                else:
                    assert p['dns_cache_hit_bp'] == 0 and p['dial_avg_us'] >= p['dns_avg_us']
                assert all(isinstance(v, int) and v >= 0 for v in p.values())
            cfg = work / 'client.json'
            config = json.loads(cfg.read_text())
            cfg.write_text('{')
            call(client_path, b'reload', 'reload_failed')
            cfg.write_text(json.dumps(dict(config, control_socket=str(work / 'new.sock'))))
            call(client_path, b'reload', 'reload_failed')
            assert not (work / 'new.sock').exists()
            assert call(client_path, b'stats')['limit'] == 4096
            cfg.write_text(json.dumps(dict(config, max_connections=7)))
            call(client_path, b'reload')
            call(server_path, b'reload')
            data = call(client_path, b'stats')
            assert (data['limit'], data['reloads'], data['reload_failed']) == (7, 1, 2), data
            before = fd_count(cp)
            with ThreadPoolExecutor(max_workers=8) as pool:
                replies = list(pool.map(lambda _: call(client_path, b'ping'), range(100)))
                assert replies == ['pong'] * 100
            with ExitStack() as clients:
                idle = [clients.enter_context(connect(client_path)) for _ in range(16)]
                deadline = time.monotonic() + 2
                while fd_count(cp) != before + len(idle):
                    assert time.monotonic() < deadline
                    time.sleep(.01)
                b.sendall(b'live')
                assert receive(a, 4) == b'live'
                assert all(s.recv(1) == b'' for s in idle)
            assert call(client_path, b'ping') == 'pong'
            assert fd_count(cp) == before
        with associate(client):
            assert call(client_path, b'performance')['udp_active'] == 1
        # A refused loopback dial counts as one failure, not one per retry.
        with socket.socket() as unused, socket.create_connection((HOST, client), timeout=4) as sock:
            unused.bind((HOST, 0))
            request(sock, unused.getsockname()[1])
            assert receive(sock, 10)[:2] == b'\x05\x00' and sock.recv(1) == b''
        p = call(server_path, b'performance')
        assert p['connect_samples'] == p['connect_failed'] == 1 and p['connect_failure_bp'] == 5000, p
        assert p['tcp_active'] == 0 and p['dns_samples'] == 1
        assert p['dial_started'] == 2 and p['dial_active'] == 0 and p['dial_samples'] == 1
        # Cleanup must not remove a different file at the old pathname.
        server_path.unlink()
        server_path.write_text('replacement')
    assert not client_path.exists()
    assert server_path.read_text() == 'replacement'


def check_monitor(work):
    cert, key = certificate(work)
    path = work / 'metrics.sock'
    with socket.socket() as target, tempfile.TemporaryFile() as log, \
            proxy(work, 'server', dict(cert=cert, key=key, session_ticket=True)) as (server, _), \
            proxy(work, 'client', dict(cert=cert, sni='localhost', session_ticket=True), server,
                  control_socket=str(path), preconnect_size=1, preconnect_timeout=30, stderr=log) as (client, proc):
        target.bind((HOST, 0))
        target.listen()
        target.settimeout(4)
        wait_stats(proc, log, preconnect_ready=1)
        first = call(path, b'resources')
        with tunnel(client, target) as (a, b):
            chunk = bytes(16384)
            for _ in range(64):
                a.sendall(chunk)
                assert receive(b, len(chunk)) == chunk
                b.sendall(chunk)
                assert receive(a, len(chunk)) == chunk
            wait_stats(proc, log, preconnect_ready=1, preconnect_hits=1)
            time.sleep(1.05)
            p = call(path, b'performance')
            assert p['preconnect_hit_bp'] == 10000 and p['tcp_active'] == 1, p
            assert p['tls_samples'] == 2 and p['tls_resumed_bp'] == 5000, p
            assert p['dial_started'] == p['dial_samples'] == 2 and p['dial_active'] == 0
            assert p['tls_offer_hit_bp'] == 10000 and p['window_ms'] >= 1000, p
            for key in ('tcp_up_bytes_s', 'tcp_down_bytes_s'):
                assert abs(p[key] * p['window_ms'] / 1000 - 1048576) < 2048, p
            r = call(path, b'resources')
            assert r['cpu_us'] > first['cpu_us'] and r['sample_ms'] > first['sample_ms']
            assert r['peak_rss_kib'] >= max(first['peak_rss_kib'], r['rss_kib'])


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp))
        check_monitor(Path(tmp))
