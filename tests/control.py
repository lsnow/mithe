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

from loopback import BINARY, HOST, certificate, fd_count, proxy, read_stats, receive, tunnel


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
        startup_failure(work, client_path)
        for cmd in [b'stop', b'reload config.json', b'PING', b'ping\n']:
            call(client_path, cmd, 'unknown_command')
        for cmd in [b'reload\0ignored', b'x' * 1024]:
            call(client_path, cmd, 'bad_request')
        target.bind((HOST, 0))
        target.listen()
        target.settimeout(4)
        with tunnel(client, target) as (a, b):
            a.sendall(b'hello')
            assert receive(b, 5) == b'hello'
            data = call(client_path, b'stats')
            assert data['active'] == 1 and data['tcp_up'] == 5 and data['reloads'] == 0, data
            line = next(s for s in read_stats(cp, log).splitlines() if s.startswith(b'stats '))
            assert set(data) == {p.split('=')[0] for p in line.decode().split()[1:]}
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
        # Cleanup must not remove a different file at the old pathname.
        server_path.unlink()
        server_path.write_text('replacement')
    assert not client_path.exists()
    assert server_path.read_text() == 'replacement'


with tempfile.TemporaryDirectory() as tmp:
    check(Path(tmp))
