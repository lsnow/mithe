"""Local WebUI bridge, one-time login and managed child lifecycle."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import subprocess
import tempfile
import time

from loopback import BINARY, HOST, free_port, proxy, receive, run_case

TOKEN = secrets.token_hex(32)
AUTH = {'Authorization': 'Bearer ' + TOKEN}


@contextmanager
def bridge(binary, path, key, writable):
    port = free_port()
    origin = f'http://{HOST}:{port}'

    def request(route, code=200, method='GET', headers=AUTH, body=None):
        conn = HTTPConnection(HOST, port, timeout=5)
        try:
            conn.request(method, route, body, headers)
            response = conn.getresponse()
            data = response.read()
            assert response.status == code, (route, response.status, data[:100])
            assert response.getheader('Cache-Control') == 'no-store'
            assert 'frame-ancestors' in response.getheader('Content-Security-Policy')
            assert not response.getheader('Access-Control-Allow-Origin')
            assert TOKEN.encode() not in data and b'test-password' not in data
            if code == 200 and route.startswith('/api/'):
                assert bool(response.getheader('X-Reload-Allowed')) == writable
                return json.loads(data)
            return data
        finally:
            conn.close()

    args = [binary, '-s', path, '-k', key, '-p', str(port)]
    if writable:
        args.append('--allow-reload')
    with subprocess.Popen(args, stderr=subprocess.PIPE) as proc:
        try:
            for _ in range(100):
                try:
                    assert b'/app.js' in request('/', headers={})
                    break
                except ConnectionRefusedError:
                    assert proc.poll() is None, proc.stderr.read()
                    time.sleep(.02)
            else:
                raise TimeoutError('WebUI startup')
            yield request, dict(AUTH, Origin=origin)
        finally:
            proc.terminate()
            assert proc.wait(timeout=6) == 0
            assert TOKEN.encode() not in proc.stderr.read()


def check_bridge(binary):
    binary = Path(binary).resolve()
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        path, key = work / 'control.sock', work / 'key'
        for value, mode in [(TOKEN, 0o644), ('bad', 0o600), ('x'*64, 0o600), (TOKEN+'\x00', 0o600)]:
            key.write_text(value)
            key.chmod(mode)
            result = subprocess.run([binary, '-k', key], timeout=3, capture_output=True)
            assert result.returncode == 1 and TOKEN.encode() not in result.stderr
        key.write_text(TOKEN + '\n')
        with bridge(binary, path, key, False) as (request, post):
            request('/api/login', 401, 'POST', post)
            request('/api/logout', 200, 'POST', post)
            request('/api/stats', 502)
            request('/api/reload', 403, 'POST', post)
            for asset in ['/app.js', '/style.css']:
                assert request(asset, headers={}) == (Path(__file__).resolve().parents[1]/'web'/asset[1:]).read_bytes()
        with proxy(work, 'client', {}, control_socket=str(path), passwords=['test-password']) as (_, proc), \
                bridge(binary, path, key, True) as (request, post):
            for route in ('/api/stats', '/api/status', '/api/resources', '/api/performance', '/api/reload'):
                method = 'POST' if route.endswith('reload') else 'GET'
                request(route, 401, method, {})
                request(route, 401, method, {'Authorization':'Bearer ' + '0'*64})
                request(route, 403, method, dict(AUTH, Origin='https://example.invalid'))
                request(route, 403, method, dict(AUTH, Host='example.invalid'))
            request('/api/reload', 405)
            request('/api/status', 405, 'POST', post)
            request('/api/reload', 403, 'POST')
            request('/api/reload', 400, 'POST', post, b'body')
            request('/api/stats?arg=value', 400)
            request('/api/unknown', 404)
            assert request('/api/status')['data']['pid'] == proc.pid
            for route in ('/api/resources', '/api/performance'):
                request(route, 405, 'POST', post)
                assert request(route)['data']['pid'] == proc.pid
            assert request('/api/resources')['data']['threads'] >= 1
            perf = request('/api/performance')['data']
            assert not any(key.startswith('mux_') for key in perf)
            assert {'connect_samples', 'dial_samples', 'dial_timeouts', 'dns_cache_checks', 'dns_queue_samples',
                    'dns_negative_hits', 'connect_ipv6', 'connect_parallel', 'connect_cancelled'} <= perf.keys()
            assert not {'dns_cache_hit_bp', 'dial_timeout_bp', 'dial_avg_us'} & perf.keys()
            stats = request('/api/stats')['data']
            assert stats['reloads'] == stats['reload_failed'] == 0
            assert {'tfo_attempts', 'tls_ok', 'preconnect_ready', 'tcp_up', 'tls12', 'tls13',
                    'tls_aes128_gcm', 'group_p256', 'verify_expired', 'peer_expiring'} <= stats.keys()
            assert stats['verify_chain_enabled'] == stats['verify_name_enabled'] == 1
            cfg = work / 'client.json'
            config = json.loads(cfg.read_text())
            cfg.write_text('{')
            assert request('/api/reload', 200, 'POST', post)['error'] == 'reload_failed'
            cfg.write_text(json.dumps(dict(config, max_connections=77)))
            assert request('/api/reload', 200, 'POST', post)['ok']
            stats = request('/api/stats')['data']
            assert (stats['reloads'], stats['reload_failed'], stats['limit']) == (1, 1, 77)


def link(proc, http):
    assert select.select([proc.stdout], [], [], 6)[0], 'no login URL'
    line = proc.stdout.readline().decode().strip()
    match = re.fullmatch(rf'http://127\.0\.0\.1:{http}/#login=([a-f0-9]{{64}})', line)
    assert match, 'missing or malformed login URL'
    return match[1]


def api(http, cmd, token, origin=True, method=None):
    headers = {'Authorization': 'Bearer ' + token}
    if origin:
        headers['Origin'] = f'http://{HOST}:{http}' if origin is True else origin
    conn = HTTPConnection(HOST, http, timeout=5)
    try:
        conn.request(method or ('GET' if cmd in ['status', 'stats'] else 'POST'), '/api/'+cmd, headers=headers)
        res = conn.getresponse()
        body = res.read()
        assert res.getheader('Cache-Control') == 'no-store' and token.encode() not in body
        return res.status, json.loads(body)
    finally:
        conn.close()


@contextmanager
def running(args, env=None):
    with tempfile.TemporaryFile() as log, subprocess.Popen(args, stdout=subprocess.PIPE, stderr=log, env=env) as proc:
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                rc = proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            log.seek(0)
            output = log.read()
            assert not re.search(rb'[0-9a-f]{64}|#login=', output), 'credentials in diagnostics'
            assert rc == 0, output


def check_standalone(work, binary, expiry):
    path = work / '.config/trojan/control.sock'
    path.parent.mkdir(parents=True)
    env = dict(os.environ, HOME=str(work), XDG_RUNTIME_DIR=str(work))
    http = free_port()
    args = [binary, '--no-browser', '-p', str(http)]
    with proxy(work, 'client', {}, control_socket=str(path)) as (_, core), running(args, env) as web:
        ticket = link(web, http)
        assert api(http, 'status', ticket)[0] == 401
        assert api(http, 'login', ticket, method='GET')[0] == 405
        assert api(http, 'login', ticket, origin=False)[0] == 403
        assert api(http, 'login', ticket, origin='https://example.invalid')[0] == 403
        assert api(http, 'login', '0'*64)[0] == 401
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: api(http, 'login', ticket), range(8)))
        assert sorted(code for code, _ in results) == [200] + [401]*7
        token = next(body['token'] for code, body in results if code == 200)
        assert api(http, 'status', token)[1]['data']['pid'] == core.pid
        assert api(http, 'reload', token)[0] == 403
        web.send_signal(signal.SIGUSR1)
        old = link(web, http)
        web.send_signal(signal.SIGUSR1)
        new = link(web, http)
        assert api(http, 'login', old)[0] == 401
        assert api(http, 'status', token)[0] == 200
        replacement = api(http, 'login', new)[1]['token']
        assert api(http, 'status', token)[0] == 401
        assert api(http, 'logout', replacement, origin=False)[0] == 403
        assert api(http, 'logout', replacement)[0] == 200
        assert api(http, 'stats', replacement)[0] == 401
        if expiry:
            web.send_signal(signal.SIGUSR1)
            expired = link(web, http)
            time.sleep(61)
            assert api(http, 'login', expired)[0] == 401
        # Do not silently pick a client or server when both paths exist.
        second = work / 'trojan-c/control.sock'
        second.parent.mkdir()
        with proxy(work, 'client', {}, control_socket=str(second)):
            check = subprocess.run([binary, '--no-browser', '-p', str(free_port())], env=env, capture_output=True, timeout=4)
            assert check.returncode and b'multiple control sockets' in check.stderr and not check.stdout


def check_desktop(work, binary):
    if os.geteuid() == 0:
        return  # Root never auto-launches a browser.
    # Stub only the desktop dispatcher. No credential may be passed in argv.
    marker = work / 'launch'
    opener = work / 'xdg-open'
    opener.write_text('#!/bin/sh\nprintf "%s" "$*" > "$MARKER"\n')
    opener.chmod(0o700)
    env = dict(os.environ, DISPLAY=':0', PATH=str(work), MARKER=str(marker))
    http = free_port()
    with running([binary, '-s', work/'ctrl', '-p', str(http)], env) as web:
        deadline = time.monotonic() + 4
        while not marker.exists() or not marker.stat().st_size:
            assert time.monotonic() < deadline
            time.sleep(.02)
        path = Path(marker.read_text())
        assert path.name == 'login.html' and path.parent.stat().st_mode & 0o777 == 0o700
        assert path.stat().st_mode & 0o777 == 0o600
        ticket = re.search(r'#login=([a-f0-9]{64})', path.read_text())[1]
        assert api(http, 'login', ticket)[0] == 200
        assert not path.parent.exists() and not select.select([web.stdout], [], [], 0)[0]


def check_managed(work):
    http, socks = free_port(), free_port()
    while http == socks:
        socks = free_port()
    config = dict(run_type='client', local_addr=HOST, local_port=socks, remote_addr=HOST,
                  remote_port=443, password=['local-test'], ssl={})
    cfg = work / 'managed.json'
    cfg.write_text(json.dumps(config))
    args = [BINARY, '-c', cfg, '--web', '--web-port', str(http), '--no-browser', '--allow-reload']
    with running(args) as core:
        token = api(http, 'login', link(core, http))[1]['token']
        child = int(Path(f'/proc/{core.pid}/task/{core.pid}/children').read_text().strip())
        argv = Path(f'/proc/{child}/cmdline').read_bytes().split(b'\0')
        path = Path(os.fsdecode(argv[argv.index(b'-s')+1]))
        assert path.is_socket() and path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700
        assert json.loads(cfg.read_text()) == config
        cfg.write_text(json.dumps(dict(config, max_connections=31)))
        assert api(http, 'reload', token)[1]['ok']
        assert api(http, 'stats', token)[1]['data']['limit'] == 31
        cfg.write_text(json.dumps(dict(config, control_socket=str(work/'other.sock'))))
        assert not api(http, 'reload', token)[1]['ok']
    assert not Path(f'/proc/{child}').exists() and not path.parent.exists()
    # A configured socket must still be used, and closing the UI must not stop the core.
    with running(args) as core:
        ticket = link(core, http)
        assert api(http, 'status', token)[0] == 401
        assert api(http, 'login', ticket)[0] == 200
        assert (work/'other.sock').is_socket()
        child = int(Path(f'/proc/{core.pid}/task/{core.pid}/children').read_text().strip())
        os.kill(child, signal.SIGTERM)
        deadline = time.monotonic() + 4
        while Path(f'/proc/{child}').exists():
            assert time.monotonic() < deadline
            time.sleep(.05)
        with socket.create_connection((HOST, socks), timeout=3) as sock:
            sock.sendall(b'\x05\x01\x00')
            assert receive(sock, 2) == b'\x05\x00'
    assert not (work/'other.sock').exists()
    with socket.socket() as occupied:
        occupied.bind((HOST, 0))
        occupied.listen()
        args[args.index('--web-port')+1] = str(occupied.getsockname()[1])
        result = subprocess.run(args, capture_output=True, timeout=8)
        assert result.returncode and b'cannot start loopback' in result.stderr and not result.stdout
        assert not (work/'other.sock').exists()


def check_login(binary, option=None):
    if option not in (None, '--expiry'):
        raise ValueError(option)
    binary = Path(binary).resolve()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        check_standalone(root, binary, option)
        check_desktop(root, binary)
        check_managed(root)


if __name__ == '__main__':
    run_case(bridge=check_bridge, login=check_login)
