"""Exercise the optional HTTP bridge against a real local control socket."""
from contextlib import contextmanager
from http.client import HTTPConnection
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

from loopback import HOST, proxy

WEB = Path(sys.argv[2]).resolve()
TOKEN = secrets.token_hex(32)
AUTH = {'Authorization': 'Bearer ' + TOKEN}


@contextmanager
def running(path, key, writable):
    with socket.socket() as reserve:
        reserve.bind((HOST, 0))
        port = reserve.getsockname()[1]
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

    args = [WEB, '-s', path, '-k', key, '-p', str(port)]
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


with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    path, key = work / 'control.sock', work / 'key'
    for value, mode in [(TOKEN, 0o644), ('bad', 0o600), ('x'*64, 0o600), (TOKEN+'\x00', 0o600)]:
        key.write_text(value)
        key.chmod(mode)
        result = subprocess.run([WEB, '-k', key], timeout=3, capture_output=True)
        assert result.returncode == 1 and TOKEN.encode() not in result.stderr
    key.write_text(TOKEN + '\n')
    with running(path, key, False) as (request, post):
        request('/api/login', 401, 'POST', post)
        request('/api/logout', 200, 'POST', post)
        request('/api/stats', 502)
        request('/api/reload', 403, 'POST', post)
        for asset in ['/app.js', '/style.css']:
            assert request(asset, headers={}) == (Path(__file__).resolve().parents[1]/'web'/asset[1:]).read_bytes()
    with proxy(work, 'client', {}, control_socket=str(path), passwords=['test-password']) as (_, proc), \
            running(path, key, True) as (request, post):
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
