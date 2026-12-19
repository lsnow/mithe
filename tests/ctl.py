"""Exercise the standalone CLI with live instances and a local v1 test peer."""
import json
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile

from loopback import certificate, proxy

CTL = Path(sys.argv[2]).resolve()


def run(*args, code=0):
    result = subprocess.run([CTL, *args], capture_output=True, text=True, timeout=5)
    assert result.returncode == code, (args, result)
    assert 'test-password' not in result.stdout + result.stderr
    return result


def check_instance(work, mode, tls):
    path = str(work / f'{mode}.sock')
    cfg = work / f'{mode}.json'
    with tempfile.TemporaryFile() as log, proxy(work, mode, tls, control_socket=path,
            passwords=['test-password'], stderr=log) as (_, proc):
        assert run('ping', '-s', path).stdout == 'pong\n'
        assert json.loads(run('--socket', path, 'ping', '-j').stdout)['data'] == 'pong'
        status = json.loads(run('status', '--json', '-s', path).stdout)['data']
        assert status['pid'] == proc.pid and status['mode'] == mode
        assert mode in run('-s', path, 'status').stdout
        assert 'preconnect_ready' in run('stats', '-s', path).stdout
        assert '%' in run('resources', '-s', path).stdout
        perf = run('performance', '-s', path).stdout
        assert all(key in perf for key in ('accepts_per_s', 'dns_cache_checks', 'dns_queue_samples',
                                          'dial_active', 'connect_ipv4', 'connect_parallel'))
        assert 'dial_timeout_bp' not in perf and 'dns_cache_hit' not in perf
        for cmd in ('resources', 'performance'):
            assert json.loads(run(cmd, '-j', '-s', path).stdout)['data']['pid'] == proc.pid
        config = json.loads(cfg.read_text())
        cfg.write_text('{')
        assert 'reload_failed' in run('-s', path, 'reload', code=3).stderr
        result = run('-s', path, 'reload', '--json', code=3)
        assert json.loads(result.stdout)['error'] == 'reload_failed'
        cfg.write_text(json.dumps(dict(config, max_connections=37)))
        assert run('-s', path, 'reload').stdout == 'reload successful\n'
        stats = json.loads(run('stats', '-j', '-s', path).stdout)['data']
        assert (stats['reloads'], stats['reload_failed'], stats['limit']) == (1, 2, 37)
        for cmd in (('stats', 'resources') if mode == 'client' else ('performance',)):
            with subprocess.Popen([CTL, '-s', path, cmd, '--watch', '-i', '1', '--json'],
                                  stdout=subprocess.PIPE, text=True) as watch:
                try:
                    for _ in range(2):
                        assert select.select([watch.stdout], [], [], 4)[0]
                        data = json.loads(watch.stdout.readline())['data']
                        assert data['limit'] == 37 if cmd == 'stats' else data['pid'] == proc.pid
                finally:
                    watch.send_signal(signal.SIGINT)
                    assert watch.wait(timeout=3) == 0


def check_replies(work):
    path = str(work / 'mock.sock')
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(path)
        listener.listen()
        listener.settimeout(4)
        # Neither text nor JSON should round large byte counters via a double.
        number = b'18446744073709551615'
        stats = b'{"v":1,"ok":true,"data":{"tcp_up":' + number + b'}}'
        for args in ([], ['--json']):
            with subprocess.Popen([CTL, 'stats', '-s', path, *args], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as child, listener.accept()[0] as peer:
                peer.settimeout(3)
                assert peer.recv(64) == b'stats'
                peer.sendall(stats)
                out, err = child.communicate(timeout=4)
                assert child.returncode == 0 and number in out and not err, (out, err)
        for packet in [b'{', b'{"v":2,"ok":true,"data":"pong"}', b'{"v":1,"ok":true}',
                       b'{"v":1,"ok":true,"data":"bad"}', b'x' * 4097, b'bad\x00data', None]:
            with subprocess.Popen([CTL, 'ping', '-s', path, '-t', '1', '-j'], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as child, listener.accept()[0] as peer:
                peer.settimeout(3)
                assert peer.recv(64) == b'ping'
                if packet is not None:
                    peer.sendall(packet)
                out, err = child.communicate(timeout=4)
                assert child.returncode == 1 and not out and err, (out, err)
                if packet is None:
                    assert b'timeout' in err


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    assert 'Usage:' in run('--help').stdout
    version = (Path(__file__).resolve().parents[1] / 'VERSION').read_text().strip()
    assert run('-v').stdout.strip() == f'trojan-ctl {version}'
    for args in [[], ['stop'], ['reload', '--watch'], ['stats', '-i', '1'], ['stats', '-w', '-i', '0'],
                 ['ping', '-t', '61'], ['status', '-s', 'relative'], ['stats', '-s', '/' + 'x' * 107]]:
        run(*args, code=2)
    run('status', '-s', work / 'missing.sock', code=1)
    cert, key = certificate(work)
    check_instance(work, 'client', {})
    check_instance(work, 'server', dict(cert=cert, key=key))
    check_replies(work)
