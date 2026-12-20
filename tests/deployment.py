"""Exercise a staged installation using only private copies of its examples."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from benchmark import roundtrip
from loopback import HOST, certificate, tunnel, udp_roundtrip
from mux_transport import listener


def command(ctl, path, name):
    result = subprocess.check_output([ctl, '-s', path, name, '--json'], timeout=5)
    reply = json.loads(result)
    assert reply['ok'], reply
    return reply.get('data')


@contextmanager
def instance(binary, work, config):
    path = work / (config['run_type'] + '.json')
    control = Path(config['control_socket'])
    assert not control.exists()
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    subprocess.run([binary, '-t', '-c', path], cwd=work, check=True, timeout=5)
    proc = subprocess.Popen([binary, '-c', path], cwd=work)
    try:
        deadline = time.monotonic() + 5
        while not control.is_socket():
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f'{path.name} startup failed')
            time.sleep(.02)
        assert command(binary.with_name('trojan-ctl'), control, 'status')['pid'] == proc.pid
        yield control
    finally:
        proc.terminate()
        try:
            status = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        assert status == 0 and not control.exists(), (path, status)


def check_deployment(binary, examples):
    ctl = binary.with_name('trojan-ctl')
    server, client = [json.loads((examples / f'{role}.json.example').read_text())
                      for role in ('server', 'client')]
    with tempfile.TemporaryDirectory() as tmp, listener() as target, listener() as fallback:
        work = Path(tmp)
        cert, key = certificate(work)
        password = os.urandom(24).hex()
        # Keep the installed TLS, ALPN, pool and timeout policies unchanged.
        with socket.socket() as first, socket.socket() as second:
            for config, sock in ((server, first), (client, second)):
                assert config['mux']['enabled'] is False
                sock.bind((HOST, 0))
                config.update(local_addr=HOST, local_port=sock.getsockname()[1], remote_addr=HOST,
                              password=[password], control_socket=str(work / (config['run_type'] + '.sock')))
        server['remote_port'] = fallback.getsockname()[1]
        server['ssl'].update(cert=cert, key=key)
        client['remote_port'] = server['local_port']
        client['ssl'].update(cert=cert, sni='localhost')
        port = client['local_port']
        # Standard baseline, server-first rollout, client-first rollback. Keep
        # the upgraded listener running across the three client restarts.
        for enabled in (False, True, False):
            server['mux']['enabled'] = enabled
            with instance(binary, work, server) as sp:
                for active in ((False, True, False) if enabled else (False,)):
                    client['mux']['enabled'] = active
                    with instance(binary, work, client) as cp, tunnel(port, target) as pair:
                        roundtrip(pair, os.urandom(16385))
                        udp_roundtrip(port, HOST, socket.AF_INET)
                        for path, mode in ((cp, active), (sp, enabled)):
                            metrics = command(ctl, path, 'performance')
                            assert ('mux_streams' in metrics) == mode, metrics
                            if mode:
                                assert metrics['mux_streams'] == int(active), metrics
                                assert metrics['mux_streams_failed'] == 0, metrics
                        if active:
                            for path in (cp, sp):
                                command(ctl, path, 'reload')
                            with tunnel(port, target) as new:
                                roundtrip(new, b'new generation')
                                roundtrip(pair, b'old generation')
                assert command(ctl, sp, 'stats')['fallbacks'] == 0
    print('Installed examples: TCP/UDP, mux rollout, reload and rollback OK', flush=True)
