"""Exercise real Make and Meson installs under isolated staging directories."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

from loopback import HOST, certificate, listener, roundtrip, tunnel, udp_roundtrip

ROOT = Path(__file__).resolve().parents[1]
WEB = os.environ.get('WITH_WEB') == '1'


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


def run(*command, cwd=ROOT, **environment):
    subprocess.run(command, cwd=cwd, env={**os.environ, **environment}, check=True)


def check(root, prefix, systemd):
    base = root / prefix.lstrip('/')
    binary = base / 'bin/trojan'
    examples = base / 'share/trojan/examples'
    unit = base / 'lib/systemd/system/trojan-c@.service'
    users = base / 'lib/sysusers.d/trojan-c.conf'
    assert binary.is_file() and os.access(binary, os.X_OK)
    version = (ROOT / 'VERSION').read_text().strip()
    ctl = binary.with_name('trojan-ctl')
    web = binary.with_name('trojan-web')
    assert web.exists() == WEB
    for exe in ([binary, ctl, web] if WEB else [binary, ctl]):
        assert subprocess.check_output([exe, '-v'], text=True).strip() == f'{exe.name} {version}'
    notices = {base / 'share/licenses/trojan-c' / name for name in ['LICENSE', 'THIRD_PARTY_NOTICES']}
    for path in notices:
        assert path.read_bytes() == (ROOT / path.name).read_bytes()
    run(binary, '-t', '-c', examples / 'client.json.example')
    for mode in ['client', 'server']:
        path = f'{mode}.json.example'
        assert (examples / path).read_bytes() == (ROOT / path).read_bytes()
    check_deployment(binary, examples)
    assert unit.exists() == systemd
    assert not users.exists()
    if systemd:
        assert f'ExecStart="{prefix}/bin/trojan"' in unit.read_text()
        assert str(root) not in unit.read_text()
        settings = unit.read_text().splitlines()
        assert not any(line.strip().startswith(('User=', 'Group=')) for line in settings)
        for setting in ('RuntimeDirectory=trojan-c-%i', 'RuntimeDirectoryMode=0700',
                        'ExecReload=/bin/kill -HUP $MAINPID', 'NoNewPrivileges=yes',
                        'LimitCORE=0', 'MemoryDenyWriteExecute=yes', 'RestrictNamespaces=yes',
                        'ProtectKernelLogs=yes', 'ProtectClock=yes', 'ProtectHostname=yes',
                        'RestrictRealtime=yes', 'CoredumpFilter=0x0'):
            assert setting in settings, setting
        if shutil.which('systemd-analyze'):
            # The empty staging root has no system utilities of its own.
            (root / 'bin').mkdir(exist_ok=True)
            shutil.copy2(shutil.which('kill'), root / 'bin/kill')
            run('systemd-analyze', f'--root={root}', '--man=no', '--generators=no',
                '--recursive-errors=no', 'verify', 'trojan-c@client.service', 'trojan-c@server.service')
    return {binary, ctl, web, examples / 'client.json.example', examples / 'server.json.example', unit, users} | notices


def exercise(tmp, builder, systemd):
    prefix = '/usr' if systemd else '/opt/myth'
    root = tmp / f'{builder}-{systemd}'
    config = root / 'etc/trojan-c/server.json'
    config.parent.mkdir(parents=True)
    config.write_text('preserve me')
    if builder == 'make':
        args = ['make', '-s', '-j2', f'PREFIX={prefix}', f'DESTDIR={root}', f'WITH_SYSTEMD={int(systemd)}']
        args.append(f'WITH_WEB={int(WEB)}')
        run(*args, 'install')
        paths = check(root, prefix, systemd)
        run(*args, 'uninstall')
    else:
        build = tmp / f'build-{systemd}'
        run('meson', 'setup', build, ROOT, f'--prefix={prefix}', f'-Dsystemd={str(systemd).lower()}',
            f'-Dweb={str(WEB).lower()}')
        run('meson', 'install', '-C', build, '--destdir', root)
        paths = check(root, prefix, systemd)
        run('ninja', '-C', build, 'uninstall', DESTDIR=str(root))
    assert not any(p.exists() for p in paths), f'{builder} left installed files'
    assert config.read_text() == 'preserve me'
    print(f'{builder}: install/uninstall OK ({prefix}, systemd={systemd})', flush=True)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        for tool in ['make', 'meson']:
            for enabled in [False, True]:
                exercise(Path(tmp), tool, enabled)
