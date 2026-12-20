"""Exercise real Make and Meson installs under isolated staging directories."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from deployment import check_deployment

ROOT = Path(__file__).resolve().parents[1]
WEB = os.environ.get('WITH_WEB') == '1'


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


with tempfile.TemporaryDirectory() as tmp:
    for tool in ['make', 'meson']:
        for enabled in [False, True]:
            exercise(Path(tmp), tool, enabled)
