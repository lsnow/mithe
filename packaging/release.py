"""Build tested Linux release archives locally. No Git checkout or network required."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMMON = ['LICENSE', 'THIRD_PARTY_NOTICES', 'VERSION', 'README.md',
          'client.json.example', 'server.json.example']
SOURCE = COMMON + [
    'Makefile', 'meson.build', 'meson_options.txt', 'sources.txt', 'trojan.h', 'udp.h', 'sjson.h',
    'packaging/release.py', 'packaging/trojan-c@.service.in', 'packaging/trojan-c.conf',
    'tests/benchmark.py', 'tests/install.py', 'tests/interop.py', 'tests/loopback.py',
    'tests/mock_dns.c', 'tests/security.py', 'tests/tls_policy.py', 'tests/reload.py', 'tests/resumption.py',
    'tests/preconnect.py', 'tests/control.py', 'tests/ctl.py', 'ctl.c',
    'tests/mock_tfo.c', 'tests/tfo.py', 'control_client.c', 'control_client.h',
    'web.c', 'web_auth.c', 'web_auth.h', 'web/embed.py', 'web/index.html', 'web/style.css',
    'web/app.js', 'tests/web.py', 'tests/web_login.py',
]


def archive(out, name, src, paths, epoch):
    # Only ordinary files from the manifest. Never recurse into a working tree.
    path = out / f'{name}.tar.gz'
    with path.open('wb') as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=epoch) as gz, \
            tarfile.open(fileobj=gz, mode='w|') as tar:
        for rel in sorted(paths):
            item = src / rel
            if not item.is_file() or item.is_symlink() or not item.resolve().is_relative_to(src):
                raise ValueError(f'Invalid release input: {rel}')
            info = tarfile.TarInfo(f'{name}/{rel}')
            info.size = item.stat().st_size
            info.mtime = epoch
            info.mode = 0o755 if rel in ('trojan', 'trojan-ctl') else 0o644
            with item.open('rb') as stream:
                tar.addfile(info, stream)
    return path


def architecture(binary):
    with binary.open('rb') as stream:
        header = stream.read(20)
    if header[:4] != b'\x7fELF' or header[5] != 1:
        raise ValueError('Expected a little-endian Linux ELF binary')
    machine = int.from_bytes(header[18:20], 'little')
    return {(2, 62): 'x86_64', (1, 3): 'i686', (2, 183): 'aarch64',
            (2, 243): 'riscv64'}[header[4], machine]


def build(source, work, out, version, compiler, epoch):
    with tarfile.open(source) as tar:
        tar.extractall(work, filter='data')
    src = work / f'trojan-c-{version}-src'
    env = os.environ.copy()
    for key in ('MAKEFLAGS', 'MFLAGS', 'MAKEOVERRIDES', 'MAKELEVEL'):
        env.pop(key, None)
    subprocess.run(['make', '-s', '-j4', f'CC={compiler}', 'test'], cwd=src, env=env, check=True)
    arch = architecture(src / 'trojan')
    name = f'trojan-c-{version}-linux-{arch}'
    if (out / f'{name}.tar.gz').exists():
        raise ValueError(f'Duplicate architecture: {arch}')
    result = archive(out, name, src, COMMON + ['trojan', 'trojan-ctl'], epoch)
    with tarfile.open(result) as tar:
        tar.extractall(work, filter='data')
    binary = work / name / 'trojan'
    for exe in (binary, binary.with_name('trojan-ctl')):
        if architecture(exe) != arch or subprocess.check_output([exe, '-v'], text=True).strip() != f'{exe.name} {version}':
            raise ValueError(f'{exe.name} architecture or version mismatch')
    subprocess.run([binary, '-t', '-c', binary.parent / 'client.json.example'], check=True)
    print(f'Validated {result.name}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--also-i686', action='store_true', help='also build and run the x86 multilib tests')
    parser.add_argument('--output', type=Path, default=ROOT / 'dist')
    args = parser.parse_args()
    if os.environ.get('PYTHONOPTIMIZE') or not __debug__:
        parser.error('release tests require Python assertions')
    version = (ROOT / 'VERSION').read_text().strip()
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?', version):
        parser.error('invalid VERSION')
    files = (ROOT / 'sources.txt').read_text().split()
    if not all(re.fullmatch(r'[a-z0-9_]+\.c', f) for f in files):
        parser.error('invalid source manifest')
    epoch = int(os.environ.get('SOURCE_DATE_EPOCH', '0'))
    dest = args.output.resolve() / version
    if dest.exists():
        parser.error(f'{dest} already exists; use --output to select a new directory')
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        work = Path(tmp)
        out = work / 'artifacts'
        out.mkdir()
        source = archive(out, f'trojan-c-{version}-src', ROOT, SOURCE + files, epoch)
        cc = os.environ.get('CC', 'gcc')
        build(source, work / 'native', out, version, cc, epoch)
        if args.also_i686:
            build(source, work / 'multilib', out, version, cc + ' -m32 -march=i686', epoch)
        with (out / 'SHA256SUMS').open('w') as sums:
            for path in sorted(out.glob('*.tar.gz')):
                print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name, sep='  ', file=sums)
        subprocess.run(['sha256sum', '-c', 'SHA256SUMS'], cwd=out, check=True)
        out.rename(dest)
    print(f'Release ready: {dest}')


if __name__ == '__main__':
    main()
