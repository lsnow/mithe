"""Local configuration, authentication, admission and shutdown checks."""
from contextlib import closing
import json
import os
import re
import shutil
from pathlib import Path
import resource
import select
import socket
import ssl
import subprocess
import tempfile
import time

from loopback import BINARY, HOST, associate, certificate, proxy, receive, tunnel


def check_elf():
    if not shutil.which('readelf'):
        print('Skipping ELF checks: readelf unavailable')
        return
    report = subprocess.check_output(['readelf', '-W', '-h', '-l', '-d', '-s', BINARY],
                                     env={**os.environ, 'LC_ALL': 'C'}, text=True)
    assert re.search(r'Type:\s+DYN\b', report) and 'INTERP' in report, 'expected PIE'
    assert 'GNU_RELRO' in report and re.search(r'BIND_NOW|FLAGS_1.*\bNOW\b', report), 'expected full RELRO'
    stack = next(line for line in report.splitlines() if 'GNU_STACK' in line)
    assert 'RW' in stack.split(), stack
    assert '__stack_chk_fail' in report, 'missing stack protector'


def config_checks(directory, cert, key):
    path = directory / 'validate.json'

    def validate(config, valid=False):
        path.write_text(config if isinstance(config, str) else json.dumps(config))
        result = subprocess.run([BINARY, '-t', '-c', path], capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=4)
        assert result.returncode == (0 if valid else 1), result.stderr
        assert b'not-for-logs' not in result.stderr
        assert b'\x1b[' not in result.stderr, 'ANSI colors in redirected log'
        return result.stderr

    base = dict(run_type='client', remote_addr=HOST, password=['not-for-logs'])
    validate(base, True)
    path.chmod(0o606)
    validate(base)
    path.chmod(0o600)
    fifo = directory / 'config.fifo'
    os.mkfifo(fifo)
    result = subprocess.run([BINARY, '-t', '-c', fifo], capture_output=True, timeout=3)
    assert result.returncode == 1 and b'regular file' in result.stderr
    for fields in [dict(control_socket='relative.sock'), dict(control_socket='/tmp/'),
                   dict(control_socket='/' + 'x' * 107), dict(control_socket=True),
                   dict(tcp=dict(happy_eyeballs=1)), dict(tcp=dict(happy_eyeballs_delay=9)),
                   dict(tcp=dict(happy_eyeballs_delay=2001)), dict(tcp=dict(happy_eyeballs_delay=10.5)),
                   dict(tcp=dict(happy_eyeballs_delay=True)),
                   dict(dial_timeout=-1), dict(dial_timeout=2147483648), dict(dial_timeout=1.5),
                   dict(dial_timeout=True), dict(dial_timeout='15'),
                   dict(dns_workers=0), dict(dns_workers=17), dict(dns_workers=1.5),
                   dict(dns_workers=True), dict(dns_workers='2'), dict(dns_workers=-1),
                   dict(dns_cache_size=-1), dict(dns_cache_size=4097), dict(dns_cache_size=1.5),
                   dict(dns_negative_ttl=-1), dict(dns_negative_ttl=86401), dict(dns_negative_ttl=True),
                   dict(preconnect_size=-1), dict(preconnect_size=17), dict(preconnect_timeout=0),
                   dict(preconnect_timeout=3601), dict(run_type='other'), dict(remote_addr=''), dict(local_addr='invalid'),
                   dict(local_port=0), dict(remote_port=65536), dict(idle_timeout=-1),
                   dict(log_level=1.5), dict(max_connections=0), dict(max_udp_sessions=-1),
                   dict(shutdown_timeout='3'), dict(password=[]), dict(password='not-for-logs'),
                   dict(password=['a', '']), dict(password=['x'] * 65), dict(password=['a' * 256]),
                   dict(ssl=[]), dict(tcp={'no_delay': 1}), dict(ssl={'verify': 'false'}),
                   dict(ssl={'min_version': '1.1'}), dict(ssl={'cipher': 'invalid'}),
                   dict(ssl={'profile': 120}), dict(ssl={'profile': 'unknown'}),
                   dict(ssl={'cipher': 'AES128-GCM-SHA256'}), dict(ssl={'cipher': 'ECDHE-RSA-AES128-SHA'}),
                   dict(ssl={'cipher_tls13': 'TLS_AES_128_GCM_SHA256:invalid'}),
                   dict(ssl={'cipher_tls13': 'TLS_AES_128_GCM_SHA256:'}),
                   dict(ssl={'cipher_tls13': 'invalid'}), dict(ssl={'cert': '/missing/ca.pem'}),
                   dict(ssl={'verfiy': False}), dict(run_type='server')]:
        validate({**base, **fields})
    validate('{"run_type":"client","remote_addr":"a","password":["a"],"password":["b"]}')
    validate(json.dumps(base) + '\x00{}')
    validate('{' + ' ' * 65536 + '}')
    example = json.loads((Path(__file__).resolve().parents[1] / 'server.json.example').read_text())
    example['ssl'].update(cert=cert, key=key, alpn_port_override={'h2': 81})
    example['mysql'] = dict(enabled=False, server_addr=HOST, database='trojan')
    validate(example, True)
    shared = directory / 'privkey.pem'
    shared.symlink_to(key)
    linked = {**example, 'ssl': {**example['ssl'], 'key': str(shared)}}
    for mode in (0o660, 0o602, 0o666):
        Path(key).chmod(mode)
        validate(linked)
    for mode in (0o644, 0o444, 0o640, 0o600):
        Path(key).chmod(mode)
        warnings = validate(linked, True)
        assert (b'ssl.key allows read access to others' in warnings) == bool(mode & 0o004)
    validate({**example, 'ssl': {**example['ssl'], 'key': str(fifo)}})
    validate({**example, 'preconnect_size': 1})
    for profile in ['firefox120', 'chrome120', 'ios14', 'firefox', 'chrome', 'ios']:
        validate({**base, 'ssl': dict(profile=profile, verify=False)})
        validate({**base, 'ssl': dict(verify_hostname=False, profile=profile)})
        validate({**example, 'ssl': {**example['ssl'], 'profile': profile}})
    validate({**example, 'tcp': dict(fast_open=True, fast_open_qlen=0)})
    validate({**example, 'tcp': dict(fast_open=True, fast_open_qlen=7)}, True)
    validate({**example, 'mysql': {'enabled': True}})
    validate({**example, 'ssl': {**example['ssl'], 'alpn_port_override': {'h2': 65536}}})
    validate({**example, 'ssl': {**example['ssl'], 'alpn': ['x' * 256]}})
    encrypted = str(directory / 'encrypted.key')
    subprocess.run(['openssl', 'pkey', '-in', key, '-aes-256-cbc', '-passout', 'pass:test-only',
                    '-out', encrypted], check=True)
    example['ssl'].update(key=encrypted, key_password='wrong')
    validate(example)
    example['ssl']['key_password'] = 'test-only'
    validate(example, True)
    other = str(directory / 'other.key')
    subprocess.run(['openssl', 'genrsa', '-out', other, '2048'], check=True, stderr=subprocess.DEVNULL)
    example['ssl'].update(key=other, key_password='')
    validate(example)


def greeting(port):
    sock = socket.create_connection((HOST, port), timeout=4)
    sock.sendall(b'\x05\x01\x00')
    assert receive(sock, 2) == b'\x05\x00'
    return sock


def check_server_options(directory, cert, key):
    with socket.socket() as default, socket.socket() as override:
        for listener in (default, override):
            listener.bind((HOST, 0))
            listener.listen()
            listener.settimeout(3)
        tls = dict(cert=cert, key=key, alpn=['h2', 'http/1.1'],
                   alpn_port_override={'h2': override.getsockname()[1]})
        with proxy(directory, 'server', tls, default.getsockname()[1]) as (server, _):
            for offered, selected, listener in [(['http/1.1'], 'http/1.1', default),
                                                 (['http/1.1', 'h2'], 'h2', override),
                                                 (['other'], None, default)]:
                context = ssl.create_default_context(cafile=cert)
                context.set_alpn_protocols(offered)
                with socket.create_connection((HOST, server), timeout=3) as raw, \
                        context.wrap_socket(raw, server_hostname='localhost') as stream:
                    assert stream.selected_alpn_protocol() == selected
                    stream.sendall(b'test')
                    with listener.accept()[0] as dest:
                        dest.settimeout(3)
                        assert receive(dest, 4) == b'test'


def check_limits(directory):
    with proxy(directory, 'client', {}, max_connections=2) as (port, proc):
        status = Path(f'/proc/{proc.pid}/status').read_text()
        assert re.search(r'^NoNewPrivs:\s+1$', status, re.M)
        assert re.search(r'^Umask:\s+0077$', status, re.M)
        assert resource.prlimit(proc.pid, resource.RLIMIT_CORE) == (0, 0)
        with closing(greeting(port)), closing(greeting(port)):
            with socket.create_connection((HOST, port), timeout=2) as extra:
                assert extra.recv(1) == b''
        time.sleep(.1)
        with closing(greeting(port)):
            pass

    # Force EMFILE only in the test child. No accepted fd can fit below 3.
    with proxy(directory, 'client', {}) as (port, proc):
        previous = resource.prlimit(proc.pid, resource.RLIMIT_NOFILE)
        resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, (3, previous[1]))
        with socket.create_connection((HOST, port), timeout=4) as queued:
            queued.sendall(b'\x05\x01\x00')
            assert not select.select([queued], [], [], .2)[0]
            resource.prlimit(proc.pid, resource.RLIMIT_NOFILE, previous)
            assert receive(queued, 2) == b'\x05\x00'


def check_auth_and_shutdown(directory, cert, key):
    server_tls = dict(cert=cert, key=key, min_version='1.3', cipher_tls13='TLS_AES_128_GCM_SHA256')
    client_tls = dict(cert=cert, sni='localhost')
    with socket.socket() as fallback:
        fallback.bind((HOST, 0))
        fallback.listen()
        fallback.settimeout(3)
        with proxy(directory, 'server', server_tls, passwords=['primary', 'secondary'],
                   target_addr=HOST, target_port=fallback.getsockname()[1]) as (server, _):
            check_server(directory, cert, client_tls, server, fallback)

    with proxy(directory, 'client', {}, shutdown_timeout=1) as (port, proc):
        with closing(greeting(port)) as held:
            start = time.monotonic()
            proc.terminate()
            assert held.recv(1) == b''
            assert proc.wait(timeout=2) == 0
            assert .9 <= time.monotonic() - start < 3


def check_server(directory, cert, client_tls, server, fallback):
    with socket.socket() as target:
        target.bind((HOST, 0))
        target.listen()
        target.settimeout(3)
        context = ssl.create_default_context(cafile=cert)
        with socket.create_connection((HOST, server), timeout=3) as raw, \
                context.wrap_socket(raw, server_hostname='localhost') as stream:
            assert stream.cipher()[0] == 'TLS_AES_128_GCM_SHA256'
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((HOST, server), timeout=3) as raw:
            try:
                context.wrap_socket(raw, server_hostname='localhost')
            except ssl.SSLError:
                pass
            else:
                raise AssertionError('TLS 1.2 accepted below configured minimum')
        with proxy(directory, 'client', client_tls, server, passwords=['not-authorized']) as (port, _):
            with closing(greeting(port)) as sock:
                sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(HOST) + target.getsockname()[1].to_bytes(2, 'big'))
                assert receive(sock, 10)[:2] == b'\x05\x00'
                with fallback.accept()[0]:
                    assert not select.select([target], [], [], .1)[0]
        with proxy(directory, 'client', client_tls, server, passwords=['primary', 'unused']) as (port, _):
            with tunnel(port, target) as (sock, dest):
                sock.sendall(b'first')
                assert receive(dest, 5) == b'first'
        with proxy(directory, 'client', client_tls, server, passwords=['secondary'],
                   max_udp_sessions=1) as (port, process):
            with associate(port):
                with closing(greeting(port)) as second:
                    second.sendall(b'\x05\x03\x00\x01' + bytes(6))
                    assert receive(second, 10)[:2] == b'\x05\x01'
            time.sleep(.1)
            with associate(port):
                pass
            with tunnel(port, target) as (sock, dest):
                process.terminate()
                time.sleep(.1)
                sock.sendall(b'drain')
                assert receive(dest, 5) == b'drain'
                dest.sendall(b'done')
                assert receive(sock, 4) == b'done'
            assert process.wait(timeout=3) == 0


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    check_elf()
    crt, pem = certificate(work)
    config_checks(work, crt, pem)
    check_server_options(work, crt, pem)
    check_limits(work)
    check_auth_and_shutdown(work, crt, pem)
