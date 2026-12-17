"""Run the real client and server over loopback, with a temporary TLS identity."""
from concurrent.futures import ThreadPoolExecutor
import json
import ssl
import os
from contextlib import contextmanager
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

HOST = '127.0.0.1'
BINARY = Path(sys.argv[1]).resolve()


def receive(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError(f'expected {length} bytes, received {len(data)}')
        data.extend(chunk)
    return data


@contextmanager
def proxy(directory, mode, tls, remote=0, listen=HOST, upstream=HOST, **timeouts):
    with socket.socket(socket.AF_INET6 if ':' in listen else socket.AF_INET) as reserve:
        reserve.bind((listen, 0))
        port = reserve.getsockname()[1]
    config = dict(run_type=mode, local_addr=listen, local_port=port,
                  remote_addr=upstream, remote_port=remote, password=['loopback'],
                  ssl=tls, pool_size=1, log_level=2, **timeouts)
    path = directory / (mode + '.json')
    path.write_text(json.dumps(config))
    proc = subprocess.Popen([BINARY, '-c', path])
    try:
        deadline = time.monotonic() + 4
        while proc.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection((listen, port), timeout=1):
                    break
            except ConnectionRefusedError:
                time.sleep(.02)
        else:
            raise RuntimeError(f'{mode} did not start')
        yield port, proc
    finally:
        proc.terminate()
        try:
            status = proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        if status:
            raise RuntimeError(f'{mode} exited with {status}')


def request(sock, port, early=b'', host=HOST):
    sock.sendall(b'\x05\x01')
    sock.sendall(b'\x00')
    assert receive(sock, 2) == b'\x05\x00'
    if ':' in host:
        addr = b'\x04' + socket.inet_pton(socket.AF_INET6, host)
    elif host == HOST:
        addr = b'\x01' + socket.inet_aton(host)
    else:
        name = host.encode('ascii')
        addr = bytes([3, len(name)]) + name
    sock.sendall(b'\x05\x01\x00' + addr + port.to_bytes(2, 'big') + early)


def fd_count(proc):
    return len(list(Path(f'/proc/{proc.pid}/fd').iterdir()))


@contextmanager
def tunnel(client, target, host=HOST, listen=HOST):
    with socket.create_connection((listen, client), timeout=4) as sock:
        request(sock, target.getsockname()[1], host=host)
        assert receive(sock, 10)[:2] == b'\x05\x00'
        with target.accept()[0] as dest:
            dest.settimeout(4)
            yield sock, dest


def check_half_close(client, target):
    for reverse in (False, True):
        with tunnel(client, target) as (sock, dest):
            first, second = (dest, sock) if reverse else (sock, dest)
            data = os.urandom(65537)
            first.sendall(data)
            first.shutdown(socket.SHUT_WR)
            assert receive(second, len(data)) == data
            assert second.recv(1) == b''
            second.sendall(b'reply after EOF')
            second.shutdown(socket.SHUT_WR)
            assert receive(first, 15) == b'reply after EOF'
            assert first.recv(1) == b''


def check_http(client, target, cert, key):
    query = b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'
    reply = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK'
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(cert, key)
    client_tls = ssl.create_default_context(cafile=cert)

    def respond(dest, secure):
        with server_tls.wrap_socket(dest, server_side=True) if secure else dest as stream:
            assert receive(stream, len(query)) == query
            stream.sendall(reply)

    with ThreadPoolExecutor(max_workers=1) as pool:
        for secure in (False, True):
            with tunnel(client, target) as (sock, dest):
                result = pool.submit(respond, dest, secure)
                with client_tls.wrap_socket(sock, server_hostname='localhost') if secure else sock as stream:
                    stream.sendall(query)
                    assert receive(stream, len(reply)) == reply
                result.result(timeout=5)


def check_timeouts(directory, target, cert, key):
    with proxy(directory, 'server', dict(cert=cert, key=key), handshake_timeout=1) as (server, _):
        with proxy(directory, 'client', dict(cert=cert, sni='localhost'), server,
                   handshake_timeout=1, idle_timeout=1) as (client, _):
            with socket.create_connection((HOST, server), timeout=4) as tls, \
                    socket.create_connection((HOST, client), timeout=4) as socks, \
                    tunnel(client, target) as (sock, dest):
                start = time.monotonic()
                socks.sendall(b'\x05')
                for _ in range(4):
                    time.sleep(.35)
                    sock.sendall(b'x')
                    assert receive(dest, 1) == b'x'
                assert tls.recv(1) == socks.recv(1) == b''
                assert sock.recv(1) == dest.recv(1) == b''
                assert time.monotonic() - start >= 2.3


def check_addresses(directory, target, cert, key):
    tls = dict(cert=cert, sni='localhost')
    with proxy(directory, 'server', dict(cert=cert, key=key)) as (server, _):
        with proxy(directory, 'client', tls, server, upstream='localhost') as (client, _):
            with tunnel(client, target, 'localhost') as (sock, dest):
                sock.sendall(b'domain')
                assert receive(dest, 6) == b'domain'
    try:
        v6 = socket.socket(socket.AF_INET6)
        v6.bind(('::1', 0))
    except OSError as exc:
        print('IPv6 loopback unavailable:', exc)
        return
    with v6:
        v6.listen()
        v6.settimeout(4)
        with proxy(directory, 'server', dict(cert=cert, key=key), listen='::1') as (server, _):
            with proxy(directory, 'client', tls, server, listen='::1', upstream='::1') as (client, _):
                with tunnel(client, v6, '::1', '::1') as (sock, dest):
                    dest.sendall(b'ipv6')
                    assert receive(sock, 4) == b'ipv6'


def check_dns(directory, target, cert, key):
    log = directory / 'queries'
    os.environ['TEST_DNS_LOG'] = str(log)
    with proxy(directory, 'server', dict(cert=cert, key=key), dns_timeout=1,
               dns_cache_ttl=1) as (server, _):
        with proxy(directory, 'client', dict(cert=cert, sni='localhost'), server) as (client, _):
            with socket.create_connection((HOST, client), timeout=4) as slow:
                request(slow, target.getsockname()[1], host='slow.test')
                assert receive(slow, 10)[:2] == b'\x05\x00'
                deadline = time.monotonic() + 2
                while not log.exists() or 'slow.test' not in log.read_text():
                    if time.monotonic() >= deadline:
                        raise AssertionError('DNS worker did not start')
                    time.sleep(.01)
                start = time.monotonic()
                for _ in range(2):
                    with tunnel(client, target, 'retry.test') as (sock, dest):
                        sock.sendall(b'fast')
                        assert receive(dest, 4) == b'fast'
                assert log.read_text().splitlines().count('retry.test') == 1
                assert slow.recv(1) == b''
                assert time.monotonic() - start < 1.9, 'slow DNS blocked the event loop'
            # A late result must not connect to the target or populate the cache.
            time.sleep(max(0, start + 2.2 - time.monotonic()))
            with tunnel(client, target, 'retry.test') as (sock, dest):
                dest.sendall(b'expired')
                assert receive(sock, 7) == b'expired'
            assert log.read_text().splitlines().count('retry.test') == 2


def run(directory, target):
    cert, key = str(directory / 'cert.pem'), str(directory / 'key.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-days', '1', '-keyout', key, '-out', cert], check=True,
                   stderr=subprocess.DEVNULL)
    if '--dns' in sys.argv:
        check_dns(directory, target, cert, key)
        return
    check_addresses(directory, target, cert, key)
    port = target.getsockname()[1]
    with proxy(directory, 'server', dict(cert=cert, key=key)) as (server, sp):
        for tls in [dict(cert=cert, sni='wrong.invalid'), dict(sni='localhost')]:
            with proxy(directory, 'client', tls, server) as (client, _):
                with socket.create_connection((HOST, client), timeout=3) as sock:
                    request(sock, port)
                    assert sock.recv(10) == b'', 'invalid identity accepted'
        with proxy(directory, 'client', dict(cert=cert, sni='localhost'), server) as (client, cp):
            baseline = [fd_count(p) for p in (sp, cp)]
            check_half_close(client, target)
            check_http(client, target, cert, key)
            payload = os.urandom(65536)
            for i in range(int(os.getenv('LOOPBACK_CONNECTIONS', '8'))):
                with socket.create_connection((HOST, client), timeout=4) as sock:
                    request(sock, port, b'early')
                    assert receive(sock, 10)[:2] == b'\x05\x00'
                    with target.accept()[0] as dest:
                        dest.settimeout(4)
                        assert receive(dest, 5) == b'early'
                        for _ in range(int(os.getenv('LOOPBACK_BLOCKS', '4')) if not i else 1):
                            sock.sendall(payload)
                            assert receive(dest, len(payload)) == payload
                            dest.sendall(payload)
                            assert receive(sock, len(payload)) == payload
                        dest.sendall(b'last')
                    assert receive(sock, 4) == b'last'
                    assert sock.recv(1) == b''
            for _ in range(100):
                if all(fd_count(p) <= n for p, n in zip((sp, cp), baseline)):
                    break
                time.sleep(.01)
            else:
                raise AssertionError('proxy descriptors not released')
    check_timeouts(directory, target, cert, key)


with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
    listener.bind((HOST, 0))
    listener.listen()
    listener.settimeout(4)
    run(Path(tmp), listener)
