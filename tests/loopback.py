"""Run the real client and server over loopback, with a temporary TLS identity."""
import json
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
def proxy(directory, mode, tls, remote=0):
    with socket.socket() as reserve:
        reserve.bind((HOST, 0))
        port = reserve.getsockname()[1]
    config = dict(run_type=mode, local_addr=HOST, local_port=port,
                  remote_addr=HOST, remote_port=remote, password=['loopback'],
                  ssl=tls, pool_size=1, log_level=2)
    path = directory / (mode + '.json')
    path.write_text(json.dumps(config))
    proc = subprocess.Popen([BINARY, '-c', path])
    try:
        deadline = time.monotonic() + 4
        while proc.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection((HOST, port), timeout=1):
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


def request(sock, port, early=b''):
    sock.sendall(b'\x05\x01')
    sock.sendall(b'\x00')
    assert receive(sock, 2) == b'\x05\x00'
    sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(HOST) + port.to_bytes(2, 'big') + early)


def fd_count(proc):
    return len(list(Path(f'/proc/{proc.pid}/fd').iterdir()))


def run(directory, target):
    cert, key = str(directory / 'cert.pem'), str(directory / 'key.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-days', '1', '-keyout', key, '-out', cert], check=True,
                   stderr=subprocess.DEVNULL)
    port = target.getsockname()[1]
    with proxy(directory, 'server', dict(cert=cert, key=key)) as (server, sp):
        for tls in [dict(cert=cert, sni='wrong.invalid'), dict(sni='localhost')]:
            with proxy(directory, 'client', tls, server) as (client, _):
                with socket.create_connection((HOST, client), timeout=3) as sock:
                    request(sock, port)
                    assert sock.recv(10) == b'', 'invalid identity accepted'
        with proxy(directory, 'client', dict(cert=cert, sni='localhost'), server) as (client, cp):
            baseline = [fd_count(p) for p in (sp, cp)]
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


with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
    listener.bind((HOST, 0))
    listener.listen()
    listener.settimeout(4)
    run(Path(tmp), listener)
