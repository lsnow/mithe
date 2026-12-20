"""Run the real client and server over loopback, with a temporary TLS identity."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import json
import select
import signal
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
PASSWORD = 'loopback'
DIGEST = hashlib.sha224(PASSWORD.encode()).hexdigest().encode()
BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else './trojan').resolve()


def run_case(**cases):
    """Select one independent case: script BINARY CASE [case-specific args]."""
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('case', choices=cases)
    parser.add_argument('args', nargs=argparse.REMAINDER)
    options = parser.parse_args()
    cases[options.case](*options.args)


def receive(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError(f'expected {length} bytes, received {len(data)}')
        data.extend(chunk)
    return data


def roundtrip(pair, payload):
    source, target = pair
    source.sendall(payload)
    target.sendall(receive(target, len(payload)))
    if receive(source, len(payload)) != payload:
        raise RuntimeError('echo mismatch')


def free_port(host=HOST):
    with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET) as reserve:
        reserve.bind((host, 0))
        return reserve.getsockname()[1]


@contextmanager
def listener(timeout=4):
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        sock.listen()
        sock.settimeout(timeout)
        yield sock


@contextmanager
def proxy(directory, mode, tls, remote=443, listen=HOST, upstream=HOST, passwords=None,
          binary=BINARY, stderr=None, probe_tls=False, **options):
    port = free_port(listen)
    config = dict(run_type=mode, local_addr=listen, local_port=port,
                  remote_addr=upstream, remote_port=remote, password=passwords or [PASSWORD],
                  ssl=tls, log_level=2, **options)
    path = directory / (mode + '.json')
    path.write_text(json.dumps(config))
    proc = subprocess.Popen([binary, '-c', path], stderr=stderr)
    try:
        deadline = time.monotonic() + 4
        while proc.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection((listen, port), timeout=1) as probe:
                    if probe_tls:
                        context = ssl.create_default_context(cafile=tls['cert'])
                        with context.wrap_socket(probe, server_hostname='localhost'):
                            pass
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
    sock.sendall(b'\x05\x01\x00' + endpoint(host, port) + early)


def fd_count(proc):
    return len(list(Path(f'/proc/{proc.pid}/fd').iterdir()))


def wait_fds(proc, expected):
    deadline = time.monotonic() + 3
    while (actual := fd_count(proc)) != expected:
        assert time.monotonic() < deadline, (expected, actual)
        time.sleep(.02)


def rss_kib(proc):
    for line in Path(f'/proc/{proc.pid}/smaps_rollup').read_text().splitlines():
        if line.startswith('Rss:'):
            return int(line.split()[1])
    raise RuntimeError('RSS unavailable')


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


def check_read_edges(client, target):
    # No further write can wake a reader that lost an edge at a record boundary.
    with tunnel(client, target) as (sock, dest):
        for src, dst in ((sock, dest), (dest, sock)):
            for size in (1, 16383, 16384, 16385, 49153):
                data = os.urandom(size)
                src.sendall(data)
                assert receive(dst, size) == data
            # An urgent byte interrupts ordinary recv without exhausting TCP.
            src.sendall(b'before')
            assert src.send(b'!', socket.MSG_OOB) == 1
            src.sendall(b'after')
            assert receive(dst, 11) == b'beforeafter'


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
    with tempfile.TemporaryFile() as diag, proxy(directory, 'server', dict(cert=cert, key=key),
            dns_timeout=1, dns_cache_ttl=1, stderr=diag) as (server, proc):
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
            check_udp_dns(client)
            assert log.read_text().splitlines().count('udp.test') == 1
            report = read_stats(proc, diag)
            assert b'dns_hits=2 dns_failed=1 dns_timeouts=2 ' in report, report
            assert b'connect_retries=3 ' in report, report


def endpoint(host, port):
    if ':' in host:
        addr = b'\x04' + socket.inet_pton(socket.AF_INET6, host)
    elif host == HOST:
        addr = b'\x01' + socket.inet_aton(host)
    else:
        addr = bytes([3, len(host)]) + host.encode('ascii')
    return addr + port.to_bytes(2, 'big')


def trojan_header(command, port):
    return DIGEST + b'\r\n' + bytes([command]) + endpoint(HOST, port) + b'\r\n'


def expect_quiet(*sockets, timeout_ms=100):
    # poll also works when the driver holds more than FD_SETSIZE sockets.
    poller = select.poll()
    for sock in sockets:
        poller.register(sock, select.POLLIN)
    assert not poller.poll(timeout_ms)


@contextmanager
def associate(client, host=HOST):
    family = socket.AF_INET6 if ':' in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as source, \
            socket.create_connection((host, client), timeout=4) as control:
        source.bind((host, 0))
        source.settimeout(3)
        control.sendall(b'\x05\x01\x00')
        assert receive(control, 2) == b'\x05\x00'
        control.sendall(b'\x05\x03\x00' + endpoint(host, 0))
        expected = b'\x05\x00\x00' + endpoint(host, 0)
        reply = receive(control, len(expected))
        assert reply[:-2] == expected[:-2]
        relay = (host, int.from_bytes(reply[-2:], 'big'))
        yield control, source, relay


def udp_roundtrip(client, host, family):
    with socket.socket(family, socket.SOCK_DGRAM) as target, \
            socket.socket(family, socket.SOCK_DGRAM) as other, \
            associate(client, host) as (_, source, relay):
        target.bind((host, 0))
        target.settimeout(3)
        address = endpoint(host, target.getsockname()[1])
        prefix = bytes(3) + address
        source.sendto(b'\x00\x00\x01' + address + b'fragment', relay)
        source.sendto(b'\x00\x00\x00\x03\xff', relay)
        for payload in (b'first', b'', b'\x00\r\n' * 20000):
            source.sendto(prefix + payload, relay)
            data, sender = target.recvfrom(65535)
            assert data == payload
            if payload == b'first':
                other.sendto(prefix + b'wrong source', relay)
                other.sendto(b'unsolicited', sender)
                expect_quiet(target, source)
            target.sendto(data, sender)
            assert source.recv(65535) == prefix + payload
        # A second target on the same association must have its own reply header.
        other.settimeout(3)
        second = bytes(3) + endpoint(host, other.getsockname()[1])
        source.sendto(second + b'another', relay)
        data, sender = other.recvfrom(65535)
        assert data == b'another'
        other.sendto(data, sender)
        assert source.recv(65535) == second + data


def udp_wire(server, cert):
    context = ssl.create_default_context(cafile=cert)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target, \
            socket.create_connection((HOST, server), timeout=3) as raw, \
            context.wrap_socket(raw, server_hostname='localhost') as stream:
        target.bind((HOST, 0))
        target.settimeout(3)
        header = trojan_header(3, 0)
        address = endpoint(HOST, target.getsockname()[1])
        first = address + b'\x00\x04\r\nA\r\nB'
        second = address + b'\x00\x03\r\nxyz'
        stream.sendall(header + first[:-2])
        expect_quiet(target)
        stream.sendall(first[-2:] + second)
        for frame in (first, second):
            data, sender = target.recvfrom(65535)
            assert data == frame[len(address) + 4:]
            target.sendto(data, sender)
            assert receive(stream, len(frame)) == frame
        stream.sendall(address + b'\x00\x00XX')
        assert stream.recv(1) == b''


def check_udp_client_wire(directory, cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(['http/1.1'])
    header = trojan_header(3, 0)
    address = endpoint('udp.test', 1234)
    frame = address + b'\x00\x03\r\nabc'

    def serve(listener):
        with listener.accept()[0] as raw:
            raw.settimeout(4)
            with context.wrap_socket(raw, server_side=True) as stream:
                assert stream.selected_alpn_protocol() == 'http/1.1'
                assert receive(stream, len(header)) == header
                for _ in range(2):
                    assert receive(stream, len(frame)) == frame
                    stream.sendall(frame)
                assert stream.recv(1) == b''

    with listener() as server, ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(serve, server)
        tls = dict(cert=cert, sni='localhost', alpn=['h2', 'http/1.1'])
        with proxy(directory, 'client', tls, server.getsockname()[1]) as (client, _):
            with associate(client) as (_, source, relay):
                packet = bytes(3) + address + b'abc'
                for _ in range(2):
                    source.sendto(packet, relay)
                    assert source.recv(65535) == packet
            result.result(timeout=5)


def check_udp(directory, cert, key):
    check_udp_client_wire(directory, cert, key)
    with proxy(directory, 'server', dict(cert=cert, key=key)) as (server, sp):
        udp_wire(server, cert)
        with proxy(directory, 'client', dict(cert=cert, sni='localhost'), server,
                   udp_timeout=1) as (client, cp):
            baseline = [fd_count(p) for p in (sp, cp)]
            udp_roundtrip(client, HOST, socket.AF_INET)
            with associate(client) as (control, _, _):
                start = time.monotonic()
                assert control.recv(1) == b''
                assert time.monotonic() - start >= .9
            for _ in range(100):
                if all(fd_count(p) <= n for p, n in zip((sp, cp), baseline)):
                    break
                time.sleep(.01)
            else:
                raise AssertionError('UDP descriptors not released')
        if socket.has_ipv6:
            try:
                with socket.socket(socket.AF_INET6) as probe:
                    probe.bind(('::1', 0))
            except OSError:
                return
            with proxy(directory, 'client', dict(cert=cert, sni='localhost'), server,
                       listen='::1') as (client, _):
                udp_roundtrip(client, '::1', socket.AF_INET6)


def check_udp_dns(client):
    with associate(client) as (_, source, relay), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target:
        target.bind((HOST, 0))
        target.settimeout(4)
        port = target.getsockname()[1]
        for host in ('missing.test', 'udp.test', 'udp.test', 'slow.test', HOST):
            source.sendto(bytes(3) + endpoint(host, port) + host.encode(), relay)
        for host in ('udp.test', 'udp.test', HOST):
            data, sender = target.recvfrom(65535)
            assert data == host.encode()
            target.sendto(data, sender)
            assert source.recv(65535) == bytes(3) + endpoint(HOST, port) + data
        # The timed-out result must not cause a delayed send.
        expect_quiet(target, timeout_ms=1200)


def certificate(directory, days=1):
    cert, key = str(directory / 'cert.pem'), str(directory / 'key.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-days', str(days), '-keyout', key, '-out', cert], check=True,
                   stderr=subprocess.DEVNULL)
    return cert, key


def check_backpressure(client, target):
    # Delay the receivers so each direction must resume after a blocked write.
    up, down = (os.urandom(8 * 1024 * 1024) for _ in range(2))
    with tunnel(client, target) as (sock, dest), ThreadPoolExecutor(max_workers=4) as pool:
        writers = [pool.submit(sock.sendall, up), pool.submit(dest.sendall, down)]
        time.sleep(.1)
        # Reuse the event loop's spare buffer while both pending writes are pinned.
        with tunnel(client, target) as (other, peer):
            for size in (1, 16384, 32769):
                payload = os.urandom(size)
                other.sendall(payload)
                assert receive(peer, size) == payload
                peer.sendall(payload)
                assert receive(other, size) == payload
        readers = [pool.submit(receive, sock, len(down)), pool.submit(receive, dest, len(up))]
        for task in writers:
            task.result(timeout=6)
        assert readers[0].result(timeout=6) == down
        assert readers[1].result(timeout=6) == up


def read_stats(proc, log):
    start = os.fstat(log.fileno()).st_size
    proc.send_signal(signal.SIGUSR1)
    for _ in range(100):
        report = os.pread(log.fileno(), 4096, start)
        if b'stats active=' in report and report.endswith(b'\n'):
            return report
        time.sleep(.01)
    raise AssertionError(report)


def parse_stats(line):
    return {k: int(v) for k, v in (pair.split('=') for pair in line.split()[1:])}


def counters(proc, log):
    line = next(s for s in read_stats(proc, log).splitlines() if s.startswith(b'stats '))
    return parse_stats(line.decode())


def wait_stats(proc, log, **expected):
    deadline = time.monotonic() + 4
    while True:
        report = counters(proc, log)
        if all(report[k] == v for k, v in expected.items()):
            return report
        if time.monotonic() >= deadline:
            raise AssertionError((expected, report))
        time.sleep(.01)


def check_relay_stats(directory, target, cert, server):
    # Cross both the SOCKS5 read limit and several TLS record boundaries.
    early = os.urandom(65537)
    with tempfile.TemporaryFile() as log, proxy(directory, 'client', dict(cert=cert, sni='localhost'),
                                               server, stderr=log) as (client, proc):
        with socket.create_connection((HOST, client), timeout=4) as sock:
            request(sock, target.getsockname()[1], early)
            assert receive(sock, 10)[:2] == b'\x05\x00'
            with target.accept()[0] as dest:
                dest.settimeout(4)
                assert receive(dest, len(early)) == early
                dest.sendall(b'reply')
                assert receive(sock, 5) == b'reply'
                report = read_stats(proc, log)
                assert b'stats active=1 udp=0' in report, report
                assert b'tcp_up=65537 tcp_down=5' in report, report
                sock.sendall(b'still open')
                assert receive(dest, 10) == b'still open'


def run(directory, target):
    cert, key = certificate(directory)
    if '--udp' in sys.argv:
        check_udp(directory, cert, key)
        return
    if '--dns' in sys.argv:
        check_dns(directory, target, cert, key)
        return
    check_addresses(directory, target, cert, key)
    port = target.getsockname()[1]
    with proxy(directory, 'server', dict(cert=cert, key=key)) as (server, sp):
        check_relay_stats(directory, target, cert, server)
        for tls in [dict(cert=cert, sni='wrong.invalid'), dict(sni='localhost')]:
            with proxy(directory, 'client', tls, server) as (client, _):
                with socket.create_connection((HOST, client), timeout=3) as sock:
                    request(sock, port)
                    assert sock.recv(10) == b'', 'invalid identity accepted'
        with proxy(directory, 'client', dict(cert=cert, sni='localhost'), server) as (client, cp):
            baseline = [fd_count(p) for p in (sp, cp)]
            check_half_close(client, target)
            check_read_edges(client, target)
            check_backpressure(client, target)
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


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp, listener() as target:
        run(Path(tmp), target)
