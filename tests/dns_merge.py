"""Run against test-dns only: gate a real worker while the epoll loop adds waiters."""
from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import signal
import socket
import ssl
import struct
import tempfile
import time

from loopback import HOST, certificate, endpoint, proxy, receive, wait_stats

AUTH = hashlib.sha224(b'loopback').hexdigest().encode() + b'\r\n'


@contextmanager
def instance(timeout=6, ttl=0, **options):
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as log:
        work = Path(tmp)
        gate, queries = work / 'release', work / 'queries'
        os.environ.update(TEST_DNS_LOG=str(queries), TEST_DNS_GATE=str(gate))
        cert, key = certificate(work)
        context = ssl.create_default_context(cafile=cert)
        with proxy(work, 'server', dict(cert=cert, key=key), stderr=log,
                   dns_timeout=timeout, dns_cache_ttl=ttl, **options) as (server, proc), ExitStack() as stack:
            stack.callback(gate.touch)

            def channel(msg):
                raw = socket.create_connection((HOST, server), timeout=4)
                stream = stack.enter_context(context.wrap_socket(raw, server_hostname='localhost'))
                stream.sendall(AUTH + msg)
                return stream

            def tcp(target, payload=b'x', host='shared.test'):
                return channel(b'\x01' + endpoint(host, target.getsockname()[1]) + b'\r\n' + payload)

            def stats(**expected):
                return wait_stats(proc, log, **expected)

            yield gate, queries, tcp, channel, stats, proc


def listener():
    sock = socket.socket()
    sock.bind((HOST, 0))
    sock.listen(128)
    sock.settimeout(4)
    return sock


def check_fanout():
    with instance() as (gate, queries, tcp, channel, stats, _), listener() as a, listener() as b, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        clients = [tcp((a, b)[i % 2], bytes([i])) for i in range(100)]
        stats(dns_waiters=100, dns_queries=1, dns_merged=99)
        udp.bind((HOST, 0))
        udp.settimeout(4)
        port = udp.getsockname()[1]
        frame = endpoint('shared.test', port) + b'\x00\x03\r\nudp'
        stream = channel(b'\x03' + endpoint(HOST, 0) + b'\r\n' + frame)
        stats(dns_waiters=101, dns_queries=1, dns_merged=100)
        gate.touch()
        for i, target in enumerate((a, b)):
            seen = set()
            for _ in range(50):
                with target.accept()[0] as peer:
                    peer.settimeout(4)
                    tag = receive(peer, 1)
                    seen.add(tag[0])
                    peer.sendall(tag)
            assert seen == set(range(i, 100, 2))
        for i, client in enumerate(clients):
            assert receive(client, 1) == bytes([i])
        data, addr = udp.recvfrom(64)
        assert data == b'udp'
        udp.sendto(data, addr)
        reply = endpoint(HOST, port) + b'\x00\x03\r\nudp'
        assert receive(stream, len(reply)) == reply
        stats(dns_waiters=0, dns_queries=1, dns_hits=0)
        assert queries.read_text().splitlines() == ['shared.test']


def check_cancellation():
    with instance(ttl=60) as (gate, queries, tcp, _, stats, _), listener() as target:
        clients = [tcp(target, bytes([i])) for i in range(5)]
        stats(dns_waiters=5, dns_queries=1)
        # Cancel the tail, middle and head while the same lookup is running.
        for i in (0, 2, 4):
            clients[i].setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            clients[i].close()
        stats(dns_waiters=2)
        gate.touch()
        seen = set()
        for _ in range(2):
            with target.accept()[0] as peer:
                peer.settimeout(4)
                seen.add(receive(peer, 1)[0])
        assert seen == {1, 3}
        tcp(target)
        stats(dns_waiters=0, dns_hits=1, dns_queries=1)
        assert queries.read_text().splitlines() == ['shared.test']


def check_queued_cancellation():
    with instance() as (gate, queries, tcp, _, stats, _), listener() as target:
        # Keep both workers busy. The next two names must stay in the loop.
        first = tcp(target, b'a')
        failure = tcp(target, host='failed.test')
        stats(dns_queries=2, dns_waiters=2)
        dropped = tcp(target, host='retry.test')
        last = tcp(target, b'b', host='udp.test')
        stats(dns_queries=2, dns_waiters=4)
        dropped.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        dropped.close()
        stats(dns_queries=2, dns_waiters=3)
        gate.touch()
        assert failure.recv(1) == b''
        for _ in range(2):
            with target.accept()[0] as peer:
                peer.settimeout(4)
                peer.sendall(receive(peer, 1))
        assert receive(first, 1) == b'a' and receive(last, 1) == b'b'
        stats(dns_waiters=0, dns_queries=3)
        assert sorted(queries.read_text().splitlines()) == ['failed.test', 'shared.test', 'udp.test']


def check_deadlines():
    with instance(timeout=2) as (gate, queries, tcp, _, stats, _), listener() as target:
        first = tcp(target, b'old')
        stats(dns_waiters=1)
        time.sleep(1)
        second = tcp(target, b'new')
        stats(dns_waiters=2, dns_queries=1)
        assert first.recv(1) == b''
        stats(dns_timeouts=1, dns_waiters=1)
        gate.touch()
        with target.accept()[0] as peer:
            peer.settimeout(4)
            assert receive(peer, 3) == b'new'
            peer.sendall(b'ok')
            assert receive(second, 2) == b'ok'
        stats(dns_queries=1, dns_timeouts=1, dns_waiters=0)
        assert queries.read_text().splitlines() == ['shared.test']


def check_error_and_reload():
    with instance() as (gate, queries, tcp, _, stats, proc), listener() as target:
        clients = [tcp(target, host='failed.test') for _ in range(3)]
        stats(dns_waiters=3, dns_queries=1)
        proc.send_signal(signal.SIGHUP)
        stats(reloads=1)
        clients.append(tcp(target, host='failed.test'))
        stats(dns_waiters=4, dns_queries=2, dns_merged=2)
        gate.touch()
        for client in clients:
            assert client.recv(1) == b''
        stats(dns_waiters=0, dns_failed=2)
        assert queries.read_text().splitlines() == ['failed.test'] * 2


if __name__ == '__main__':
    check_fanout()
    check_cancellation()
    check_queued_cancellation()
    check_deadlines()
    check_error_and_reload()
