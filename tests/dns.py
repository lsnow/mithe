"""DNS query sharing, cache policy and worker lifecycle against test-dns."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import time

from loopback import BINARY, DIGEST, HOST, certificate, endpoint, listener, proxy, receive, run_case, wait_stats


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
                stream.sendall(DIGEST + b'\r\n' + msg)
                return stream

            def tcp(target, payload=b'x', host='shared.test'):
                return channel(b'\x01' + endpoint(host, target.getsockname()[1]) + b'\r\n' + payload)

            def stats(**expected):
                return wait_stats(proc, log, **expected)

            yield gate, queries, tcp, channel, stats, proc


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


def check_merge():
    check_fanout()
    check_cancellation()
    check_queued_cancellation()
    check_deadlines()
    check_error_and_reload()


def success(tcp, target, name):
    with tcp(target, host=name), target.accept()[0] as peer:
        peer.settimeout(4)
        assert receive(peer, 1) == b'x'


def failure(tcp, target, name='missing.test'):
    with tcp(target, host=name) as stream:
        assert stream.recv(1) == b''


def check_lru():
    # These names share a hash bucket. Comparisons must still use the full key.
    a, b, c = 'cached-3.test', 'cached-90.test', 'cached-4.test'
    with instance(ttl=60, dns_cache_size=2) as (_, log, tcp, _, stats, _), listener() as target:
        for name in (a, b, a, c, a, b):
            success(tcp, target, name)
        assert log.read_text().splitlines() == [a, b, c, b]
        stats(dns_cached=2, dns_hits=2, dns_evictions=2, dns_queries=4)
        # The negative entry competes with positive entries for the same slots.
        failure(tcp, target)
        success(tcp, target, b)
        failure(tcp, target)
        success(tcp, target, c)
        failure(tcp, target)
        stats(dns_cached=2, dns_hits=3, dns_negative_hits=2, dns_evictions=4, dns_failed=1)
        assert log.read_text().splitlines().count('missing.test') == 1


def check_expiry():
    with instance(ttl=60, dns_cache_size=2, dns_negative_ttl=1) as (_, log, tcp, _, stats, _), \
            listener() as target:
        success(tcp, target, 'cached-a.test')
        failure(tcp, target)
        time.sleep(.4)
        failure(tcp, target)
        time.sleep(.7)
        # The more recent negative entry has expired; do not evict the live LRU.
        success(tcp, target, 'cached-b.test')
        success(tcp, target, 'cached-a.test')
        stats(dns_expired=1, dns_evictions=0, dns_cached=2, dns_hits=1, dns_negative_hits=1)
        failure(tcp, target)
        assert log.read_text().splitlines().count('missing.test') == 2
        stats(dns_cached=1, dns_expired=2, dns_evictions=1)


def check_disabled_and_transient():
    for options in (dict(ttl=0), dict(ttl=60, dns_cache_size=0), dict(ttl=60, dns_negative_ttl=0)):
        with instance(**options) as (_, log, tcp, _, stats, _), listener() as target:
            for _ in range(2):
                failure(tcp, target)
                success(tcp, target, 'cached-a.test')
            assert log.read_text().splitlines().count('missing.test') == 2
            stats(dns_cached=int('dns_negative_ttl' in options), dns_negative_hits=0, dns_failed=2)
    with instance(ttl=60) as (_, log, tcp, _, stats, _), listener() as target:
        for name in ('temporary.test', 'error.test'):
            for _ in range(2):
                failure(tcp, target, name)
            assert log.read_text().splitlines().count(name) == 2
        stats(dns_failed=4, dns_cached=0, dns_negative_hits=0)


def check_udp():
    with instance(ttl=60) as (_, log, tcp, channel, stats, _), listener() as target, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        failure(tcp, target)
        success(tcp, target, 'cached-a.test')
        udp.bind((HOST, 0))
        udp.settimeout(4)
        port = udp.getsockname()[1]
        # A negative hit drops only this frame, not the following datagram.
        frames = endpoint('missing.test', port) + b'\x00\x03\r\nbad'
        frames += endpoint('cached-a.test', port) + b'\x00\x02\r\nok'
        with channel(b'\x03' + endpoint(HOST, 0) + b'\r\n' + frames):
            assert udp.recv(64) == b'ok'
        stats(dns_hits=1, dns_negative_hits=1, dns_queries=2, dns_cached=2)
        assert log.read_text().splitlines() == ['missing.test', 'cached-a.test']


def check_default_capacity():
    with instance(ttl=60) as (_, log, _, channel, stats, _), \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((HOST, 0))
        udp.settimeout(4)
        port = udp.getsockname()[1]
        with channel(b'\x03' + endpoint(HOST, 0) + b'\r\n') as stream:
            for start in (0, 256, 512, 768, 768):
                for i in range(start, start + 256):
                    payload = i.to_bytes(2, 'big')
                    stream.sendall(endpoint(f'cached-{i}.test', port) + b'\x00\x02\r\n' + payload)
                    assert udp.recv(64) == payload
                stats(dns_cached=256, dns_evictions=start)
        stats(dns_queries=1024, dns_hits=256, dns_waiters=0)
        assert len(log.read_text().splitlines()) == 1024


def check_reload():
    with instance(ttl=60) as (gate, log, tcp, _, stats, proc), listener() as target:
        success(tcp, target, 'cached-a.test')
        failure(tcp, target)
        pending = tcp(target, host='failed.test')
        stats(dns_cached=2, dns_waiters=1)
        path = log.parent / 'server.json'
        config = json.loads(path.read_text())
        path.write_text(json.dumps(dict(config, dns_cache_size=-1)))
        proc.send_signal(signal.SIGHUP)
        stats(reload_failed=1, dns_cached=2)
        path.write_text(json.dumps(dict(config, dns_cache_size=1)))
        proc.send_signal(signal.SIGHUP)
        stats(reloads=1, dns_cached=0)
        gate.touch()
        assert pending.recv(1) == b''
        stats(dns_cached=0, dns_waiters=0)
        failure(tcp, target, 'failed.test')
        success(tcp, target, 'cached-a.test')
        stats(dns_cached=1, dns_evictions=1)
        assert log.read_text().splitlines().count('failed.test') == 2


def check_cache():
    check_lru()
    check_expiry()
    check_disabled_and_transient()
    check_udp()
    check_default_capacity()
    check_reload()


def check_startup():
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        path = work / 'client.json'
        control = work / 'control.sock'
        joined = work / 'joined'
        path.write_text(json.dumps(dict(run_type='client', remote_addr=HOST, password=['test'],
                                        control_socket=str(control), dns_workers=4)))
        for fail in (1, 3):
            joined.write_text('')
            env = dict(os.environ, TEST_DNS_FAIL_WORKER=str(fail), TEST_DNS_JOIN_LOG=str(joined))
            result = subprocess.run([BINARY, '-c', path], env=env, capture_output=True, timeout=5)
            assert result.returncode == 1 and f'DNS worker {fail}/4'.encode() in result.stderr, result
            assert joined.read_text().splitlines() == ['joined'] * (fail - 1)
            assert not control.exists()


def check_concurrency(workers=None):
    options = {} if workers is None else {'dns_workers': workers}
    count = workers or 2
    with instance(**options) as (gate, log, tcp, _, stats, proc), listener() as target:
        stats(dns_workers=count, dns_running=0, dns_queued=0)
        clients = [tcp(target, bytes([i]), f'blocked-{i}.test') for i in range(count + 1)]
        stats(dns_running=count, dns_queued=1, dns_waiters=count + 1)
        end = time.monotonic() + 3
        while not log.exists() or len(log.read_text().splitlines()) < count:
            assert time.monotonic() < end, 'not all workers started resolving in parallel'
            time.sleep(.01)
        assert len(log.read_text().splitlines()) == count
        # Reject resizing without dropping active work or replacing the old configuration.
        if count == 4:
            config = log.parent / 'server.json'
            cfg = json.loads(config.read_text())
            config.write_text(json.dumps(dict(cfg, dns_workers=1, max_connections=10)))
            proc.send_signal(signal.SIGHUP)
            stats(reload_failed=1, dns_workers=4, dns_running=4, dns_queued=1, limit=4096)
            config.write_text(json.dumps(dict(cfg, max_connections=10)))
            proc.send_signal(signal.SIGHUP)
            stats(reloads=1, dns_workers=4, dns_running=4, dns_queued=1, limit=10)
        gate.touch()
        for _ in clients:
            with target.accept()[0] as peer:
                peer.settimeout(4)
                peer.sendall(receive(peer, 1))
        for i, client in enumerate(clients):
            assert receive(client, 1) == bytes([i])
        stats(dns_running=0, dns_queued=0, dns_waiters=0, dns_queries=count + 1)


def check_capacity():
    with instance(timeout=15, dns_workers=1) as (gate, log, tcp, channel, stats, _), \
            listener() as target, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        blocked = tcp(target, host='failed.test')
        stats(dns_running=1, dns_capacity=128)
        clients = [tcp(target, bytes([i]), f'cached-{i}.test') for i in range(127)]
        stats(dns_running=1, dns_queued=127, dns_waiters=128, dns_queries=1)
        # Duplicate names share a full slot. Only new names require capacity.
        duplicate = tcp(target, host='failed.test')
        stats(dns_merged=1, dns_waiters=129)
        with tcp(target, host='overflow.test') as rejected:
            assert rejected.recv(1) == b''
        udp.bind((HOST, 0))
        udp.settimeout(4)
        port = udp.getsockname()[1]
        frames = endpoint('overflow.test', port) + b'\x00\x03\r\nbad'
        frames += endpoint(HOST, port) + b'\x00\x02\r\nok'
        with channel(b'\x03' + endpoint(HOST, 0) + b'\r\n' + frames):
            assert udp.recv(64) == b'ok'
        stats(dns_full=2, dns_submit_failed=0, dns_failed=0, dns_waiters=129, dns_queued=127)
        gate.touch()
        assert blocked.recv(1) == duplicate.recv(1) == b''
        for _ in clients:
            with target.accept()[0] as peer:
                peer.settimeout(4)
                peer.sendall(receive(peer, 1))
        for i, client in enumerate(clients):
            assert receive(client, 1) == bytes([i])
        stats(dns_queued=0, dns_waiters=0, dns_running=0, dns_queries=128, dns_failed=1)
        assert 'overflow.test' not in log.read_text()
        # A fresh lookup can acquire a slot after the queue drains.
        with tcp(target, host='cached-recovered.test'), target.accept()[0] as peer:
            peer.settimeout(4)
            assert receive(peer, 1) == b'x'
        stats(dns_queries=129, dns_full=2, dns_running=0, dns_queued=0)


def check_workers():
    check_startup()
    for workers in (None, 1, 4, 16):
        check_concurrency(workers)
    check_capacity()


if __name__ == '__main__':
    run_case(merge=check_merge, cache=check_cache, workers=check_workers)
