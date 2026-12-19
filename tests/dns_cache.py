"""Bounded DNS cache tests using the local --wrap=getaddrinfo test binary."""
import json
import signal
import socket
import time

from dns_merge import instance, listener
from loopback import HOST, endpoint, receive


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


check_lru()
check_expiry()
check_disabled_and_transient()
check_udp()
check_default_capacity()
check_reload()
