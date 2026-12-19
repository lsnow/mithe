"""Dual-stack TCP scheduling, using only test-dns and loopback listeners."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import tempfile
import time
from unittest.mock import patch

from dns_merge import instance, listener
from loopback import certificate, fd_count, proxy, receive, tunnel, wait_stats


@contextmanager
def ipv6(port=0):
    with socket.socket(socket.AF_INET6) as sock:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind(('::1', port))
        sock.listen(128)
        sock.settimeout(4)
        yield sock


def echo(stream, target):
    with target.accept()[0] as peer:
        peer.settimeout(4)
        assert receive(peer, 1) == b'x'
        peer.sendall(b'y')
        assert receive(stream, 1) == b'y'


def check_order():
    with instance(ttl=60) as (gate, _, tcp, _, stats, proc), listener() as v4, ipv6(v4.getsockname()[1]) as v6:
        with tcp(v4, host='dual.test') as stream:
            echo(stream, v6)
        stats(connect_ipv6=1, connect_ipv4=0, connect_parallel=0, connect_retries=0)
        path = gate.parent / 'server.json'
        cfg = json.loads(path.read_text())
        cfg['tcp'] = dict(prefer_ipv4=True, happy_eyeballs_delay=40)
        path.write_text(json.dumps(cfg))
        proc.send_signal(signal.SIGHUP)
        stats(reloads=1)
        for _ in range(2):
            with tcp(v4, host='dual.test') as stream:
                echo(stream, v4)
        stats(connect_ipv6=1, connect_ipv4=2, connect_parallel=0, connect_retries=0, dns_hits=1)


def check_delays():
    for mode, settings, lower, upper, parallel in [
            ('v6', {}, .20, .85, 1),
            ('v6', dict(happy_eyeballs_delay=60), .045, .55, 1),
            ('v4', dict(prefer_ipv4=True, happy_eyeballs_delay=80), .06, .55, 1),
            ('v6', dict(happy_eyeballs=False), .95, 1.9, 0),
            ('refuse', dict(happy_eyeballs_delay=2000), 0, .8, 0)]:
        with patch.dict(os.environ, TEST_DIAL_STALL=mode), \
                instance(tcp=settings, connect_timeout=1) as (_, _, tcp, _, stats, _), \
                (ipv6() if mode == 'v4' else listener()) as target:
            start = time.monotonic()
            with tcp(target, host='dual.test') as stream:
                echo(stream, target)
                elapsed = time.monotonic() - start
                assert lower <= elapsed < upper, (mode, settings, elapsed)
                print(mode, settings, round(elapsed * 1000), 'ms')
            stats(connect_retries=1, connect_parallel=parallel, connect_cancelled=parallel,
                  connect_ipv4=int(mode != 'v4'), connect_ipv6=int(mode == 'v4'), connect_failed=0)


def check_limits():
    with patch.dict(os.environ, TEST_DIAL_STALL='all'), \
            instance(tcp=dict(happy_eyeballs_delay=20), dial_timeout=1, connect_timeout=0) as \
            (_, _, tcp, _, stats, proc), listener() as target:
        stats(active=0)
        baseline = fd_count(proc)
        clients = [tcp(target, host='many.test') for _ in range(24)]
        stats(connect_parallel=24, connect_retries=24)
        time.sleep(.1)
        assert fd_count(proc) == baseline + 3 * len(clients)
        for client in clients:
            assert client.recv(1) == b''
        stats(active=0, dial_timeouts=24, connect_cancelled=48, connect_retries=24)
        assert fd_count(proc) == baseline
    # The first pair stalls. Per-address expiry opens slots for the next pair.
    with patch.dict(os.environ, TEST_DIAL_STALL='v6'), \
            instance(tcp=dict(happy_eyeballs_delay=30), dial_timeout=4, connect_timeout=1) as \
            (_, _, tcp, _, stats, _), listener() as target:
        with tcp(target, host='many.test') as stream:
            echo(stream, target)
        stats(connect_retries=3, connect_parallel=3, connect_ipv4=1, connect_cancelled=1,
              dial_timeouts=0, connect_failed=0)


def check_simultaneous():
    with patch.dict(os.environ, TEST_DIAL_STALL='both'), \
            instance(tcp=dict(happy_eyeballs_delay=10), ttl=60) as (_, _, tcp, _, stats, proc), \
            listener() as v4, ipv6(v4.getsockname()[1]) as v6:
        stats(active=0)
        baseline = fd_count(proc)
        for _ in range(32):
            with tcp(v4, host='dual.test') as stream, v4.accept()[0] as a, v6.accept()[0] as b:
                a.settimeout(3)
                b.settimeout(3)
                # Exactly one ready socket receives data. The other sees EOF.
                payloads = [peer.recv(16) for peer in (a, b)]
                assert sorted(payloads) == [b'', b'x'], payloads
                (a, b)[payloads.index(b'x')].sendall(b'y')
                assert receive(stream, 1) == b'y'
        report = stats(active=0, connect_cancelled=32, connect_parallel=32, dns_hits=31)
        assert report['connect_ipv4'] + report['connect_ipv6'] == 32
        assert fd_count(proc) == baseline


def check_failures():
    with instance(tcp=dict(happy_eyeballs_delay=2000)) as (_, _, tcp, _, stats, _), socket.socket() as target:
        target.bind(('127.0.0.1', 0))  # Bound, deliberately not listening.
        with tcp(target, host='dual.test') as stream:
            assert stream.recv(1) == b''
        stats(active=0, connect_failed=1, connect_retries=1, connect_parallel=0, dial_timeouts=0)
    with patch.dict(os.environ, TEST_DIAL_STALL='v6'), \
            instance(tcp=dict(happy_eyeballs_delay=2000), dial_timeout=1) as (_, _, tcp, _, stats, _), \
            listener() as target:
        with tcp(target, host='dual.test') as stream:
            assert stream.recv(1) == b''
        stats(active=0, connect_cancelled=1, connect_retries=0, dial_timeouts=1)


def check_reset():
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as log:
        work = Path(tmp)
        cert, _ = certificate(work)
        with patch.dict(os.environ, TEST_DIAL_STALL='all', TEST_DNS_LOG=str(work / 'dns')), \
                proxy(work, 'client', dict(cert=cert, sni='localhost'), upstream='dual.test',
                      preconnect_size=4, tcp=dict(happy_eyeballs_delay=30), stderr=log) as (_, proc):
            wait_stats(proc, log, preconnect_pending=4, connect_parallel=4, active=0)
            busy = fd_count(proc)
            path = work / 'client.json'
            path.write_text(json.dumps(dict(json.loads(path.read_text()), preconnect_size=0)))
            proc.send_signal(signal.SIGHUP)
            wait_stats(proc, log, reloads=1, preconnect_pending=0, connect_cancelled=8)
            assert fd_count(proc) == busy - 8


def check_client():
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as log, listener() as target:
        work = Path(tmp)
        cert, key = certificate(work)
        with patch.dict(os.environ, TEST_DIAL_STALL='v6', TEST_DIAL_DEFER='1', TEST_DNS_LOG=str(work / 'dns')), \
                proxy(work, 'server', dict(cert=cert, key=key)) as (server, _), \
                proxy(work, 'client', dict(cert=cert, sni='localhost'), server, upstream='dual.test',
                      preconnect_size=1, tcp=dict(happy_eyeballs_delay=50, fast_open=True),
                      stderr=log) as (client, proc):
            wait_stats(proc, log, preconnect_ready=1, connect_ipv4=1, connect_parallel=1,
                       connect_cancelled=1, tls_ok=1, tfo_attempts=2)
            with tunnel(client, target) as (local, remote):
                local.sendall(b'ping')
                assert receive(remote, 4) == b'ping'
                remote.sendall(b'pong')
                assert receive(local, 4) == b'pong'
            wait_stats(proc, log, preconnect_ready=1, preconnect_hits=1, connect_ipv4=2, tls_ok=2)


check_order()
check_delays()
check_limits()
check_simultaneous()
check_failures()
check_reset()
check_client()
