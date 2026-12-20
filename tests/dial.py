"""Outbound deadlines, dual-stack scheduling and CLI metrics against test-dns."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time
from unittest.mock import patch

from dns import instance
from loopback import (HOST, certificate, endpoint, fd_count, listener, proxy, receive,
                      request, run_case, tunnel, wait_stats)


def check_queue():
    # A single busy worker blocks the second job. TCP expires on both jobs,
    # but the UDP waiter on the queued lookup keeps its own DNS timeout.
    with instance(timeout=0, dial_timeout=1, dns_workers=1) as (gate, queries, tcp, channel, stats, _), \
            listener() as target, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((HOST, 0))
        udp.settimeout(4)
        first = tcp(target)
        stats(dns_running=1)
        addr = endpoint('cached-1.test', udp.getsockname()[1])
        channel(b'\x03' + endpoint(HOST, 0) + b'\r\n' + addr + b'\x00\x02\r\nok')
        second = tcp(target, host='cached-1.test')
        stats(dns_queued=1, dns_merged=1, dns_waiters=3)
        assert first.recv(1) == second.recv(1) == b''
        stats(dial_timeouts=2, timeouts=2, dns_timeouts=0, dns_waiters=1)
        gate.touch()
        assert udp.recv(16) == b'ok'
        stats(dns_running=0, dns_waiters=0, dial_timeouts=2, dns_failed=0)
        assert queries.read_text().splitlines() == ['shared.test', 'cached-1.test']


def check_retry():
    with patch.dict(os.environ, TEST_DIAL_STALL='all'), \
            instance(dial_timeout=2, connect_timeout=1) as (_, _, tcp, _, stats, _), listener() as target:
        with tcp(target, host='retry.test') as stream:
            stats(connect_retries=1, dial_timeouts=0)
            assert stream.recv(1) == b''
        stats(connect_retries=1, connect_failed=0, dial_timeouts=1, timeouts=2)
    # A shorter total limit must not start the second attempt at all.
    with patch.dict(os.environ, TEST_DIAL_STALL='first'), \
            instance(dial_timeout=1, connect_timeout=0) as (_, _, tcp, _, stats, _), listener() as target:
        assert tcp(target, host='retry.test').recv(1) == b''
        stats(connect_retries=0, dial_timeouts=1, timeouts=1)
    # Disabling the total deadline leaves the per-address timeout in force.
    with patch.dict(os.environ, TEST_DIAL_STALL='first'), \
            instance(dial_timeout=0, connect_timeout=1) as (_, _, tcp, _, stats, _), listener() as target:
        with tcp(target, host='retry.test'), target.accept()[0] as peer:
            peer.settimeout(4)
            assert receive(peer, 1) == b'x'
        stats(connect_retries=1, dial_timeouts=0, timeouts=1)


def check_tls(work, tls):
    # Consume most of the budget in DNS. A TLS peer that never responds must
    # not get another full second, even if the configuration changes mid-dial.
    gate = work / 'gate'
    with patch.dict(os.environ, TEST_DNS_GATE=str(gate), TEST_DNS_LOG=str(work / 'queries')), \
            listener() as target, tempfile.TemporaryFile() as log, \
            proxy(work, 'client', tls, target.getsockname()[1], upstream='shared.test', stderr=log,
                  dial_timeout=1, handshake_timeout=0) as (port, proc), \
            socket.create_connection((HOST, port), timeout=4) as local:
        request(local, 80)
        wait_stats(proc, log, dns_waiters=1)
        path = work / 'client.json'
        path.write_text(json.dumps(dict(json.loads(path.read_text()), dial_timeout=0)))
        proc.send_signal(signal.SIGHUP)
        wait_stats(proc, log, reloads=1)
        time.sleep(.60)
        released = time.monotonic()
        gate.touch()
        with target.accept()[0] as peer:
            peer.settimeout(4)
            assert peer.recv(1) == b'\x16'
            assert local.recv(1) == b''
            assert time.monotonic() - released < .95
        wait_stats(proc, log, dial_timeouts=1, timeouts=1, dns_timeouts=0)


def check_preconnect(work, tls):
    with listener() as target, tempfile.TemporaryFile() as log, \
            proxy(work, 'client', tls, target.getsockname()[1], stderr=log, preconnect_size=1,
                  dial_timeout=1, handshake_timeout=0) as (_, proc), target.accept()[0] as peer:
        peer.settimeout(4)
        assert peer.recv(1) == b'\x16'
        wait_stats(proc, log, preconnect_failed=1, dial_timeouts=1, preconnect_ready=0)


def check_completed(work, tls, key):
    with listener() as target, proxy(work, 'server', dict(cert=tls['cert'], key=key),
                                     dial_timeout=1) as (server, _), \
            proxy(work, 'client', tls, server, dial_timeout=1) as (client, _), \
            tunnel(client, target) as (local, remote):
        time.sleep(1.4)
        local.sendall(b'after')
        assert receive(remote, 5) == b'after'
        remote.sendall(b'ok')
        assert receive(local, 2) == b'ok'


def check_timeout():
    check_queue()
    check_retry()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        cert, key = certificate(work)
        tls = dict(cert=cert, sni='localhost')
        check_tls(work, tls)
        check_preconnect(work, tls)
        check_completed(work, tls, key)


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


def check_dual_stack():
    check_order()
    check_delays()
    check_limits()
    check_simultaneous()
    check_failures()
    check_reset()
    check_client()


def check_counters(path, ctl):
    def run(*args):
        return subprocess.check_output([ctl, '-s', path, *args], timeout=4, text=True)

    def perf():
        return json.loads(run('performance', '--json'))['data']

    with instance(ttl=60, dns_workers=1, dns_cache_size=2, dial_timeout=1, control_socket=str(path),
                  tcp=dict(happy_eyeballs_delay=40)) as (gate, log, tcp, _, stats, _), listener() as target:
        def success(name):
            with tcp(target, host=name), target.accept()[0] as peer:
                peer.settimeout(3)
                assert receive(peer, 1) == b'x'

        # Three requests: one worker, one merged waiter and one queued job.
        streams = [tcp(target), tcp(target)]
        stats(dns_merged=1, dns_running=1)
        streams.append(tcp(target, host='dual.test'))
        stats(dns_queued=1, dial_active=3)
        p = perf()
        assert p['dns_lookups'] == p['dns_waiters'] == p['dial_started'] == p['dial_active'] == 3
        assert p['dns_running'] == p['dns_workers'] == p['dns_queued'] == p['dns_queued_total'] == 1
        assert p['dns_queue_samples'] == p['dns_cache_hit_bp'] == 0
        assert 'dns_queue_avg_us' not in p and 'dial_timeout_bp' not in p
        time.sleep(.05)
        gate.touch()
        for _ in streams:
            with target.accept()[0] as peer:
                peer.settimeout(3)
                assert receive(peer, 1) == b'x'
        for stream in streams:
            stream.close()
        success('shared.test')
        for _ in range(2):
            with tcp(target, host='missing.test') as stream:
                assert stream.recv(1) == b''
        success(HOST)  # No cache probe or DNS work for numeric addresses.
        stats(active=0, dial_active=0)
        p = perf()
        assert p['dns_lookups'] == p['dns_cache_checks'] == 6, p
        assert p['dns_hits'] == p['dns_negative_hits'] == p['dns_merged'] == p['dns_evictions'] == 1
        assert p['dns_cache_hit_bp'] == 3333 and p['dns_merge_bp'] == 1667
        assert p['dns_queries'] == 3 and p['dns_samples'] == p['dns_cached'] == p['dns_cache_size'] == 2
        assert p['dns_queued'] == 0 and p['dns_queue_samples'] == p['dns_failed'] == 1
        assert p['dns_queue_max_us'] == p['dns_queue_avg_us'] >= 45000
        assert p['dial_started'] == 7 and p['dial_samples'] == p['connect_ipv4'] == 5
        assert p['dial_max_us'] >= p['dns_queue_max_us'] + 35000 and p['dial_avg_us'] > 0
        assert p['connect_ipv6'] == p['dial_timeout_bp'] == p['dial_active'] == 0
        assert p['connect_parallel'] == p['connect_cancelled'] == p['connect_retries'] == 1
        assert log.read_text().splitlines() == ['shared.test', 'dual.test', 'missing.test']
        text = run('performance')
        assert re.search(r'^dns_cache_hit\s+33\.33%$', text, re.M), text
        assert re.search(r'^dns_merge\s+16\.67%$', text, re.M), text

        # A reload clears entries, not cumulative samples. Disabled cache
        # and numeric requests do not dilute the earlier hit rate.
        cfg = log.parent / 'server.json'
        cfg.write_text(json.dumps(dict(json.loads(cfg.read_text()), dns_cache_size=0)))
        run('reload')
        success('shared.test')
        with tcp(target, host='::1') as stalled:
            stats(dial_active=1)
            assert perf()['dial_timeout_bp'] == 0
            assert stalled.recv(1) == b''
        p = perf()
        assert p['dns_cache_hit_bp'] == 3333 and p['dns_lookups'] == 7 and not p['dns_cached']
        assert p['dial_started'] == 9 and p['dial_samples'] == 6 and p['dial_active'] == 0
        assert p['dial_timeouts'] == 1 and p['dial_timeout_bp'] == 1111
        assert p['connect_timeouts'] == 0 and p['connect_timeout_bp'] == 0
        counters = json.loads(run('stats', '--json'))['data']
        for key in p.keys() & counters.keys():
            assert p[key] == counters[key], (key, p[key], counters[key])


def check_metrics(ctl):
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, TEST_DIAL_STALL='v6'):
        check_counters(Path(tmp) / 'control.sock', Path(ctl).resolve())


if __name__ == '__main__':
    run_case(timeout=check_timeout, dual=check_dual_stack, metrics=check_metrics)
