"""Cross-check logical dials, worker jobs and cache requests via the real CLI."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
import os

from dns_merge import instance, listener
from loopback import HOST, receive

CTL = Path(sys.argv[2]).resolve()


def check(path):
    def run(*args):
        return subprocess.check_output([CTL, '-s', path, *args], timeout=4, text=True)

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


with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, TEST_DIAL_STALL='v6'):
    check(Path(tmp) / 'control.sock')
