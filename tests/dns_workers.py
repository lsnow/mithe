"""Exercise resolver lifecycle and queue limits using only the test-dns binary."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

from dns_merge import instance, listener
from loopback import BINARY, HOST, endpoint, receive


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


check_startup()
for workers in (None, 1, 4, 16):
    check_concurrency(workers)
check_capacity()
