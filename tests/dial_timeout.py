"""Outbound deadlines, using test-dns and isolated loopback endpoints only."""
import json
import os
from pathlib import Path
import signal
import socket
import tempfile
import time
from unittest.mock import patch

from dns_merge import instance, listener
from loopback import HOST, certificate, endpoint, proxy, receive, request, tunnel, wait_stats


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


check_queue()
check_retry()
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    cert, key = certificate(work)
    tls = dict(cert=cert, sni='localhost')
    check_tls(work, tls)
    check_preconnect(work, tls)
    check_completed(work, tls, key)
