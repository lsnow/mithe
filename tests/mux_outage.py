"""Faults against the real mux binary and temporary loopback peers only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
from queue import Queue
import select
import signal
import socket
import tempfile
import time

from benchmark import roundtrip
from control import call
from loopback import certificate, fd_count, proxy, receive, tunnel, wait_stats
from mux_delay import delayed
from mux_transport import eof, listener


def recovered(path, count, streams, opened):
    deadline = time.monotonic() + 6
    while True:
        stats = call(path, b'performance')
        if stats['mux_connections'] == count and stats['mux_streams'] == streams:
            assert stats['mux_streams_opened'] == opened and not stats['mux_streams_failed'], stats
            return
        assert time.monotonic() < deadline, stats
        time.sleep(.02)


def check_cuts(work, cert, key):
    cuts = Queue()
    path = work / 'cuts.sock'
    limits = dict(enabled=True, idle_timeout=0)
    with listener() as target, tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, \
            proxy(work, 'server', dict(cert=cert, key=key), mux=limits, stderr=sl) as (server, sp), \
            delayed(server, 0, cuts.put) as upstream, \
            proxy(work, 'client', dict(cert=cert, sni='localhost'), upstream, stderr=cl,
                  control_socket=str(path), mux=dict(limits, max_connections=2)) as (port, cp):
        with ExitStack() as stack:
            pairs = [stack.enter_context(tunnel(port, target))]
            recovered(path, 2, 1, 1)
            pairs.append(stack.enter_context(tunnel(port, target)))
            recovered(path, 2, 2, 2)
            for i in range(3):
                for pair in pairs:
                    roundtrip(pair, os.urandom(4097))
                cut = cuts.get(timeout=2)
                started = time.monotonic()
                cut()
                ready = select.select([a for a, _ in pairs], [], [], 4)[0]
                assert len(ready) == 1, ready
                lost = next(pair for pair in pairs if pair[0] == ready[0])
                pairs.remove(lost)
                for sock in lost:
                    eof(sock)
                # The unaffected path must keep making progress during repair.
                roundtrip(pairs[0], b'survivor')
                recovered(path, 2, 1, i + 2)
                assert time.monotonic() - started >= .95
                wait_stats(cp, cl, tls_ok=i + 3, dial_started=i + 3, active=1)
                wait_stats(sp, sl, active=2, dial_started=i + 2, fallbacks=0)
                assert not select.select([target], [], [], .1)[0], 'replayed OPEN'
                pairs.append(stack.enter_context(tunnel(port, target)))
                recovered(path, 2, 2, i + 3)
                roundtrip(pairs[-1], b'new stream')
                counts = (fd_count(cp), fd_count(sp))
                if i == 0:
                    baseline = counts
                assert counts == baseline, (baseline, counts)
        recovered(path, 2, 0, 5)
        wait_stats(sp, sl, active=2, dial_started=5, fallbacks=0)


def check_silence(work, cert, key):
    path = work / 'silent.sock'
    limits = dict(enabled=True, idle_timeout=0, keepalive_interval=0)
    with listener() as target, tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, \
            proxy(work, 'server', dict(cert=cert, key=key), stderr=sl, mux=limits) as (server, sp), \
            proxy(work, 'client', dict(cert=cert, sni='localhost'), server, stderr=cl,
                  control_socket=str(path), mux=dict(limits, connections=1, keepalive_interval=1)) as (port, cp):
        with tunnel(port, target) as slow, tunnel(port, target) as sibling:
            # Force a real blocked receiver while another stream shares the TLS socket.
            source, dest = slow
            source.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            dest.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            source.settimeout(15)
            dest.settimeout(15)
            payload = os.urandom(8 * 1024 * 1024 + 37)
            with ThreadPoolExecutor(1) as pool:
                writer = pool.submit(source.sendall, payload)
                assert select.select([dest], [], [], 4)[0]
                for _ in range(16):
                    roundtrip(sibling, os.urandom(2049))
                assert not writer.done()
                assert receive(dest, len(payload)) == payload
                writer.result()
            # Pause only the server spawned by this test. An unresponsive TCP
            # peer need not produce a FIN or reset before the PONG deadline.
            sp.send_signal(signal.SIGSTOP)
            try:
                eof(source)
                eof(sibling[0])
                recovered(path, 0, 0, 2)
            finally:
                sp.send_signal(signal.SIGCONT)
            eof(dest)
            eof(sibling[1])
        recovered(path, 1, 0, 2)
        wait_stats(cp, cl, active=0, tls_ok=2, dial_started=2)
        wait_stats(sp, sl, active=1, dial_started=2, fallbacks=0)
        with tunnel(port, target) as new:
            roundtrip(new, b'after heartbeat timeout')
        recovered(path, 1, 0, 3)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        cert, key = certificate(work)
        check_cuts(work, cert, key)
        check_silence(work, cert, key)
    print('Mux outages: selective disconnects, no replay, backpressure and heartbeat recovery OK')
