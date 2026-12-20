"""Manual Linux loopback soak: python3 -B tests/mux_soak.py ./trojan --seconds 86400.

Keep both processes alive. Each cycle holds streams across a reload, opens a
new generation, drains the old one and verifies idle resource recovery.
JSON lines report client then server; RSS is sampled, not a peak or leak proof.
"""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import signal
import socket
import tempfile
import time

from benchmark import roundtrip, rss_kib
from control import call
from loopback import certificate, fd_count, proxy, tunnel, wait_stats
from mux_transport import listener


def snapshot(peers, paths, opened, streams, physical):
    deadline = time.monotonic() + 10
    while True:
        reports = [call(path, b'performance') for path in paths]
        counts = [(r['mux_connections'], r['mux_streams'], r['mux_streams_opened'],
                   r['mux_streams_failed'], r['tcp_active']) for r in reports]
        if counts == [(physical, streams, opened, 0, streams)] * 2:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(f'unexpected transport counters: {counts}')
        time.sleep(.05)
    return dict(rss_kib=[rss_kib(p) for p in peers], fd=[fd_count(p) for p in peers])


def run(args, work):
    cert, key = certificate(work, days=2 + args.seconds // 86400)
    paths = [work / 'client.sock', work / 'server.sock']
    # Fill four transports even in a small smoke run. Only the client retires
    # surplus idle sockets. Keep heartbeats active across generations.
    limits = dict(enabled=True, max_streams=(args.streams + 3) // 4, keepalive_interval=5)
    options = dict(binary=args.binary.resolve(), idle_timeout=0, max_connections=args.streams + 32)
    with listener() as target, tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, \
            proxy(work, 'server', dict(cert=cert, key=key), mux=dict(limits, idle_timeout=0),
                  control_socket=str(paths[1]), stderr=sl, **options) as (port, server), \
            proxy(work, 'client', dict(cert=cert, sni='localhost'), port, mux=dict(limits, idle_timeout=1),
                  control_socket=str(paths[0]), stderr=cl, **options) as (client, cp):
        peers = (cp, server)
        baseline = None
        started = time.monotonic()
        cycle = echoes = opened = 0
        while time.monotonic() - started < args.seconds:
            cycle += 1
            with ExitStack() as held:
                pairs = []
                for i in range(args.streams):
                    pair = held.enter_context(tunnel(client, target))
                    for sock in pair:
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    roundtrip(pair, i.to_bytes(4, 'big') + os.urandom(60))
                    pairs.append(pair)
                opened += len(pairs)
                active = snapshot(peers, paths, opened, len(pairs), 4)
                for proc, log in ((cp, cl), (server, sl)):
                    proc.send_signal(signal.SIGHUP)
                    wait_stats(proc, log, reloads=cycle, reload_failed=0, fallbacks=0)
                with tunnel(client, target) as fresh:
                    opened += 1
                    # Check every old stream after reload, including on the last
                    # shortened cycle. Alternate direction between cycles.
                    end = min(started + args.seconds, time.monotonic() + args.hold)
                    while True:
                        for pair in pairs:
                            roundtrip(pair if cycle % 2 else pair[::-1], os.urandom(64))
                        roundtrip(fresh, os.urandom(4097))
                        echoes += len(pairs) + 1
                        if time.monotonic() >= end:
                            break
            idle = snapshot(peers, paths, opened, 0, 2)
            if baseline is None:
                baseline = idle['fd']
            if idle['fd'] != baseline:
                raise RuntimeError(f"idle FD drift: {baseline} -> {idle['fd']}")
            print(json.dumps(dict(cycle=cycle, elapsed_s=round(time.monotonic() - started, 2),
                                  opened=opened, echoes=echoes, active=active, idle=idle)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--seconds', type=int, default=300, help='minimum elapsed runtime')
    parser.add_argument('--streams', type=int, default=512)
    parser.add_argument('--hold', type=int, default=30, help='echo load per cycle in seconds')
    args = parser.parse_args()
    if not __debug__ or not 4 <= args.streams <= 4096 or min(args.seconds, args.hold) < 1:
        parser.error('require assertions, 4–4096 streams and positive durations')
    with tempfile.TemporaryDirectory() as tmp:
        run(args, Path(tmp))
