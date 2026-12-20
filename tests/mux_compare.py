"""Manual cross-build mux comparison on Linux loopback. Emit one JSON line per run."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import math
import os
from pathlib import Path
import socket
import tempfile
import time
from unittest.mock import patch

from benchmark import bulk, record_cpu, relay_cpu_ns, roundtrip, rss_kib
from loopback import certificate, fd_count, proxy, tunnel, wait_stats
from mux_transport import listener

# Only pre-activation binaries selected with --legacy use the old wire name.
LEGACY_ALPN = 'trojan-mux/1'


def percentiles(samples):
    samples.sort()
    return [round(samples[math.ceil(len(samples) * p / 100) - 1] / 1000, 2) for p in (50, 95, 99)]


def open_pair(stack, port, target, data):
    pair = stack.enter_context(tunnel(port, target))
    for sock in pair:
        sock.settimeout(60)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    roundtrip(pair, data)
    return pair


def cycle(port, target, data):
    with ExitStack() as stack:
        client, server = open_pair(stack, port, target, data)
        for src, dst in ((client, server), (server, client)):
            src.shutdown(socket.SHUT_WR)
            if dst.recv(1):
                raise RuntimeError('unexpected payload before EOF')


def churn(row, processes, port, target, data):
    latencies = []
    cpu = relay_cpu_ns(processes)
    start = time.perf_counter_ns()
    for _ in range(row['samples']):
        then = time.perf_counter_ns()
        cycle(port, target, data)
        latencies.append(time.perf_counter_ns() - then)
    row['cycles_s'] = round(row['samples'] * 1e9 / (time.perf_counter_ns() - start), 2)
    record_cpu(row, 'cycle_cpu_us', processes, cpu, row['samples'])
    row['cycle_us'] = percentiles(latencies)


def measure(args, label, iteration):
    mux = label in ('before', 'after', 'adaptive')
    pre = 2 if label == 'preconnect' else 0
    build = args.before if label == 'before' else args.after
    legacy = mux and ('before' if label == 'before' else 'after') in args.legacy
    binary = build.resolve() / ('test-mux-transport' if legacy else 'trojan')
    row = dict(label=label, iteration=iteration, samples=args.samples, delay_ms=args.delay_ms)
    if not args.churn:
        row.update(streams=args.streams, mib=args.mib, parallel=args.parallel, duplex=args.duplex)
    options = dict(binary=binary, max_connections=max(4096, args.streams + 16), idle_timeout=300)
    with ExitStack() as resources:
        work = Path(resources.enter_context(tempfile.TemporaryDirectory()))
        cert, key = certificate(work)
        target = resources.enter_context(listener())
        server_tls = dict(cert=cert, key=key, alpn=([LEGACY_ALPN] if legacy else []) + ['http/1.1'])
        client_tls = dict(cert=cert, sni='localhost', alpn=['http/1.1'])
        if args.churn:
            server_tls['session_ticket'] = client_tls['session_ticket'] = True
        server_opts, client_opts = {}, {}
        if mux:
            if legacy:
                resources.enter_context(patch.dict(os.environ, TEST_MUX_CLIENT='1'))
            row['legacy_fixture'] = legacy
            window = 8 << 20 if label == 'adaptive' else args.stream_window
            limits = dict(enabled=not legacy, max_streams=1024, idle_timeout=0, keepalive_interval=0,
                          stream_window=window, connection_window=args.connection_window)
            server_opts['mux'] = limits
            client_opts['mux'] = dict(limits, connections=args.connections)
            row.update(connections=args.connections, stream_window=window,
                       connection_window=args.connection_window)
        elif pre:
            client_opts.update(preconnect_size=pre, preconnect_timeout=300)
        sl = resources.enter_context(tempfile.TemporaryFile())
        cl = resources.enter_context(tempfile.TemporaryFile())
        upstream, server = resources.enter_context(proxy(work, 'server', server_tls, stderr=sl,
                                                         **server_opts, **options))
        if args.delay_ms:
            from mux_delay import delayed
            upstream = resources.enter_context(delayed(upstream, args.delay_ms))
        port, client = resources.enter_context(proxy(work, 'client', client_tls, upstream, stderr=cl,
                                                     **client_opts, **options))
        processes = (client, server)
        data = os.urandom(64)
        if pre:
            wait_stats(client, cl, preconnect_ready=pre)
        if args.churn:
            for _ in range(8):
                cycle(port, target, data)
        else:
            with ExitStack() as warm:
                open_pair(warm, port, target, data)
        time.sleep(.2 + args.delay_ms / 500)
        idle = dict(active=0)
        if mux:
            idle['tls_ok'] = args.connections
        if pre:
            idle['preconnect_ready'] = pre
        initial = wait_stats(client, cl, **idle)
        row['fd_idle'] = [fd_count(p) for p in processes]
        row['rss_idle_kib'] = [rss_kib(p) for p in processes]
        if args.churn:
            churn(row, processes, port, target, data)
            stats = wait_stats(client, cl, **idle)
            row['tls_resumed'] = stats['tls_resumed'] - initial['tls_resumed']
        else:
            with ExitStack() as streams:
                pairs = open_streams(row, processes, port, target, data, streams, args.streams)
                stats = wait_stats(client, cl, **dict(idle, active=args.streams))
                steady(row, processes, pairs, data, args)
        row['new_tls'] = stats['tls_ok'] - initial['tls_ok']
        expected = 0 if mux else (args.samples if args.churn else args.streams)
        if row['new_tls'] != expected:
            raise RuntimeError(f"expected {expected} new handshakes, got {row['new_tls']}")
        row['preconnect_hits'] = stats['preconnect_hits'] - initial['preconnect_hits']
        deadline = time.monotonic() + 15
        while True:
            row['fd_end'] = [fd_count(p) for p in processes]
            if row['fd_end'] == row['fd_idle']:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f'FD recovery failed: {row}')
            time.sleep(.05)
        wait_stats(client, cl, **idle)
        row['rss_end_kib'] = [rss_kib(p) for p in processes]
    return row


def open_streams(row, processes, port, target, data, streams, count):
    pairs, latencies = [], []
    cpu = relay_cpu_ns(processes)
    start = time.perf_counter_ns()
    for _ in range(count):
        then = time.perf_counter_ns()
        pairs.append(open_pair(streams, port, target, data))
        latencies.append(time.perf_counter_ns() - then)
    row['opens_s'] = round(count * 1e9 / (time.perf_counter_ns() - start), 2)
    record_cpu(row, 'open_cpu_us', processes, cpu, count)
    row['open_us'] = percentiles(latencies)
    return pairs


def steady(row, processes, pairs, data, args):
    row['fd'] = [fd_count(p) for p in processes]
    row['rss_kib'] = [rss_kib(p) for p in processes]
    latencies = []
    cpu = relay_cpu_ns(processes)
    for i in range(args.samples):
        then = time.perf_counter_ns()
        roundtrip(pairs[i % len(pairs)], data)
        latencies.append(time.perf_counter_ns() - then)
    record_cpu(row, 'echo_cpu_us', processes, cpu, args.samples)
    row['echo_us'] = percentiles(latencies)
    with ThreadPoolExecutor(max(2 if args.duplex else 1, args.parallel)) as writers:
        for name, pair in [('up', pairs[0]), ('down', pairs[0][::-1])]:
            cpu = relay_cpu_ns(processes)
            row[name] = bulk(writers, *pair, args.mib)
            record_cpu(row, name + '_cpu_us_mib', processes, cpu, args.mib)
        if args.parallel:
            simultaneous(row, processes, writers, pairs[:args.parallel], args.mib, 'parallel_up')
        if args.duplex:
            simultaneous(row, processes, writers, [pairs[0], pairs[0][::-1]], args.mib, 'duplex_total')


def simultaneous(row, processes, writers, pairs, mib, name):
    # Keep readers and writers in separate pools to avoid nested waits.
    with ThreadPoolExecutor(len(pairs)) as readers:
        cpu = relay_cpu_ns(processes)
        start = time.perf_counter()
        jobs = [readers.submit(bulk, writers, *pair, mib // len(pairs)) for pair in pairs]
        for job in jobs:
            job.result()
        row[name] = round(mib / (time.perf_counter() - start), 2)
        key = 'parallel' if name == 'parallel_up' else 'duplex_total'
        record_cpu(row, key + '_cpu_us_mib', processes, cpu, mib)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--streams', type=int, default=100)
    parser.add_argument('--connections', type=int, default=2)
    parser.add_argument('--samples', type=int, default=4000)
    parser.add_argument('--mib', type=int, default=128, help='total MiB per bulk workload')
    parser.add_argument('--parallel', type=int, default=0, help='additional simultaneous upload streams')
    parser.add_argument('--duplex', action='store_true', help='also split total MiB between both directions of one stream')
    parser.add_argument('--rounds', type=int, default=4)
    parser.add_argument('--churn', action='store_true', help='replace held streams with --samples ticket-enabled cycles')
    parser.add_argument('--delay-ms', type=int, default=0, help='one-way user-space delay')
    parser.add_argument('--stream-window', type=int, default=65536)
    parser.add_argument('--connection-window', type=int, default=1048576)
    parser.add_argument('--adaptive', action='store_true', help='also run after with an 8 MiB stream cap')
    parser.add_argument('--controls', action='store_true', help='also run standard and preconnected after builds')
    parser.add_argument('--legacy', choices=['before', 'after'], action='append', default=[],
                        help='use the pre-activation test fixture for this historical build (repeatable)')
    args = parser.parse_args()
    if not __debug__:
        parser.error('loopback protocol checks require Python assertions')
    if any(name.startswith('TEST_MUX_') for name in os.environ):
        parser.error('unset TEST_MUX_* overrides before comparison')
    if args.churn and (args.parallel or args.duplex):
        parser.error('churn is sequential and cannot run parallel transfers')
    if args.duplex and args.mib % 2:
        parser.error('duplex requires an even MiB count')
    if args.stream_window > 1 << 20:
        parser.error('historical mux supports up to 1 MiB per stream; use --adaptive for the wider after run')
    if not 1 <= args.connections <= 16 or not 1 <= args.streams <= args.connections * 1024:
        parser.error('require 1–16 connections and at most 1024 streams per connection')
    if min(args.samples, args.mib, args.rounds) < 1 or not 0 <= args.delay_ms <= 250:
        parser.error('require positive samples, MiB and rounds, and 0–250 ms delay')
    if not 0 <= args.parallel <= min(args.streams, 64) or (args.parallel and args.mib % args.parallel):
        parser.error('parallelism must be 0–64, fit the stream count and divide the MiB count')
    if not 16384 <= args.stream_window <= args.connection_window <= 16 << 20:
        parser.error('require 16 KiB <= stream window <= connection window <= 16 MiB')
    if args.adaptive and args.connection_window < 8 << 20:
        parser.error('adaptive comparison requires at least 8 MiB aggregate credit')
    labels = ['before', 'after']
    if args.adaptive:
        labels.append('adaptive')
    if args.controls:
        labels.extend(['standard', 'preconnect'])
    for i in range(args.rounds):
        for label in (labels if i % 2 == 0 else reversed(labels)):
            print(json.dumps(measure(args, label, i + 1)), flush=True)


if __name__ == '__main__':
    main()
