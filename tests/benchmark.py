"""Linux loopback benchmark. Run with python3 -B tests/benchmark.py ./trojan."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import math
import os
from pathlib import Path
import socket
import statistics
import tempfile
import time

from loopback import HOST, certificate, fd_count, proxy, receive, tunnel


def rss_kib(proc):
    for line in Path(f'/proc/{proc.pid}/smaps_rollup').read_text().splitlines():
        if line.startswith('Rss:'):
            return int(line.split()[1])
    raise RuntimeError('RSS unavailable')


def relay_cpu_ns(processes):
    # Linux schedstat reports time actually running on CPU for each epoll thread,
    # in client/server order. Exclude the Python driver and idle DNS workers.
    try:
        return [int(Path(f'/proc/{p.pid}/schedstat').read_text().split()[0]) for p in processes]
    except (OSError, IndexError, ValueError):
        return None


def record_cpu(stats, key, processes, start, units):
    end = relay_cpu_ns(processes)
    if start and end and all(b > a for a, b in zip(start, end)):
        stats[key] = [round((b - a) / units / 1000, 3) for a, b in zip(start, end)]


def roundtrip(pair, payload):
    source, target = pair
    source.sendall(payload)
    target.sendall(receive(target, len(payload)))
    if receive(source, len(payload)) != payload:
        raise RuntimeError('echo mismatch')


def bulk(pool, source, target, mib):
    block = os.urandom(1024 * 1024)

    def send():
        for _ in range(mib):
            source.sendall(block)

    buf = bytearray(len(block))
    view = memoryview(buf)
    start = time.perf_counter()
    writer = pool.submit(send)
    for _ in range(mib):
        offset = 0
        while offset < len(block):
            n = target.recv_into(view[offset:])
            if not n:
                raise EOFError('transfer interrupted')
            offset += n
        if buf != block:
            raise RuntimeError('bulk data mismatch')
    writer.result()
    return round(mib / (time.perf_counter() - start), 2)


def measure(args, listener, client, processes):
    stats = {'connections': args.connections, 'samples': args.samples, 'mib_per_direction': args.mib}
    payload = os.urandom(64)
    with tunnel(client, listener) as warmup:
        roundtrip(warmup, payload)
    time.sleep(.1)
    baseline = [fd_count(p) for p in processes]
    initial = sum(rss_kib(p) for p in processes)
    with ExitStack() as stack:
        pairs = []
        start = time.perf_counter()
        for _ in range(args.connections):
            pair = stack.enter_context(tunnel(client, listener))
            for sock in pair:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.settimeout(10)
            roundtrip(pair, payload)
            pairs.append(pair)
        stats['sequential_opens_per_s'] = round(len(pairs) / (time.perf_counter() - start), 1)
        stats['rss_kib'] = [rss_kib(p) for p in processes]
        stats['rss_growth_kib'] = sum(stats['rss_kib']) - initial
        latencies = []
        before = relay_cpu_ns(processes)
        for i in range(args.samples):
            start = time.perf_counter_ns()
            roundtrip(pairs[i % len(pairs)], payload)
            latencies.append((time.perf_counter_ns() - start) / 1000)
        record_cpu(stats, 'echo_cpu_us_per_rtt', processes, before, args.samples)
        latencies.sort()
        stats['echo_p50_us'] = round(statistics.median(latencies), 2)
        stats['echo_p95_us'] = round(latencies[math.ceil(len(latencies) * .95) - 1], 2)
        stats['echo_p99_us'] = round(latencies[math.ceil(len(latencies) * .99) - 1], 2)
        with ThreadPoolExecutor(max_workers=1) as pool:
            source, target = pairs[0]
            for name, a, b in [('upload', source, target), ('download', target, source)]:
                before = relay_cpu_ns(processes)
                stats[name + '_mib_s'] = bulk(pool, a, b, args.mib)
                record_cpu(stats, name + '_cpu_us_per_mib', processes, before, args.mib)
        end = time.monotonic() + args.soak
        cycles = 0
        while time.monotonic() < end:
            roundtrip(pairs[cycles % len(pairs)], payload)
            cycles += 1
        stats['soak_echoes'] = cycles
        stats['final_rss_kib'] = [rss_kib(p) for p in processes]
    for _ in range(300):
        if all(fd_count(p) <= n for p, n in zip(processes, baseline)):
            break
        time.sleep(.01)
    else:
        raise RuntimeError('descriptors did not return to baseline')
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--connections', type=int, default=256)
    parser.add_argument('--samples', type=int, default=2000)
    parser.add_argument('--mib', type=int, default=128)
    parser.add_argument('--soak', type=int, default=0, help='additional echo load in seconds')
    parser.add_argument('--cycles', type=int, default=1, help='repeat on the same two processes')
    parser.add_argument('--settle', type=int, default=0, help='idle seconds before measuring released RSS')
    args = parser.parse_args()
    if min(args.samples, args.mib, args.connections, args.cycles) < 1 or min(args.soak, args.settle) < 0:
        parser.error('counts must be positive and durations must be nonnegative')
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
        directory = Path(tmp)
        cert, key = certificate(directory)
        listener.bind((HOST, 0))
        listener.listen()
        listener.settimeout(5)
        binary = Path(args.binary).resolve()
        with proxy(directory, 'server', dict(cert=cert, key=key), binary=binary) as (server, sp):
            with proxy(directory, 'client', dict(cert=cert, sni='localhost'), server, binary=binary) as (client, cp):
                for cycle in range(1, args.cycles + 1):
                    result = measure(args, listener, client, (cp, sp))
                    if args.settle:
                        time.sleep(args.settle)
                    result['cycle'] = cycle
                    result['released_rss_kib'] = [rss_kib(p) for p in (cp, sp)]
                    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    main()
