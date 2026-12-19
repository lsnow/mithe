"""Opt-in Linux loopback profiler. See docs/mux-profile.md for measurement scopes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import shlex
import signal
import socket
import subprocess
import tempfile
import time
from unittest.mock import patch

from benchmark import bulk, record_cpu, relay_cpu_ns, roundtrip, rss_kib
from loopback import certificate, fd_count, proxy, tunnel, wait_stats
from mux_transport import ALPN, listener


def snapshot(proc, log):
    start = os.fstat(log.fileno()).st_size
    proc.send_signal(signal.SIGUSR2)
    for _ in range(200):
        for line in os.pread(log.fileno(), 8192, start).splitlines(keepends=True):
            if line.startswith(b'profile ') and line.endswith(b'\n'):
                return {key: int(value) for key, value in
                        (field.split('=') for field in line.decode().split()[1:])}
        time.sleep(.005)
    raise RuntimeError('No counters from test-mux-profile')


@contextmanager
def record(proc, output):
    # Attach to the event-loop TID, not the Python generator or DNS workers.
    control, child = socket.socketpair()
    with control, child:
        control.settimeout(10)
        fd = child.fileno()
        command = ['perf', 'record', '-q', '-N', '-e', 'cycles:u', '-c', '500003', '-t', str(proc.pid),
                   '-o', output, '-D', '-1', '--control', f'fd:{fd},{fd}']
        perf = subprocess.Popen(command, pass_fds=(fd,))
        child.close()
        try:
            control.sendall(b'enable\n')
            if control.recv(4, socket.MSG_WAITALL) != b'ack\n':
                raise RuntimeError('perf did not enable sampling')
            yield
        finally:
            perf.send_signal(signal.SIGINT)
            try:
                status = perf.wait(timeout=10)
            except subprocess.TimeoutExpired:
                perf.kill()
                perf.wait()
                raise
            # Some perf versions re-raise SIGINT after flushing the recording.
            if status not in (0, -signal.SIGINT) or not output.stat().st_size:
                raise RuntimeError(f'perf exited with {status}')


def traced(directory, binary, output):
    # -D preserves the PID observed by proxy(). Collect counts, never payloads.
    wrapper = directory / output.stem
    command = ['strace', '-D', '-qq', '-c', '-e', 'trace=epoll_wait,epoll_ctl,sendto,recvfrom,read,write',
               '-o', str(output), str(binary)]
    wrapper.write_text('#!/bin/sh\nexec ' + shlex.join(command) + ' "$@"\n')
    wrapper.chmod(0o700)
    return wrapper


def measure(args, directory):
    mux = args.mode == 'mux'
    instrument = args.tool == 'counts'
    name = 'test-mux-profile' if instrument else ('test-mux-transport' if mux else 'trojan')
    binary = args.build.resolve() / name
    cert, key = certificate(directory)
    limits = dict(max_streams=1024, idle_timeout=0, keepalive_interval=0,
                  stream_window=args.stream_window, connection_window=args.connection_window)
    procs, logs = {}, {}
    result = dict(mode=args.mode, workload=args.workload, streams=args.streams, tool=args.tool,
                  amount=args.amount, connections=args.connections if mux else None)
    result['delay_ms'] = args.delay_ms
    if mux:
        result.update(stream_window=args.stream_window, connection_window=args.connection_window)
    with ExitStack() as stack:
        if mux:
            stack.enter_context(patch.dict(os.environ, TEST_MUX_CLIENT='1'))
        elif os.environ.get('TEST_MUX_CLIENT') is not None:
            raise RuntimeError('Unset TEST_MUX_CLIENT for the standard baseline')
        target = stack.enter_context(listener())
        port = 443
        for role in ('server', 'client'):
            server = role == 'server'
            if not server and args.delay_ms:
                from mux_delay import delayed
                port = stack.enter_context(delayed(port, args.delay_ms))
            tls = (dict(cert=cert, key=key, alpn=([ALPN] if mux else []) + ['http/1.1']) if server else
                   dict(cert=cert, sni='localhost', alpn=['http/1.1']))
            options = dict(max_connections=max(4096, args.streams + 16))
            if mux:
                options['mux'] = limits if server else dict(limits, connections=args.connections)
            exe = traced(directory, binary, args.out / (role + '.strace')) if args.tool == 'strace' else binary
            logs[role] = stack.enter_context(tempfile.TemporaryFile())
            port, procs[role] = stack.enter_context(proxy(directory, role, tls, port, binary=exe,
                                                         stderr=logs[role], **options))
        payload = os.urandom(64)
        with tunnel(port, target) as warm:
            roundtrip(warm, payload)
        time.sleep(.2)
        baseline = {r: fd_count(p) for r, p in procs.items()}
        with ExitStack() as streams:
            pairs = []
            for _ in range(args.streams):
                pair = streams.enter_context(tunnel(port, target))
                for sock in pair:
                    sock.settimeout(30)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                roundtrip(pair, payload)
                pairs.append(pair)
            wait_stats(procs['client'], logs['client'], active=args.streams,
                       tls_ok=args.connections if mux else args.streams + 1)
            result['rss_kib'] = {r: rss_kib(p) for r, p in procs.items()}
            with ExitStack() as sampling:
                if args.tool == 'perf':
                    for role, proc in procs.items():
                        sampling.enter_context(record(proc, args.out / (role + '.data')))
                if instrument:
                    before = {r: snapshot(p, logs[r]) for r, p in procs.items()}
                processes = (procs['client'], procs['server'])
                cpu = relay_cpu_ns(processes)
                if args.workload == 'echo' and args.amount:
                    start = time.perf_counter()
                    for i in range(args.amount):
                        roundtrip(pairs[i % len(pairs)], payload)
                    result['echo_per_s'] = round(args.amount / (time.perf_counter() - start), 1)
                elif args.amount:
                    a, b = pairs[0] if args.workload == 'upload' else pairs[0][::-1]
                    with ThreadPoolExecutor(1) as workers:
                        result['mib_s'] = bulk(workers, a, b, args.amount)
                if args.amount:
                    record_cpu(result, 'cpu_us_per_unit', processes, cpu, args.amount)
                if instrument:
                    time.sleep(.05)  # Allow the final grants to arrive before sampling.
                    for role, proc in procs.items():
                        after = snapshot(proc, logs[role])
                        result[role] = {key: value - before[role][key] for key, value in after.items()}
        wait_stats(procs['client'], logs['client'], active=0)
        deadline = time.monotonic() + 10
        while any(fd_count(p) != baseline[r] for r, p in procs.items()):
            if time.monotonic() >= deadline:
                raise RuntimeError('FD count did not return to warm baseline')
            time.sleep(.02)
    if args.tool == 'strace':
        # The detached tracer may finish writing just after the tracee exits.
        for role in procs:
            report = args.out / (role + '.strace')
            deadline = time.monotonic() + 5
            while not report.exists() or not report.read_text().rstrip().endswith('total'):
                if time.monotonic() >= deadline:
                    raise RuntimeError(f'Missing strace summary: {report}')
                time.sleep(.02)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('--mode', choices=['standard', 'mux'], default='mux')
    parser.add_argument('--tool', choices=['native', 'perf', 'counts', 'strace'], default='native')
    parser.add_argument('--workload', choices=['upload', 'download', 'echo'], default='upload')
    parser.add_argument('--streams', type=int, default=1)
    parser.add_argument('--connections', type=int, default=2)
    parser.add_argument('--stream-window', type=int, default=65536, help='mux stream credit in bytes')
    parser.add_argument('--connection-window', type=int, default=1048576, help='mux aggregate credit in bytes')
    parser.add_argument('--delay-ms', type=int, default=0, help='one-way loopback relay delay')
    parser.add_argument('--amount', type=int, default=128, help='MiB or 64-byte echo iterations')
    parser.add_argument('--out', type=Path, help='new directory for perf or strace files')
    args = parser.parse_args()
    if not 1 <= args.connections <= 16 or args.streams < 1 or args.amount < 0:
        parser.error('invalid connections, streams or amount')
    if not 0 <= args.delay_ms <= 250:
        parser.error('one-way delay must be between 0 and 250 ms')
    if not 16384 <= args.stream_window <= args.connection_window <= 16 << 20:
        parser.error('require 16 KiB <= stream window <= connection window <= 16 MiB')
    if args.amount == 0 and args.tool != 'strace':
        parser.error('zero amount is reserved for strace baseline runs')
    if args.mode == 'mux' and args.streams > 1024 * args.connections:
        parser.error('stream count exceeds configured mux capacity')
    if args.tool in ('perf', 'strace'):
        if not args.out:
            parser.error('--out is required for perf and strace')
        args.out = args.out.resolve()
        args.out.mkdir(mode=0o700, parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(measure(args, Path(tmp))))


if __name__ == '__main__':
    main()
