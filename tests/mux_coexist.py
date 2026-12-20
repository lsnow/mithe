"""Mixed standard and mux traffic on one listener, using the installed-code path."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import socket
import ssl
import tempfile
import time

from benchmark import roundtrip
from control import call
from loopback import (HOST, certificate, check_half_close, fd_count, proxy, receive,
                      tunnel, udp_roundtrip, wait_stats)
from mux_transport import ALPN, eof, listener, settings


def check_metrics(path, connections, streams, opened):
    expected = dict(mux_connections=connections, mux_streams=streams,
                    mux_streams_opened=opened, mux_streams_failed=0)
    deadline = time.monotonic() + 4
    while True:
        stats = call(path, b'performance')
        if all(stats[k] == v for k, v in expected.items()):
            return
        assert time.monotonic() < deadline, (expected, stats)
        time.sleep(.02)


def exercise(pairs):
    # Distinct payloads and concurrent replies detect cross-delivery even when
    # two different mux transports both start their stream IDs at one.
    with ThreadPoolExecutor(len(pairs)) as pool:
        jobs = [pool.submit(roundtrip, pair, bytes([i]) + os.urandom(65536))
                for i, pair in enumerate(pairs)]
        for job in jobs:
            job.result()


def route(port, cert, protocol, backend):
    context = ssl.create_default_context(cafile=cert)
    if protocol:
        context.set_alpn_protocols([protocol])
    with socket.create_connection((HOST, port), timeout=4) as raw, \
            context.wrap_socket(raw, server_hostname='localhost') as peer:
        assert peer.selected_alpn_protocol() == protocol
        if protocol == ALPN:
            # Bad mux authentication must not be forwarded to either fallback.
            assert receive(peer, 11) == settings()
            peer.sendall(settings() + b'0' * 56)
            eof(peer)
            return
        request = b'GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: loopback\r\nConnection: close\r\n\r\n'
        peer.sendall(request)
        with backend.accept()[0] as dest:
            dest.settimeout(4)
            assert receive(dest, len(request)) == request
            response = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
            dest.sendall(response)
            assert receive(peer, len(response)) == response


def check(work):
    cert, key = certificate(work)
    control = work / 'server.sock'
    plain, pooled_dir, mux_a, mux_b = (work / name for name in ('plain', 'pooled', 'mux-a', 'mux-b'))
    for directory in (plain, pooled_dir, mux_a, mux_b):
        directory.mkdir()
    tls = dict(cert=cert, sni='localhost')
    mux = dict(enabled=True, connections=1)
    with ExitStack() as resources:
        target, default, override = [resources.enter_context(listener()) for _ in range(3)]
        sl, cl, cl_pre = [resources.enter_context(tempfile.TemporaryFile()) for _ in range(3)]
        policy = dict(cert=cert, key=key, alpn=['http/1.1'],
                      alpn_port_override={'http/1.1': override.getsockname()[1]})
        port, server = resources.enter_context(proxy(work, 'server', policy, default.getsockname()[1],
            mux=dict(enabled=True), passwords=['standard', 'shared'], control_socket=str(control), stderr=sl))
        wait_stats(server, sl, active=0)
        baseline = fd_count(server)
        with proxy(plain, 'client', tls, port, passwords=['standard']) as (standard, _), \
                tunnel(standard, target) as ordinary:
            with proxy(mux_a, 'client', dict(tls, alpn=['http/1.1']), port, passwords=['shared'],
                       mux=mux, preconnect_size=1, preconnect_timeout=60, stderr=cl) as (first, client), \
                    tunnel(first, target) as a, tunnel(first, target) as b:
                wait_stats(client, cl, preconnect_ready=1, preconnect_hits=0)
                # A standard client using the same HTTP ALPN as the fallback
                # still gets normal authenticated forwarding and preconnection reuse.
                with proxy(pooled_dir, 'client', dict(tls, alpn=['http/1.1']), port, passwords=['standard'],
                           preconnect_size=1, preconnect_timeout=60, stderr=cl_pre) as (pre, pre_client):
                    wait_stats(pre_client, cl_pre, preconnect_ready=1)
                    with tunnel(pre, target) as pooled:
                        exercise([ordinary, pooled, a, b])
                        wait_stats(pre_client, cl_pre, preconnect_hits=1)
                with proxy(mux_b, 'client', tls, port, passwords=['shared'], mux=mux) as (second, _), \
                        tunnel(second, target) as c:
                    check_metrics(control, 2, 3, 3)
                    exercise([ordinary, a, b, c])
                    udp_roundtrip(standard, HOST, socket.AF_INET)
                    udp_roundtrip(first, HOST, socket.AF_INET)
                    wait_stats(client, cl, preconnect_hits=1, preconnect_ready=1)
                    route(port, cert, None, default)
                    route(port, cert, 'http/1.1', override)
                    route(port, cert, ALPN, None)
                    wait_stats(server, sl, fallbacks=2, udp=0)
                    check_metrics(control, 2, 3, 3)
                    exercise([ordinary, a, b, c])
                check_metrics(control, 1, 2, 3)
                # Reload just the shared listener. Old streams must drain in
                # place while both protocols admit new work on the same port.
                server.send_signal(signal.SIGHUP)
                wait_stats(server, sl, reloads=1)
                exercise([ordinary, a, b])
                with tunnel(first, target) as fresh, tunnel(standard, target) as plain_new:
                    check_metrics(control, 2, 3, 4)
                    exercise([ordinary, a, b, fresh, plain_new])
                check_half_close(standard, target)
            check_metrics(control, 0, 0, 4)
            roundtrip(ordinary, b'standard survives mux teardown')
        wait_stats(server, sl, active=0, udp=0, fallbacks=2, dial_active=0)
        deadline = time.monotonic() + 3
        while fd_count(server) != baseline:
            assert time.monotonic() < deadline, (baseline, fd_count(server))
            time.sleep(.02)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp))
    print('Shared listener: standard TCP, mux, UDP, preconnect, fallback, reload and cleanup OK')
