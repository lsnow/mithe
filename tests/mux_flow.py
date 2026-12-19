"""Mux credit arithmetic on the wire, scheduling and real backpressure."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from pathlib import Path
import os
import select
import socket
import ssl
import struct
import tempfile
from unittest.mock import patch

import mux_client as fixture
from loopback import HOST, proxy, receive, tunnel, wait_stats
from mux_client import (OPEN, OK, DATA, FIN, RESET, UPDATE, TARGET, accept, client, frame,
                        read, reply, request, update)
from mux_transport import ALPN, DIGEST, eof, listener, settings

WINDOW = 16384


def quiet(peer):
    assert not peer.pending() and not select.select([peer], [], [], .08)[0]


def payload(peer, sid, expected):
    got = bytearray()
    lengths = []
    while len(got) < len(expected):
        kind, stream, part = read(peer)
        assert (kind, stream) == (DATA, sid) and 0 < len(part) <= 16376
        lengths.append(len(part))
        got.extend(part)
    assert got == expected
    return lengths


def open_stream(peer, sid, local):
    assert read(peer) == (OPEN, sid, TARGET)
    peer.sendall(frame(OK, sid))
    reply(local)


@contextmanager
def session(total=WINDOW):
    with client() as (port, srv), request(port) as local, accept(srv, window=WINDOW, total=total) as peer:
        open_stream(peer, 1, local)
        yield port, local, peer


def check_gates():
    with session() as (port, local, peer):
        data = os.urandom(WINDOW + 17)
        local.sendall(data)
        payload(peer, 1, data[:WINDOW])
        quiet(peer)
        peer.sendall(update(1, 17))
        quiet(peer)  # Restoring just the stream is insufficient.
        peer.sendall(update(0, 3))
        payload(peer, 1, data[WINDOW:WINDOW + 3])
        quiet(peer)
        peer.sendall(update(0, 14))
        payload(peer, 1, data[-14:])
        local.shutdown(socket.SHUT_WR)
        assert read(peer) == (FIN, 1, b'')  # FIN requires no credit.
        with request(port, early=b'abc') as other:
            open_stream(peer, 2, other)
            quiet(peer)
            peer.sendall(update(0, 1))
            payload(peer, 2, b'a')
            peer.sendall(update(0, 2))
            payload(peer, 2, b'bc')
            peer.sendall(frame(RESET, 2) + frame(FIN, 1))
            eof(local)
            eof(other)


def check_quantum():
    with client() as (port, srv), request(port) as local, accept(srv) as peer:
        assert read(peer) == (OPEN, 1, TARGET)
        # Queue the burst behind OPEN_OK. An idle sibling must not cap it.
        with request(port) as idle:
            open_stream(peer, 2, idle)
            data = os.urandom(65536)
            local.sendall(data)
            peer.sendall(frame(OK, 1))
            reply(local)
            lengths = payload(peer, 1, data)
            assert lengths[:3] == [4096, 8192, 16376], lengths
            quiet(peer)
            # Control and small sibling traffic still make progress while
            # the bulk stream waits for credit. No coalescing delay.
            peer.sendall(frame(8, 0, b'pingtest'))
            assert receive(peer, 16) == frame(9, 0, b'pingtest')
            idle.sendall(b'z')
            assert read(peer) == (DATA, 2, b'z')
            local.sendall(data[:32768])
            peer.sendall(update(1, 32768))
            assert payload(peer, 1, data[:32768]) == [4096, 8192, 16376, 4104]
            local.sendall(data[:16384])
            peer.sendall(update(1, 16384))
            assert payload(peer, 1, data[:16384]) == [8192, 8192]
            local.sendall(data[:16384])
            peer.sendall(update(1, 16384))
            assert payload(peer, 1, data[:16384]) == [12288, 4096]
            local.sendall(b'x' + data[:12288])
            peer.sendall(update(1, 1))
            assert read(peer) == (DATA, 1, b'x')
            peer.sendall(update(1, 12288))
            assert payload(peer, 1, data[:12288]) == [4096, 8192]
            local.shutdown(socket.SHUT_WR)
            assert read(peer) == (FIN, 1, b'')
            peer.sendall(frame(FIN, 1) + frame(RESET, 2))
            eof(local)
            eof(idle)


def check_rotation():
    with session() as (port, local, peer), ExitStack() as stack:
        local.sendall(b'x' * WINDOW)
        payload(peer, 1, b'x' * WINDOW)
        sockets = [local]
        for sid in (2, 3, 4):
            other = stack.enter_context(request(port))
            open_stream(peer, sid, other)
            sockets.append(other)
        for sid, sock in enumerate(sockets, 1):
            sock.sendall(bytes([sid]) * WINDOW)
        peer.sendall(update(1, WINDOW))
        quiet(peer)
        for _ in range(4):
            peer.sendall(update(0, WINDOW))
            seen = set()
            for _ in sockets:
                kind, sid, part = read(peer)
                assert kind == DATA and part == bytes([sid]) * 4096
                seen.add(sid)
            assert seen == {1, 2, 3, 4}, seen
        peer.sendall(update(0, WINDOW))
        for sock in sockets:
            sock.shutdown(socket.SHUT_WR)
        assert {read(peer) for _ in sockets} == {(FIN, i, b'') for i in range(1, 5)}


def check_batch(fragment):
    # Park twenty writers behind one aggregate gate so readiness does not
    # depend on how epoll grouped their socket events. Keep the request and
    # early data within one SOCKS read. Each encoded DATA frame is 257 B.
    env = {'TEST_MUX_FRAGMENT': '1'} if fragment else {}
    with patch.dict(os.environ, env), client(limit=21) as (port, srv), request(port) as first, \
            accept(srv, 21, window=WINDOW, total=WINDOW) as peer, ExitStack() as stack:
        open_stream(peer, 1, first)
        first.sendall(b'x' * WINDOW)
        payload(peer, 1, b'x' * WINDOW)
        expected = bytearray()
        sockets = []
        for sid in range(2, 22):
            data = bytes([sid]) * 249
            sock = stack.enter_context(request(port, early=data))
            sockets.append(sock)
            open_stream(peer, sid, sock)
            expected.extend(frame(DATA, sid, data))
        quiet(peer)
        peer.sendall(update(0, 20 * 249))
        # SSLSocket.recv returns at most one TLS record. Verify both the
        # 16-frame cap and byte-exact resumption in the middle of a header.
        head = peer.recv(16384)
        assert len(head) == (517 if fragment else 16 * 257), len(head)
        assert head + receive(peer, len(expected) - len(head)) == expected
        quiet(peer)
        for sock in sockets:
            sock.shutdown(socket.SHUT_WR)
        assert {read(peer) for _ in sockets} == {(FIN, sid, b'') for sid in range(2, 22)}
        peer.sendall(frame(RESET, 1) + b''.join(frame(FIN, sid) for sid in range(2, 22)))
        for sock in sockets:
            eof(sock)
        eof(first)


def check_parked():
    with session() as (port, first, peer), request(port) as second, request(port) as third:
        open_stream(peer, 2, second)
        open_stream(peer, 3, third)
        first.sendall(b'x' * WINDOW)
        payload(peer, 1, b'x' * WINDOW)
        second.sendall(b'discard')
        third.sendall(b'pending')
        quiet(peer)
        # RX progress must wake a credit-only turn even while TX is parked.
        peer.sendall(frame(DATA, 3, b'r' * 8192))
        assert receive(third, 8192) == b'r' * 8192
        assert {read(peer), read(peer)} == {(UPDATE, sid, struct.pack('!I', 8192)) for sid in (0, 3)}
        peer.sendall(frame(RESET, 2))
        eof(second)
        # No further EPOLLIN is needed, even after repeated one-byte grants.
        for byte in b'pending':
            peer.sendall(update(0, 1))
            assert read(peer) == (DATA, 3, bytes([byte]))
        third.shutdown(socket.SHUT_WR)
        assert read(peer) == (FIN, 3, b'')
        peer.sendall(frame(FIN, 3) + frame(RESET, 1))
        eof(third)
        eof(first)


def check_updates():
    with session(2 * WINDOW) as (port, local, peer):
        local.sendall(b'a' * WINDOW + b'b')
        payload(peer, 1, b'a' * WINDOW)
        quiet(peer)  # Aggregate alone cannot override the stream limit.
        with request(port) as other:
            open_stream(peer, 2, other)
            other.sendall(b'live')
            payload(peer, 2, b'live')
            peer.sendall(update(1, 1))
            payload(peer, 1, b'b')
            peer.sendall(update(1, WINDOW + 1))
            assert read(peer) == (RESET, 1, b'')
            eof(local)
            peer.sendall(frame(DATA, 1, b'z' * 8192) + frame(DATA, 2, b'y' * 8192))
            assert receive(other, 8192) == b'y' * 8192
            # Discarded late DATA returns only aggregate credit.
            assert {read(peer), read(peer)} == {(UPDATE, 0, struct.pack('!I', WINDOW)),
                                                (UPDATE, 2, struct.pack('!I', 8192))}
            peer.sendall(update(0, WINDOW + 6))  # Only WINDOW + 5 were actually sent.
            eof(peer)
            eof(other)
    with session() as (_, local, peer):
        peer.sendall(update(0, 1))  # Cannot grant beyond initial credit.
        eof(peer)
        eof(local)


def check_consumption():
    with session() as (_, local, peer):
        peer.sendall(frame(DATA, 1, b'x' * 8191))
        assert receive(local, 8191) == b'x' * 8191
        quiet(peer)
        peer.sendall(frame(DATA, 1, b'y'))
        assert receive(local, 1) == b'y'
        # Both credit levels became due together and share one TLS record.
        assert peer.recv(16384) == update(0, 8192) + update(1, 8192)
        quiet(peer)


def check_direct_rx():
    with session() as (port, local, peer), request(port) as other:
        open_stream(peer, 2, other)
        # A split frame borrows decoder scratch, the next frame borrows
        # TLS input. Deliver both in order and return exactly one grant pair.
        data = os.urandom(8192)
        first = frame(DATA, 1, data[:5001])
        peer.sendall(first[:123])
        peer.sendall(first[123:] + frame(DATA, 1, data[5001:]) + frame(FIN, 1))
        assert receive(local, len(data)) == data
        eof(local)
        assert {read(peer), read(peer)} == {(UPDATE, sid, struct.pack('!I', len(data))) for sid in (0, 1)}
        # A direct write must not bypass the sealed direction. Restore only
        # aggregate credit for the rejected bytes and keep the sibling alive.
        peer.sendall(frame(DATA, 1, data) + frame(DATA, 2, b'live'))
        assert {read(peer), read(peer)} == {(RESET, 1, b''), (UPDATE, 0, struct.pack('!I', len(data)))}
        assert receive(other, 4) == b'live'
        peer.sendall(frame(RESET, 2))
        eof(other)


def check_saturated():
    # Stop reading the SOCKS socket. PONG marks the end of each batch so
    # grants can be measured without assuming a particular TCP buffer size.
    for total in (WINDOW, 2 * WINDOW):
        with session(total) as (port, local, peer):
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            local.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            sent = 0
            returned = [0, 0]
            for turn in range(2048):
                room = min(WINDOW + returned[1], total + returned[0]) - sent
                assert room >= 0
                if not room and turn and not select.select([peer], [], [], .05)[0]:
                    break
                n = min(room, 8192)
                ping = struct.pack('!Q', turn)
                peer.sendall((frame(DATA, 1, b'x' * n) if n else b'') + frame(8, 0, ping))
                sent += n
                while True:
                    version, kind, length, sid = struct.unpack('!BBHI', receive(peer, 8))
                    assert version == 1
                    body = receive(peer, length)
                    if kind == 9:
                        assert sid == 0 and body == ping
                        break
                    assert kind == UPDATE and sid in (0, 1) and length == 4
                    returned[sid] += int.from_bytes(body, 'big')
                    assert returned[sid] <= sent
            else:
                raise AssertionError('receiver kept granting credit without draining')
            assert sent - returned[1] == WINDOW
            peer.sendall(frame(DATA, 1, b'!'))  # One byte beyond advertised credit.
            if total == WINDOW:
                eof(peer)
                continue
            # Stream violation: discard the backlog, restore aggregate credit
            # exactly once and keep the physical connection usable.
            seen_reset = False
            while not seen_reset or returned[0] < sent + 1:
                kind, sid, part = read(peer)
                if kind == RESET:
                    assert sid == 1 and not seen_reset
                    seen_reset = True
                else:
                    assert kind == UPDATE and sid == 0
                    returned[0] += int.from_bytes(part, 'big')
            assert returned[0] == sent + 1
            with request(port) as other:
                open_stream(peer, 2, other)
                peer.sendall(frame(DATA, 2, b'ok'))
                assert receive(other, 2) == b'ok'


def check_adaptive():
    initial = 1 << 20
    limit = initial + 12345  # Last growth step must clamp, even for an odd limit.
    total = 4 * initial
    windows = dict(stream_window=limit, connection_window=total)
    with client(windows=windows) as (port, srv), request(port) as local, \
            accept(srv, window=limit, total=total) as peer:
        open_stream(peer, 1, local)
        first = os.urandom(initial)
        local.sendall(first + b'a' * 8193)
        payload(peer, 1, first)
        quiet(peer)
        peer.sendall(update(1, 4096))
        payload(peer, 1, b'a' * 8192)  # 4096 returned + 4096 of growth.
        quiet(peer)
        peer.sendall(update(1, initial + 4096))
        local.sendall(b'b' * limit)
        payload(peer, 1, b'a' + b'b' * (limit - 1))
        quiet(peer)
        peer.sendall(update(1, limit))
        payload(peer, 1, b'b')
        with request(port) as other:
            open_stream(peer, 2, other)
            # Held capacity is not outstanding DATA and cannot be refunded.
            peer.sendall(update(2, 1))
            assert read(peer) == (RESET, 2, b'')
            eof(other)
        chunk = b'x' * 8192
        peer.sendall(frame(DATA, 1, chunk) * 15)
        assert receive(local, 15 * len(chunk)) == chunk * 15
        quiet(peer)
        peer.sendall(frame(DATA, 1, chunk))
        assert receive(local, len(chunk)) == chunk
        assert {read(peer), read(peer)} == {(UPDATE, sid, struct.pack('!I', 131072)) for sid in (0, 1)}
        peer.sendall(frame(RESET, 1))
        eof(local)
    # A smaller peer offer still wins, including the old batching rules.
    with client(windows=windows) as (port, srv), request(port) as local, \
            accept(srv, window=WINDOW, total=total) as peer:
        open_stream(peer, 1, local)
        peer.sendall(frame(DATA, 1, chunk))
        assert receive(local, len(chunk)) == chunk
        assert read(peer) == (UPDATE, 1, struct.pack('!I', len(chunk)))


def check_slow(window=WINDOW):
    limits = dict(keepalive_interval=0, stream_window=window, connection_window=2 * window)
    with tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, listener() as target, \
            proxy(work, 'server', server_tls, stderr=sl, mux=limits) as (upstream, sp), \
            proxy(work, 'client', fixture.tls, upstream, stderr=cl, mux=dict(connections=1, **limits)) as (port, cp), \
            tunnel(port, target) as (a, b), tunnel(port, target) as (x, y):
        for src, dst in ((a, b), (b, a)):
            src.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            src.settimeout(15)
            dst.settimeout(15)
            data = os.urandom(8 * 1024 * 1024 + 123)
            with ThreadPoolExecutor(1) as pool:
                writer = pool.submit(src.sendall, data)
                try:
                    assert select.select([dst], [], [], 3)[0]
                    for i in range(24):
                        sample = os.urandom(64 + i)
                        x.sendall(sample)
                        assert receive(y, len(sample)) == sample
                        y.sendall(sample)
                        assert receive(x, len(sample)) == sample
                    assert not writer.done(), 'slow transfer was not backpressured'
                    assert receive(dst, len(data)) == data
                    writer.result()
                finally:
                    if not writer.done():
                        src.shutdown(socket.SHUT_WR)
        wait_stats(cp, cl, active=2, tls_ok=1, dial_started=1)
        wait_stats(sp, sl, active=1, tls_ok=1, dial_started=2)


def check_budget():
    limits = dict(max_streams=1024, stream_window=16 << 20, connection_window=16 << 20, keepalive_interval=0)
    policy = settings(streams=1024, window=16 << 20, total=16 << 20)
    tls = ssl.create_default_context(cafile=cert)
    tls.set_alpn_protocols([ALPN])
    with tempfile.TemporaryFile() as log, proxy(work, 'server', server_tls, stderr=log, mux=limits) as (port, proc), \
            ExitStack() as stack:
        def offer():
            raw = stack.enter_context(socket.create_connection((HOST, port), timeout=4))
            peer = stack.enter_context(tls.wrap_socket(raw, server_hostname='localhost'))
            assert receive(peer, 11) == policy
            peer.sendall(policy + DIGEST)
            return peer
        peers = []
        for _ in range((512 << 20) // ((24 << 20) + 65536)):
            peer = offer()
            assert receive(peer, 11) == policy
            peers.append(peer)
        eof(offer())
        peers.pop().close()
        wait_stats(proc, log, active=len(peers), dial_started=0)
        assert receive(offer(), 11) == policy


with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, TEST_MUX_CLIENT='1'):
    work = Path(tmp)
    cert, key = fixture.setup(tmp)
    server_tls = dict(cert=cert, key=key, alpn=[ALPN, 'http/1.1'])
    check_gates()
    check_quantum()
    check_rotation()
    check_batch(False)
    check_batch(True)
    check_parked()
    check_updates()
    check_consumption()
    check_direct_rx()
    check_saturated()
    check_adaptive()
    check_slow()
    check_slow(2 << 20)
    check_budget()
    print('Mux flow: credits, adaptive quanta, rotation, TLS batches, partial writes, reset, slow consumers and budget OK')
