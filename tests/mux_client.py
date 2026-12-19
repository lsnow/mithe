"""Real SOCKS5 and TLS sockets; a scripted v1 peer, not a proxy server."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from pathlib import Path
import os
import select
import socket
import ssl
import struct
import tempfile
import time
from unittest.mock import patch

from loopback import HOST, certificate, endpoint, fd_count, proxy, receive, wait_stats, udp_roundtrip
from mux_transport import ALPN, DIGEST, listener, settings, eof

OPEN, OK, ERROR, DATA, FIN, RESET, UPDATE = range(1, 8)
TARGET = endpoint('localhost', 8080)


def frame(kind, sid, data=b''):
    return struct.pack('!BBHI', 1, kind, len(data), sid) + data


def update(sid, delta):
    return frame(UPDATE, sid, struct.pack('!I', delta))


def read(peer):
    version, kind, length, sid = struct.unpack('!BBHI', receive(peer, 8))
    assert version == 1 and (sid or kind == UPDATE) and length <= 16376
    return kind, sid, bytes(receive(peer, length))


def reply(local, code=0):
    data = receive(local, 10)
    assert data == bytes([5, code]) + bytes.fromhex('0001000000000000'), data
    if code:
        eof(local)


def request(port, target=TARGET, early=b''):
    local = socket.create_connection((HOST, port), timeout=5)
    local.sendall(b'\x05\x01\x00')
    assert receive(local, 2) == b'\x05\x00'
    local.sendall(b'\x05\x01\x00' + target + early)
    return local


@contextmanager
def client(connections=1, limit=4, windows=None, **options):
    with tempfile.TemporaryFile() as log, listener() as srv, \
            proxy(work, 'client', tls, srv.getsockname()[1], stderr=log,
                  mux=dict(connections=connections, max_streams=limit, keepalive_interval=0, **(windows or {})),
                  **options) as (port, proc):
        wait_stats(proc, log, active=0, dial_started=0)
        baseline = fd_count(proc)
        yield port, srv
        wait_stats(proc, log, active=0, dial_active=0)
        deadline = time.monotonic() + 3
        while fd_count(proc) != baseline:
            assert time.monotonic() < deadline, (baseline, fd_count(proc))
            time.sleep(.02)


@contextmanager
def accept(srv, limit=4, **limits):
    with srv.accept()[0] as raw:
        raw.settimeout(5)
        with server.wrap_socket(raw, server_side=True) as peer:
            assert peer.selected_alpn_protocol() == ALPN
            offer = settings(streams=limit, **limits)
            peer.sendall(offer)
            assert receive(peer, 67) == offer + DIGEST
            peer.sendall(offer)
            yield peer


def check_pair():
    with client(limit=2) as (port, srv), request(port, early=b'early') as a, accept(srv, 2) as peer:
        assert read(peer) == (OPEN, 1, TARGET)
        assert not select.select([a, peer], [], [], .1)[0] and not peer.pending()
        v6 = endpoint('::1', 443)
        with request(port, v6) as b:
            assert read(peer) == (OPEN, 2, v6)
            with request(port) as full:
                reply(full, 1)
            peer.sendall(frame(OK, 2) + frame(DATA, 2, b'reverse') + frame(OK, 1))
            reply(b)
            assert receive(b, 7) == b'reverse'
            reply(a)
            assert read(peer) == (DATA, 1, b'early')
            peer.sendall(frame(FIN, 2))
            eof(b)
            b.sendall(b'still writable')
            b.shutdown(socket.SHUT_WR)
            assert read(peer) == (DATA, 2, b'still writable')
            assert read(peer) == (FIN, 2, b'')
        addr = endpoint(HOST, 22)
        with request(port, addr) as rejected:
            assert read(peer) == (OPEN, 3, addr)
            peer.sendall(frame(ERROR, 3, b'\x05'))
            reply(rejected, 5)
        with request(port) as invalid:
            assert read(peer) == (OPEN, 4, TARGET)
            peer.sendall(frame(DATA, 4, b'too early'))
            reply(invalid, 1)
            assert read(peer) == (RESET, 4, b'')
        peer.sendall(frame(OK, 4) + frame(DATA, 1, b'alive'))
        assert receive(a, 5) == b'alive'
        a.shutdown(socket.SHUT_WR)
        assert read(peer) == (FIN, 1, b'')
        peer.sendall(frame(DATA, 1, b'last') + frame(FIN, 1))
        assert receive(a, 4) == b'last'
        eof(a)


def check_bulk():
    data = os.urandom(2 * 1024 * 1024 + 111)
    # Pipeline more than two DATA quanta, then switch to direct socket reads.
    early = 2 * 4096 + 111
    with client() as (port, srv), request(port, early=data[:early]) as a, accept(srv) as peer:
        assert read(peer) == (OPEN, 1, TARGET)
        peer.sendall(frame(OK, 1))
        reply(a)
        got = bytearray()
        with ThreadPoolExecutor(1) as pool:
            writer = pool.submit(a.sendall, data[early:])
            while len(got) < len(data):
                kind, sid, part = read(peer)
                assert (kind, sid) == (DATA, 1) and part
                got.extend(part)
                peer.sendall(update(1, len(part)) + update(0, len(part)))
            writer.result()
        a.shutdown(socket.SHUT_WR)
        assert got == data and read(peer) == (FIN, 1, b'')
        for i in range(0, len(data), 8192):
            peer.sendall(frame(DATA, 1, data[i:i + 8192]))
            assert receive(a, len(data[i:i + 8192])) == data[i:i + 8192]
            if (i + 8192) % 32768 == 0:
                grants = {read(peer), read(peer)}
                assert grants == {(UPDATE, sid, struct.pack('!I', 32768)) for sid in (0, 1)}
        peer.sendall(frame(FIN, 1))
        eof(a)


def check_duplex():
    data = os.urandom(1024 * 1024)
    with client() as (port, srv), request(port) as a, accept(srv) as peer, ThreadPoolExecutor(2) as pool:
        assert read(peer) == (OPEN, 1, TARGET)
        peer.sendall(frame(OK, 1))
        reply(a)
        upload = pool.submit(a.sendall, data)
        download = pool.submit(receive, a, len(data))
        sent = 0
        while sent < len(data):
            kind, sid, chunk = read(peer)
            if kind == UPDATE:
                # Echo consumed bytes and grants symmetrically, not on receipt.
                peer.sendall(frame(kind, sid, chunk))
                continue
            assert (kind, sid) == (DATA, 1) and chunk == data[sent:sent + len(chunk)]
            peer.sendall(frame(DATA, 1, chunk))
            sent += len(chunk)
        upload.result()
        assert download.result() == data
        peer.sendall(frame(RESET, 1))
        eof(a)


def check_cancel():
    with client() as (port, srv), request(port) as a, accept(srv) as peer:
        assert read(peer) == (OPEN, 1, TARGET)
        a.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        a.close()
        assert read(peer) == (RESET, 1, b'')
        peer.sendall(frame(OK, 1))
        with request(port) as b:
            assert read(peer) == (OPEN, 2, TARGET)
            peer.sendall(frame(OK, 2) + frame(DATA, 2, b'live'))
            reply(b)
            assert receive(b, 4) == b'live'
            peer.sendall(frame(RESET, 2))
            eof(b)


def check_disconnect():
    with client(connections=2) as (port, srv), request(port) as a, accept(srv) as first, accept(srv) as second:
        assert len(select.select([first, second], [], [], 3)[0]) == 1
        if not select.select([first], [], [], 0)[0]:
            first, second = second, first
        assert read(first) == (OPEN, 1, TARGET)
        first.sendall(frame(OK, 1))
        reply(a)
        with request(port) as b:
            assert read(second) == (OPEN, 1, TARGET)
            second.close()
            reply(b, 1)
            first.sendall(frame(DATA, 1, b'ok') + frame(RESET, 1))
            assert receive(a, 2) == b'ok'
            eof(a)
            assert not select.select([srv], [], [], .1)[0]


def check_expiry():
    with client(dial_timeout=1) as (port, srv), request(port) as a, accept(srv) as peer:
        assert read(peer) == (OPEN, 1, TARGET)
        with request(port) as b, request(port) as c:
            assert read(peer) == (OPEN, 2, TARGET)
            assert read(peer) == (OPEN, 3, TARGET)
            # Remove the middle deadline out of order. The confirmed stream
            # must remain usable after both neighbors expire.
            peer.sendall(frame(OK, 2))
            reply(b)
            for sid, local in ((1, a), (3, c)):
                reply(local, 6)
                assert read(peer) == (RESET, sid, b'')
            b.sendall(b'live')
            assert read(peer) == (DATA, 2, b'live')
            peer.sendall(frame(RESET, 2))
            eof(b)
    with client(dial_timeout=1) as (port, srv), request(port) as a, srv.accept()[0], request(port) as b:
        for local in (a, b):
            assert receive(local, 2) in (b'\x05\x01', b'\x05\x06')
            receive(local, 8)
            eof(local)


def check_many():
    with client(limit=128) as (port, srv), ExitStack() as stack:
        locals_ = [stack.enter_context(request(port)) for _ in range(100)]
        peer = stack.enter_context(accept(srv, 128))
        for sid in range(1, 101):
            assert read(peer) == (OPEN, sid, TARGET)
        peer.sendall(b''.join(frame(OK, sid) for sid in range(100, 0, -1)))
        for n, local in enumerate(locals_):
            reply(local)
            local.sendall(bytes([n]))
        seen = set()
        for _ in locals_:
            kind, sid, data = read(peer)
            assert kind == DATA and sid not in seen
            seen.add(sid)
            peer.sendall(frame(DATA, sid, data) + frame(RESET, sid))
        for n, local in enumerate(locals_):
            assert receive(local, 1) == bytes([n])
            eof(local)


def setup(tmp):
    global work, tls, server
    work = Path(tmp)
    cert, key = certificate(work)
    tls = dict(cert=cert, sni='localhost', alpn=['http/1.1'])
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    server.set_alpn_protocols([ALPN])
    return cert, key


def main(tmp):
    cert, key = setup(tmp)
    check_pair()
    check_bulk()
    check_duplex()
    check_cancel()
    check_disconnect()
    check_expiry()
    check_many()
    with proxy(work, 'server', dict(cert=cert, key=key, alpn=[ALPN, 'http/1.1'])) as (upstream, _), \
            proxy(work, 'client', tls, upstream) as (port, _):
        udp_roundtrip(port, HOST, socket.AF_INET)
    print('Mux client: admission, 100 streams, 2 MiB both ways, half-close, errors, timeout and standard UDP OK')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, TEST_MUX_CLIENT='1'):
        main(tmp)
