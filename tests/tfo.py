"""Loopback Fast Open tests. No sysctl changes or packet-capture privileges."""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import sys
import tempfile
import time

from interop import check_tcp, check_udp
from loopback import BINARY, HOST, certificate, endpoint, proxy, receive, request, wait_stats

MOCK = Path(sys.argv[2]).resolve()
REQUIRE_SYN_DATA = '--require-syn-data' in sys.argv[3:]
TCP = dict(fast_open=True, fast_open_qlen=7)


def check_wire(work, cert, key, mode):
    if mode:
        os.environ['TEST_TFO'] = mode
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    auth = hashlib.sha224(b'loopback').hexdigest().encode()
    header = auth + b'\r\n\x01' + endpoint(HOST, 80) + b'\r\n'
    early = b'only-after-verified-handshake'
    with socket.socket() as listener, tempfile.TemporaryFile() as log:
        listener.bind((HOST, 0))
        if not mode and REQUIRE_SYN_DATA:
            listener.setsockopt(socket.IPPROTO_TCP, socket.TCP_FASTOPEN, 7)
        listener.listen()
        listener.settimeout(4)
        tls = dict(cert=cert, sni='localhost', session_ticket=True)
        with proxy(work, 'client', tls, listener.getsockname()[1], tcp=TCP, stderr=log,
                   binary=MOCK if mode else BINARY) as (port, proc):
            for _ in range(2):
                with socket.create_connection((HOST, port), timeout=4) as sock:
                    request(sock, 80, early)
                    with listener.accept()[0] as raw:
                        raw.settimeout(4)
                        # Withhold ServerHello. Even pipelined SOCKS data must wait.
                        deadline = time.monotonic() + 3
                        while True:
                            record = raw.recv(65535, socket.MSG_PEEK)
                            assert record and time.monotonic() < deadline
                            if len(record) >= 5 and len(record) >= 5 + int.from_bytes(record[3:5], 'big'):
                                break
                            time.sleep(.005)
                        time.sleep(.03)
                        record = raw.recv(65535, socket.MSG_PEEK)
                        assert record[0] == 22 and record[5] == 1  # Handshake, ClientHello
                        assert len(record) == 5 + int.from_bytes(record[3:5], 'big')
                        assert len(record) == 9 + int.from_bytes(record[6:9], 'big')
                        assert auth not in record and early not in record
                        assert not select.select([sock], [], [], 0)[0]
                        with ctx.wrap_socket(raw, server_side=True) as stream:
                            assert receive(sock, 10)[:2] == b'\x05\x00'
                            assert receive(stream, len(header) + len(early)) == header + early
                            stream.sendall(b'ok')
                            assert receive(sock, 2) == b'ok'
                            sock.shutdown(socket.SHUT_WR)
                            assert stream.recv(1) == b''
                            stream.unwrap().close()
            stats = wait_stats(proc, log, tls_ok=2, tfo_attempts=2, tls_resumed=1)
            assert stats['tls_failed'] == 0 and stats['tfo_listener'] == 0, stats
            if mode:
                assert stats['tfo_fallbacks'] == (0 if mode == 'deferred' else 2), stats
            elif REQUIRE_SYN_DATA:
                assert stats['tfo_syn_data'] > 0, stats
                print('ClientHello-only wire checks with confirmed SYN data:', stats['tfo_syn_data'])
    os.environ.pop('TEST_TFO', None)


def check_proxy(work, cert, key, mock):
    if mock:
        os.environ['TEST_TFO'] = 'unsupported'
    binary = MOCK if mock else BINARY
    with socket.socket() as target, tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, \
            proxy(work, 'server', dict(cert=cert, key=key, session_ticket=True),
                  tcp=TCP, binary=binary, stderr=sl) as (server, sp), \
            proxy(work, 'client', dict(cert=cert, sni='localhost', session_ticket=True), server,
                  tcp=TCP, preconnect_size=2, binary=binary, stderr=cl) as (client, cp):
        target.bind((HOST, 0))
        target.listen()
        target.settimeout(4)
        wait_stats(cp, cl, preconnect_ready=2)
        check_tcp(client, target)
        check_udp(client)
        stats = wait_stats(cp, cl, preconnect_hits=2, preconnect_ready=2)
        assert stats['tfo_attempts'] >= 4 and stats['tfo_listener'] == 0, stats
        server_stats = wait_stats(sp, sl, tfo_attempts=0)  # No TFO on server-to-target dials.
        assert server_stats['tfo_listener'] + server_stats['tfo_fallbacks'] == 1, server_stats
        if mock:
            assert server_stats['tfo_fallbacks'] == 1
        elif REQUIRE_SYN_DATA:
            assert stats['tfo_syn_data'] > 0 and server_stats['tfo_syn_data'] > 0
        print('TFO', 'mock' if mock else 'kernel', 'client/server SYN data:',
              stats['tfo_syn_data'], server_stats['tfo_syn_data'])
        # The listening socket cannot be replaced by reload. Client options can change.
        for name, proc, log in [('server', sp, sl), ('client', cp, cl)]:
            path = work / f'{name}.json'
            config = json.loads(path.read_text())
            config['tcp']['fast_open'] = False
            path.write_text(json.dumps(config))
            proc.send_signal(signal.SIGHUP)
            if name == 'server':
                wait_stats(proc, log, reload_failed=1)
            else:
                wait_stats(proc, log, reloads=1, preconnect_ready=2, tfo_attempts=stats['tfo_attempts'])
        check_tcp(client, target)
    os.environ.pop('TEST_TFO', None)


def check_bad_identity(work, cert, key):
    os.environ['TEST_TFO'] = 'deferred'
    with tempfile.TemporaryFile() as log, tempfile.TemporaryFile() as server_log, \
            proxy(work, 'server', dict(cert=cert, key=key), stderr=server_log) as (server, sp), \
            proxy(work, 'client', dict(cert=cert, sni='wrong.invalid'), server,
                  tcp=TCP, binary=MOCK, stderr=log) as (client, cp):
        with socket.create_connection((HOST, client), timeout=4) as sock:
            request(sock, 80, b'never forward')
            assert sock.recv(1) == b''
        wait_stats(cp, log, verify_failed=1, verify_name=1, tls_ok=0, tfo_attempts=1, tfo_fallbacks=0)
        wait_stats(sp, server_log, fallbacks=0, tcp_up=0)
    os.environ.pop('TEST_TFO', None)


with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    cert, key = certificate(directory)
    for mode in [None, 'deferred', 'unsupported', 'connect_error', 'write_error']:
        check_wire(directory, cert, key, mode)
    check_bad_identity(directory, cert, key)
    check_proxy(directory, cert, key, False)
    check_proxy(directory, cert, key, True)
