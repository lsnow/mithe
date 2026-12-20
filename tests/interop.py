"""Cross-test two different Trojan binaries on loopback, never a public endpoint."""
import argparse
import os
from pathlib import Path
import socket
import tempfile

from control import call
from loopback import HOST, associate, certificate, endpoint, proxy, receive, tunnel, wait_stats


def check_tcp(port, target):
    data = os.urandom(65537)
    with socket.create_connection((HOST, port), timeout=5) as sock:
        sock.sendall(b'\x05\x01\x00')
        assert receive(sock, 2) == b'\x05\x00'
        sock.sendall(b'\x05\x01\x00' + endpoint(HOST, target.getsockname()[1]))
        reply = receive(sock, 4)
        assert reply[:3] == b'\x05\x00\x00', reply
        receive(sock, {1: 6, 4: 18}[reply[3]])
        sock.sendall(data)
        with target.accept()[0] as dest:
            dest.settimeout(5)
            assert receive(dest, len(data)) == data
            dest.sendall(data[::-1])
            assert receive(sock, len(data)) == data[::-1]


def check_udp(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target, \
            associate(port) as (_, source, relay):
        target.bind((HOST, 0))
        target.settimeout(5)
        prefix = bytes(3) + endpoint(HOST, target.getsockname()[1])
        for length in [16, 1200]:
            data = os.urandom(length)
            source.sendto(prefix + data, relay)
            payload, sender = target.recvfrom(65535)
            assert payload == data
            target.sendto(payload, sender)
            assert source.recv(65535) == prefix + data


def run(directory, local, reference):
    cert, key = certificate(directory)
    server_tls = dict(cert=cert, key=key, alpn=['http/1.1'])
    client_tls = dict(cert=cert, verify=True, verify_hostname=True, sni='localhost', alpn=['http/1.1'])
    with socket.socket() as target, socket.socket() as fallback:
        target.bind((HOST, 0))
        target.listen()
        target.settimeout(5)
        fallback.bind((HOST, 0))
        fallback.listen()
        for name, client_bin, server_bin in [('C client -> reference server', local, reference),
                                             ('reference client -> C server', reference, local)]:
            with proxy(directory, 'server', server_tls, fallback.getsockname()[1],
                       binary=server_bin, probe_tls=True) as (server, _):
                with proxy(directory, 'client', client_tls, server, binary=client_bin) as (port, _):
                    check_tcp(port, target)
                    print(f'{name}: TCP OK', flush=True)
                    check_udp(port)
                    print(f'{name}: UDP OK', flush=True)
                if client_bin == local:
                    with tempfile.TemporaryFile() as log, proxy(directory, 'client', client_tls, server,
                            binary=local, stderr=log, preconnect_size=2) as (port, proc):
                        wait_stats(proc, log, preconnect_ready=2)
                        check_tcp(port, target)
                        check_udp(port)
                        wait_stats(proc, log, preconnect_hits=2, preconnect_misses=0)
                        print(f'{name}: preconnected TCP and UDP OK', flush=True)

        # The original client never sees mux configuration or the private ALPN.
        # Hold a real mux stream open across both reference-client transfers.
        control = directory / 'server.sock'
        mux_dir = directory / 'mux-client'
        mux_dir.mkdir()
        with tempfile.TemporaryFile() as log, \
                proxy(directory, 'server', server_tls, fallback.getsockname()[1], binary=local,
                      mux=dict(enabled=True), control_socket=str(control), stderr=log) as (server, proc), \
                proxy(mux_dir, 'client', client_tls, server, binary=local,
                      mux=dict(enabled=True, connections=1)) as (mux_port, _), \
                tunnel(mux_port, target) as (source, dest), \
                proxy(directory, 'client', client_tls, server, binary=reference) as (port, _):
            source.sendall(b'one')
            assert receive(dest, 3) == b'one'
            check_tcp(port, target)
            check_udp(port)
            dest.sendall(b'two')
            assert receive(source, 3) == b'two'
            wait_stats(proc, log, fallbacks=0)
            metrics = call(control, b'performance')
            assert metrics['mux_streams'] == metrics['mux_connections'] == metrics['mux_streams_opened'] == 1, metrics
            print('reference TCP and UDP alongside active mux on C server OK', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('local', type=Path)
    parser.add_argument('reference', type=Path, help='path to the original trojan-gfw executable')
    args = parser.parse_args()
    if args.local.samefile(args.reference):
        parser.error('provide two different binaries')
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), args.local.resolve(), args.reference.resolve())
