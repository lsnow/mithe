"""Verify the server's actual certificate list with a root-only local client."""
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile

from loopback import BINARY, HOST, proxy, wait_stats


def issue(work, name, issuer=None, ca=True):
    key = work / (name + '.key')
    cert = work / (name + '.pem')
    csr = work / (name + '.csr')
    ext = work / (name + '.ext')
    ext.write_text('basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' if ca else
                   'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n')
    subprocess.run(['openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-subj', '/CN=' + name, '-keyout', key, '-out', csr],
                   check=True, stderr=subprocess.PIPE)
    signer = ['-CA', work / (issuer + '.pem'), '-CAkey', work / (issuer + '.key'), '-CAcreateserial'] \
        if issuer else ['-signkey', key]
    subprocess.run(['openssl', 'x509', '-req', '-in', csr, '-days', '30', '-extfile', ext,
                    *signer, '-out', cert], check=True, stderr=subprocess.PIPE)
    return cert.read_bytes()


with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    root = issue(work, 'root')
    parent = issue(work, 'parent', 'root')
    issuing = issue(work, 'issuing', 'parent')
    leaf = issue(work, 'localhost', 'issuing', ca=False)
    pem = work / 'ssl.pem'
    pem.write_bytes(leaf + (work / 'localhost.key').read_bytes())
    pem.chmod(0o600)
    chain = work / 'ca.cer'
    extra = work / 'extra.pem'
    chain.symlink_to(extra)
    tls = dict(cert=str(pem), key=str(pem), chain=str(chain))
    config = work / 'validate.json'

    def validate(options, valid=False, mode='server'):
        config.write_text(json.dumps(dict(run_type=mode, remote_addr=HOST, password=['test'], ssl=options)))
        result = subprocess.run([BINARY, '-t', '-c', config], timeout=4, capture_output=True)
        assert result.returncode == (0 if valid else 1), result.stderr
        if not valid:
            assert b'ssl.chain' in result.stderr, result.stderr

    validate(dict(chain=str(chain)), mode='client')
    validate(dict(tls, chain=True))
    validate(tls)  # dangling symlink
    fifo = work / 'fifo'
    os.mkfifo(fifo)
    validate(dict(tls, chain=str(fifo)))
    for bad in [b'', b'not PEM', leaf, root, issuing + b'-----BEGIN CERTIFICATE-----\ninvalid\n',
                issuing + parent + issue(work, 'unrelated'), issuing * 17]:
        extra.write_bytes(bad)
        validate(tls)
    extra.write_bytes(parent + issuing + root + issuing)
    validate(tls, True)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cafile=str(work / 'root.pem'))

    def handshake(port):
        with socket.create_connection((HOST, port), timeout=4) as raw, \
                client.wrap_socket(raw, server_hostname='localhost') as stream:
            if hasattr(stream, 'get_unverified_chain'):
                assert stream.get_unverified_chain() == [ssl.PEM_cert_to_DER_cert(c.decode())
                                                         for c in (leaf, issuing, parent)]

    with tempfile.TemporaryFile() as log, proxy(work, 'server', tls, stderr=log) as (port, proc):
        handshake(port)
        extra.write_bytes(root)
        proc.send_signal(signal.SIGHUP)
        wait_stats(proc, log, reload_failed=1, reloads=0)
        handshake(port)  # the previous context is still usable
        extra.write_bytes(issuing + parent)
        proc.send_signal(signal.SIGHUP)
        wait_stats(proc, log, reload_failed=1, reloads=1)
        handshake(port)

    fullchain = work / 'fullchain.pem'
    fullchain.write_bytes(leaf + issuing + parent)
    for path in ['', str(chain)]:
        with proxy(work, 'server', dict(tls, cert=str(fullchain), chain=path)) as (port, _):
            handshake(port)
