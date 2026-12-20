"""Local TLS policy, certificate dates, reload and negotiated counters."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile

from loopback import BINARY, HOST, certificate, listener as listen, proxy, request, run_case, tunnel, wait_stats


def dated_leaf(work, key, offset):
    start = datetime.now(timezone.utc) + timedelta(days=offset)
    end = start + timedelta(days=1)
    # Use `ca` because older openssl x509 commands cannot set both dates.
    (work / 'dates.cnf').write_text('''[ca]
default_ca = test
[test]
database = index
serial = serial
new_certs_dir = .
default_md = sha256
policy = names
x509_extensions = leaf
[leaf]
subjectAltName = DNS:localhost
[names]
commonName = supplied
''')
    (work / 'index').write_text('')
    (work / 'serial').write_text('10\n')
    subprocess.run(['openssl', 'req', '-new', '-key', key, '-subj', '/CN=localhost',
                    '-out', 'dates.csr'], check=True, cwd=work)
    subprocess.run(['openssl', 'ca', '-config', 'dates.cnf', '-selfsign', '-batch', '-notext',
                    '-keyfile', key, '-in', 'dates.csr', '-out', 'dates.pem',
                    '-startdate', start.strftime('%Y%m%d%H%M%SZ'),
                    '-enddate', end.strftime('%Y%m%d%H%M%SZ')], cwd=work, check=True, stderr=subprocess.PIPE)
    return str(work / 'dates.pem')


def check_dates(work, key, cert, cause):
    cfg = work / 'dates.json'
    cfg.write_text(json.dumps(dict(run_type='server', local_port=8443, password=['test'],
                                   ssl=dict(cert=cert, key=key))))
    result = subprocess.run([BINARY, '-t', '-c', cfg], capture_output=True, timeout=4)
    assert result.returncode == 1 and b'leaf certificate dates' in result.stderr, result.stderr
    # An external TLS peer can still present an invalid certificate.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    with listen() as listener, tempfile.TemporaryFile() as log:
        with proxy(work, 'client', dict(cert=cert, sni='localhost'), listener.getsockname()[1],
                   stderr=log) as (port, proc), socket.create_connection((HOST, port), timeout=4) as sock:
            request(sock, 80)
            with listener.accept()[0] as raw:
                raw.settimeout(4)
                try:
                    ctx.wrap_socket(raw, server_side=True).close()
                except ssl.SSLError:
                    pass
            assert sock.recv(1) == b''
            wait_stats(proc, log, tls_ok=0, verify_failed=1, **{cause: 1})


def check_policy(work, cert, key, expired, require_groups):
    mixed = 'AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256'
    tls = dict(cert=cert, key=key, cipher=mixed, curves='P-256')
    with tempfile.TemporaryFile() as log, proxy(work, 'server', tls, stderr=log) as (port, proc):
        cfg = work / 'server.json'
        original = json.loads(cfg.read_text())
        for index, bad in enumerate([dict(tls, cert=expired), dict(tls, cipher='AES128-SHA')], 1):
            cfg.write_text(json.dumps(dict(original, ssl=bad)))
            proc.send_signal(signal.SIGHUP)
            wait_stats(proc, log, reloads=0, reload_failed=index)
        # Only the permitted part of the original expression remains usable.
        ctx = ssl.create_default_context(cafile=cert)
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        for suite in ['AES128-SHA', 'AES128-GCM-SHA256', mixed]:
            ctx.set_ciphers(suite)
            with socket.create_connection((HOST, port), timeout=4) as raw:
                try:
                    stream = ctx.wrap_socket(raw, server_hostname='localhost')
                except ssl.SSLError:
                    assert suite != mixed
                    continue
                with stream:
                    assert suite == mixed and stream.cipher()[0] == 'ECDHE-RSA-AES128-GCM-SHA256'
        stats = wait_stats(proc, log, tls_ok=1, tls12=1, tls_aes128_gcm=1, suite_c02f=1)
        assert stats['group_p256'] == 1 or (not require_groups and stats['group_unknown'] == 1)
        assert 0 < stats['server_cert_remaining_s'] <= 86400


def check_client_profile(work, cert, key, profile, alias, require_groups):
    tls = dict(cert=cert, sni='localhost', profile=profile)
    ios = profile == 'ios14'
    cfg = work / 'profile.json'
    cfg.write_text(json.dumps(dict(run_type='client', remote_addr=HOST, password=['test'], ssl=tls)))
    result = subprocess.run([BINARY, '-t', '-c', cfg], capture_output=True, timeout=4)
    if b'requires OpenSSL 3.0+' in result.stderr and not require_groups:
        assert result.returncode == 1
        return
    assert result.returncode == 0, result.stderr
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.options &= ~ssl.OP_CIPHER_SERVER_PREFERENCE
    ctx.set_ciphers('ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256')
    ctx.set_alpn_protocols(['h2', 'http/1.1'])
    with listen() as listener, tempfile.TemporaryFile() as log:
        with proxy(work, 'client', tls, listener.getsockname()[1], stderr=log) as (port, proc):
            def handshake(alpn, cipher):
                with socket.create_connection((HOST, port), timeout=4) as sock:
                    request(sock, 80)
                    with listener.accept()[0] as raw:
                        raw.settimeout(4)
                        with ctx.wrap_socket(raw, server_side=True) as stream:
                            assert stream.selected_alpn_protocol() == alpn
                            assert stream.cipher()[0] == cipher
                            assert stream.recv(1)

            aes128 = 'ECDHE-RSA-AES128-GCM-SHA256'
            aes256 = 'ECDHE-RSA-AES256-GCM-SHA384'
            handshake('h2', aes256 if ios else aes128)
            path = work / 'client.json'
            config = json.loads(path.read_text())
            config['ssl'] = dict(alpn=[], session_ticket=False, cipher=aes128 if ios else aes256,
                                 curves='P-256', **tls)
            path.write_text(json.dumps(config))
            proc.send_signal(signal.SIGHUP)
            wait_stats(proc, log, reloads=1)
            handshake(None, aes128 if ios else aes256)
            wait_stats(proc, log, tls12=2, suite_c02f=1, suite_c030=1)

    with listen() as target, tempfile.TemporaryFile() as log:
        tls['profile'] = alias
        # Exclude AES-128 so the second preference distinguishes Firefox from Chrome/iOS.
        server_tls = dict(cert=cert, key=key, min_version='1.3', session_ticket=True,
                          prefer_server_cipher=False,
                          cipher_tls13='TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256')
        with proxy(work, 'server', server_tls) as (server, _), \
                proxy(work, 'client', tls, server, stderr=log) as (client, proc):
            def exchange_twice():
                for _ in range(2):
                    with tunnel(client, target) as (source, dest):
                        dest.sendall(b'x')
                        assert source.recv(1) == b'x'

            exchange_twice()
            stats = wait_stats(proc, log, tls13=2, tls_resumed=int(not ios), verify_chain_enabled=1,
                               verify_name_enabled=1)
            assert stats['suite_1303' if alias == 'firefox' else 'suite_1302'] == 2, stats
            if ios:
                path = work / 'client.json'
                config = json.loads(path.read_text())
                config['ssl']['session_ticket'] = True
                path.write_text(json.dumps(config))
                proc.send_signal(signal.SIGHUP)
                wait_stats(proc, log, reloads=1)
                exchange_twice()
                wait_stats(proc, log, tls13=4, tls_resumed=1)
        with proxy(work, 'server', server_tls) as (server, _), \
                proxy(work, 'client', dict(tls, sni='wrong.invalid'), server, stderr=log) as (client, proc), \
                socket.create_connection((HOST, client), timeout=4) as sock:
            request(sock, target.getsockname()[1])
            assert sock.recv(1) == b''
            wait_stats(proc, log, tls_ok=0, verify_name=1)


def check_metrics(work, cert, key, require_groups):
    with listen() as target:
        for suite, field, code in [('TLS_AES_256_GCM_SHA384', 'tls_aes256_gcm', 'suite_1302'),
                                  ('TLS_CHACHA20_POLY1305_SHA256', 'tls_chacha20', 'suite_1303')]:
            shared = dict(cert=cert, min_version='1.3', cipher_tls13=suite, curves='X25519')
            with tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, \
                    proxy(work, 'server', dict(shared, key=key), stderr=sl) as (port, sp), \
                    proxy(work, 'client', dict(shared, sni='localhost'), port, stderr=cl) as (client, cp), \
                    tunnel(client, target):
                for proc, log in [(sp, sl), (cp, cl)]:
                    stats = wait_stats(proc, log, tls13=1, tls_ok=1, **{field: 1, code: 1})
                    assert stats['group_x25519'] or (not require_groups and stats['group_unknown'])
                    assert stats['peer_expiring'] == (proc is cp)
                assert stats['verify_chain_enabled'] == stats['verify_name_enabled'] == 1
    with tempfile.TemporaryFile() as log, proxy(work, 'client', dict(verify=False), stderr=log) as (_, proc):
        wait_stats(proc, log, verify_chain_enabled=0, verify_name_enabled=0)


def check_policies(option=None):
    if option not in (None, '--require-groups'):
        raise ValueError(option)
    require_groups = option == '--require-groups'
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        cert, key = certificate(work)
        expired = dated_leaf(work, key, -3)
        check_dates(work, key, expired, 'verify_expired')
        check_policy(work, cert, key, expired, require_groups)
        future = dated_leaf(work, key, 3)
        check_dates(work, key, future, 'verify_future')
        check_metrics(work, cert, key, require_groups)
        for profile, alias in [('firefox120', 'firefox'), ('chrome120', 'chrome'), ('ios14', 'ios')]:
            check_client_profile(work, cert, key, profile, alias, require_groups)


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


def check_chain():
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


if __name__ == '__main__':
    run_case(policy=check_policies, chain=check_chain)
