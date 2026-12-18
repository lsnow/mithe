"""Local TLS policy, certificate dates, reload and negotiated counters."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile

from loopback import BINARY, HOST, certificate, proxy, request, tunnel, wait_stats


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
    with socket.socket() as listener, tempfile.TemporaryFile() as log:
        listener.bind((HOST, 0))
        listener.listen()
        listener.settimeout(4)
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


def check_policy(work, cert, key, expired):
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
        assert stats['group_p256'] == 1 or ('--require-groups' not in sys.argv and stats['group_unknown'] == 1)
        assert 0 < stats['server_cert_remaining_s'] <= 86400


def check_metrics(work, cert, key):
    with socket.socket() as target:
        target.bind((HOST, 0))
        target.listen()
        target.settimeout(4)
        for suite, field, code in [('TLS_AES_256_GCM_SHA384', 'tls_aes256_gcm', 'suite_1302'),
                                  ('TLS_CHACHA20_POLY1305_SHA256', 'tls_chacha20', 'suite_1303')]:
            shared = dict(cert=cert, min_version='1.3', cipher_tls13=suite, curves='X25519')
            with tempfile.TemporaryFile() as sl, tempfile.TemporaryFile() as cl, \
                    proxy(work, 'server', dict(shared, key=key), stderr=sl) as (port, sp), \
                    proxy(work, 'client', dict(shared, sni='localhost'), port, stderr=cl) as (client, cp), \
                    tunnel(client, target):
                for proc, log in [(sp, sl), (cp, cl)]:
                    stats = wait_stats(proc, log, tls13=1, tls_ok=1, **{field: 1, code: 1})
                    assert stats['group_x25519'] or ('--require-groups' not in sys.argv and stats['group_unknown'])
                    assert stats['peer_expiring'] == (proc is cp)
                assert stats['verify_chain_enabled'] == stats['verify_name_enabled'] == 1
    with tempfile.TemporaryFile() as log, proxy(work, 'client', dict(verify=False), stderr=log) as (_, proc):
        wait_stats(proc, log, verify_chain_enabled=0, verify_name_enabled=0)


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    cert, key = certificate(work)
    expired = dated_leaf(work, key, -3)
    check_dates(work, key, expired, 'verify_expired')
    check_policy(work, cert, key, expired)
    future = dated_leaf(work, key, 3)
    check_dates(work, key, future, 'verify_future')
    check_metrics(work, cert, key)
