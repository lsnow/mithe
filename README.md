# Trojan Proxy (C Implementation)

A high-performance Trojan proxy implementation in C using epoll for event-driven I/O and OpenSSL for TLS encryption.

## Features

- **Trojan Protocol Support**: CONNECT and UDP ASSOCIATE over TLS
- **TCP and UDP Support**: Both TCP proxy and UDP relay (SOCKS5 UDP ASSOCIATE)
- **Epoll-based**: High-performance event-driven architecture using Linux epoll
- **Async I/O**: Non-blocking connect and batch I/O processing for high performance
- **Client and Server Modes**: Run as either a SOCKS5-to-Trojan client or a Trojan server
- **Minimal Dependencies**: Only requires OpenSSL as a third-party library
- **Configuration**: Uses a validated subset of the original trojan-gfw JSON format
- **Fallback Support**: Server can redirect non-Trojan traffic to a fallback HTTP server

## Build

### Using Meson (Recommended)

```bash
# Setup build directory
meson setup builddir

# Compile
meson compile -C builddir

# Install
meson install -C builddir

# With custom options
meson setup builddir -Dprefix=/usr
```

### Using Makefile

```bash
make

# Install
sudo make install
```

### Local release archives

`VERSION` is the single version source for Make, Meson and `trojan -v`.
Use a clean checkout with reviewed example files: the release script takes
its inputs from the working tree, not from the latest Git commit. It needs
Python 3.12+, GNU Make, `sha256sum`, and the loopback test dependencies below.

```bash
make release
# Alternatively, on x86_64 with 32-bit GCC, libc, OpenSSL and kernel support:
make release RELEASE_ARGS='--also-i686'
cd "dist/$(cat VERSION)" && sha256sum -c SHA256SUMS
```

The release script packs an explicit list of source files (excluding local
configuration, experimental pool sources and build outputs), unpacks it,
then builds and runs the Make test suite for each requested target. It checks
version and sample configuration from each unpacked binary archive. Existing
output directories are not overwritten; pass `--output /new/path` in
`RELEASE_ARGS` to choose another parent. `SOURCE_DATE_EPOCH` controls archive
timestamps (default 0). Checksums detect corruption, not publisher identity.

Distribute the matching `-src.tar.gz` alongside the binary archives. The
binaries require compatible system libc and OpenSSL libraries; architecture
alone does not guarantee compatibility with another Linux distribution.
The service templates and installation rules are in the source archive.

### Packaging and systemd (optional)

Both build systems install `bin/trojan`, `bin/trojan-ctl` and `share/trojan/examples/` under the
selected prefix. They never install live passwords, keys or `/etc` configuration.
Check for an existing `trojan` binary before installing to a distribution prefix.
The systemd template and sysusers definition are opt-in:

```bash
# Choose one build system. Stage into an empty directory for inspection.
make install WITH_SYSTEMD=1 PREFIX=/usr DESTDIR="$PWD/stage"
# Or:
meson setup build-release --prefix=/usr -Dsystemd=true
meson install -C build-release --destdir "$PWD/stage"

# Verify installation and removal under temporary roots, without root access.
make test-install
```

`make test-install` requires both build systems. When available, it also runs
`systemd-analyze verify` and `systemd-sysusers --dry-run` against the staged
root. To uninstall, use `make uninstall` with the same prefix, `DESTDIR` and
`WITH_SYSTEMD` values, or `ninja -C build-release uninstall` for Meson (uses
its latest install log). Stop running instances first. The service account and
administrator-managed configuration are not removed by the build system.

After a real system install with systemd enabled, create the `trojan-c` account
using `systemd-sysusers`, create `/etc/trojan-c` with owner `root:trojan-c`
and mode `0750`, then place the edited `client.json` or `server.json` there.
Use `root:trojan-c` and `0640` for configuration and private keys. The service
cannot read home directories. Prefer absolute certificate paths. Validate before
starting; `client` and `server` below are instance names, not command options.

```bash
sudo systemctl daemon-reload
sudo systemctl start trojan-c@client.service
sudo journalctl -u trojan-c@client.service
sudo systemctl stop trojan-c@client.service
```

The service validates the chosen JSON file before starting and runs without
root. `TimeoutStopSec` defaults to 30 seconds; increase it via a systemd drop-in
if your drain interval or system resolver can take longer. Redirected stderr
and journal logs are uncolored. Set `NO_COLOR=1` to disable terminal colors.

### Build checks and loopback tests

Both builds read `sources.txt` and include TCP and UDP forwarding.
`client_pool.c` and `server_session.c` are experimental and are not linked.
`pool_size` does not activate the experimental pool in this build. The separate
`preconnect_size` option enables standard single-use TLS preconnections.

```bash
make test
# Optional: supply your own separately installed original trojan-gfw binary
python3 -B tests/interop.py ./trojan /path/to/reference/trojan
python3 tests/loopback.py ./trojan --udp  # UDP only, after building
make MODE=debug SANITIZE=address,undefined test

meson setup build-debug --buildtype=debug -Db_sanitize=address,undefined
meson test -C build-debug --print-errorlogs

# Optional longer run: 1000 connections, 100 MiB each way on the first
LOOPBACK_CONNECTIONS=1000 LOOPBACK_BLOCKS=1600 python3 tests/loopback.py ./trojan
```

The loopback test requires Python 3, Linux `/proc`, and an OpenSSL CLI supporting
`req -addext`. It generates a temporary certificate, deliberately rejects two
invalid TLS identities, and checks HTTP/HTTPS, byte-for-byte transfers,
bidirectional half-close, handshake and idle timeouts, and descriptor cleanup.
It also checks `localhost` and IPv6 loopback (when available). The separate
`test-dns` executable substitutes local test answers at link time to check
address retries, cache expiry, and slow queries without external DNS. This
substitution is never linked into the installed binary.

### Loopback benchmark and live statistics

Build a release binary, then run on an otherwise idle Linux host:

```bash
python3 -B tests/benchmark.py ./trojan --connections 256 --samples 2000 --mib 512
python3 -B tests/benchmark.py ./trojan --connections 1000 --soak 60
```

The benchmark opens tunnels sequentially and holds them concurrently. It measures
64-byte round trips across those tunnels, then transfers and verifies the given
number of MiB in each direction on **one** tunnel. `--soak` adds round-robin
echo traffic for the requested seconds. The JSON reports client/server RSS in
KiB, their combined growth from a warmed-up baseline, and latency in microseconds.
RSS includes shared mappings, not kernel socket buffers. The Python driver needs
at least two descriptors per tunnel and access to `/proc/<pid>/smaps_rollup`.
The test fails on mismatched data or if proxy fd counts do not return to baseline.
Compare repeated runs on the same host; these are not WAN throughput estimates.

Send `kill -USR1 <pid>` to print one aggregate line to stderr without stopping
that process. `active` and `udp` are current inbound connections and UDP sessions.
`accepted` and `rejected` count admitted connections and connection-limit refusals;
`timeouts` and `sweeps` count timer expirations and full list scans. `tcp_up` and
`tcp_down` are payload bytes read toward the outbound and inbound sockets,
respectively. `udp_in` and `udp_out` count decoded and queued tunnel frames,
not confirmed delivery. Counters accumulate per process until restart.

The same `stats` line is emitted periodically if `stats_interval` is positive.
Both reporting modes write directly to stderr, independent of `log_level`.
The following additional counters help distinguish failure stages:

| Fields | Meaning |
|---|---|
| `uptime_s`, `peak`, `limit`, `udp_limit` | Monotonic uptime, peak inbound connections and current admission limits. |
| `tls_ok`, `tls_failed`, `verify_failed` | Completed TLS handshakes, TLS setup/handshake errors and the certificate verification subset. |
| `tls_offered`, `tls_resumed`, `tls_full` | Client attempts with a cached session (zero on servers), successful resumptions and successful full handshakes. |
| `tls12`, `tls13`, `tls_version_other` | Negotiated protocol versions, not ClientHello offers. |
| `suite_XXXX`, `suite_other` | Negotiated cipher suite by four-digit lowercase IANA ID, e.g. `suite_1301` (TLS_AES_128_GCM_SHA256) or `suite_c02f` (ECDHE-RSA-AES128-GCM-SHA256). |
| `tls_aes128_gcm`, `tls_aes256_gcm`, `tls_chacha20`, `tls_cipher_other` | Negotiated bulk encryption algorithms across versions. |
| `group_x25519`, `group_p256`, `group_p384`, `group_x25519_mlkem768`, `group_other`, `group_unknown` | Key exchange groups. Unknown includes TLS 1.2 resumption without a new exchange and OpenSSL versions before 3.0. |
| `verify_expired`, `verify_future`, `verify_name`, `verify_other` | Subsets of `verify_failed`: certificate expired, not yet valid, name/IP mismatch, other verification error. |
| `peer_expiring` | Client full handshakes with chain verification and a peer leaf expiring within 14 days. Counts handshakes, not unique certificates or current state. |
| `server_cert_remaining_s` | Seconds left on the active server leaf certificate; zero on clients or after expiry. |
| `verify_chain_enabled`, `verify_name_enabled` | Current effective client verification settings (0/1), both zero on servers. |
| `fallbacks` | Server requests sent to fallback, including ordinary non-Trojan traffic; not necessarily authentication failures. |
| `dns_queries`, `dns_hits`, `dns_failed`, `dns_timeouts`, `dns_full` | Queued DNS lookups, cache hits, negative results, expired lookups and queue refusals. Numeric addresses bypass DNS. |
| `connect_failed`, `connect_retries` | TCP dials that exhausted all candidates and extra candidate attempts. |
| `tfo_attempts`, `tfo_listener` | Client Fast Open option attempts and whether the server listener accepted the option (0/1). |
| `tfo_fallbacks`, `tfo_syn_data` | Explicit local fallbacks and completed TLS handshakes whose TCP socket reported acknowledged SYN data. |
| `fd_pauses`, `udp_rejected` | Accept pauses due to descriptor exhaustion and UDP admission limit refusals. |
| `reloads`, `reload_failed` | Successful and rejected reload attempts. |
| `preconnect_ready`, `preconnect_pending` | Idle TLS sockets and speculative DNS/connect/handshake operations. |
| `preconnect_hits`, `preconnect_misses` | Eligible requests assigned an idle socket or sent through the regular dial path. |
| `preconnect_expired`, `preconnect_failed` | Unused sockets retired at the idle deadline and failures before assignment, including peer disconnects. |

### Command-line management with `trojan-ctl`

The standalone C client uses the local socket below. It does not read proxy
configuration files, passwords or keys. Build it alone with `make trojan-ctl`
or `meson compile -C builddir trojan-ctl`. It is also included in normal builds
and binary release archives. Enable `control_socket` on the instance first;
the default CLI path is `/run/trojan-c-client/control.sock`. Run as the service
user or root. Use `-s` to select a different instance.

```bash
trojan-ctl ping
trojan-ctl status
trojan-ctl stats --watch --interval 2
trojan-ctl stats --json
trojan-ctl -s /run/trojan-c-server/control.sock reload
```

`-j`/`--json` prints the original v1 reply, including any rejection, as one
JSON object per line. `-w`/`--watch` repeats `stats` only. It opens a fresh
connection for every sample, waits `-i`/`--interval` seconds (1–3600, default 1)
between samples and stops on Ctrl+C, SIGTERM or a request failure. Use
`-t`/`--timeout` to bound each socket operation (1–60 seconds, default 5).
`reload` is never retried automatically. If the reply is lost, check the
instance's `stats` or journal before retrying.

Exit codes: **0** success, **1** transport or protocol failure, **2** invalid
arguments, **3** request rejected by the daemon. Local diagnostics go to stderr.

### Local WebUI (Linux, optional)

`trojan-web` is a separate, read-only by default, loopback dashboard for one
client or server. It displays connection counts, TCP byte totals and rates,
TLS handshakes, preconnections, Fast Open and the full statistics list. The
TLS panel distinguishes current configuration and server certificate lifetime
from cumulative negotiation and verification counts. Successful resumptions
and preconnections count once at handshake completion, not on assignment. It
polls every two seconds. No proxy configuration, passwords or private keys
are read by the HTTP process. The core and CLI do not link libmicrohttpd.

Build the optional program with Python 3, pkg-config, libmicrohttpd >= 0.9.71
and OpenSSL development files. Desktop launch uses `xdg-open`.
HTML, CSS and JavaScript are embedded; no external assets or Node.js needed.

```bash
make WITH_WEB=1                 # build the core, CLI and dashboard together
make trojan-web                 # or build only the dashboard
make test-web                   # run local API integration tests
# Or include it in all build/test/install/uninstall targets: make WITH_WEB=1 ...
# Meson alternative:
meson setup build-web -Dweb=true
meson compile -C build-web
meson test -C build-web
```

#### Quick start: one-time login

```bash
./trojan -c client.json --web
# Or print a private one-time URL instead of opening a browser:
./trojan -c client.json --web --no-browser --web-port 8081
```

Run one command, not both. `--web` works with server configurations too. It
launches the `trojan-web` executable next to `trojan`, never via PATH. If
`control_socket` is empty, it creates a private temporary directory and socket
for this run only. The socket survives a successful reload and is removed at
normal exit. The JSON file is not edited. Startup fails if the requested UI
cannot start, e.g. the executable is missing or the HTTP port is in use. Once
started, stopping the UI leaves the core running. Stopping the core also stops
its UI. `-t` never launches the UI. Both programs accept `--allow-reload`;
without it, management is read-only.

For a running core with `control_socket` enabled, launch separately:

```bash
./trojan-web
# Or select an instance and port explicitly:
./trojan-web -s /run/trojan-c-server/control.sock -p 8081 --no-browser
```

Without `-s` or `-k`, the UI looks for a private socket owned by the current
user at `$XDG_RUNTIME_DIR/trojan-c/control.sock`, `~/.config/trojan/control.sock`,
`/run/trojan-c-client/control.sock` and `/run/trojan-c-server/control.sock`.
If none or multiple match, use `-s` explicitly. No directory scan is performed.

The default login link contains a random 256-bit ticket, valid once for 60
seconds. On a non-root desktop, `xdg-open` receives only the path to a private
redirect file, not the ticket. The file is removed on use, replacement, timeout
or normal exit. Without a desktop or opener the link is printed only to an
interactive terminal. `--no-browser` explicitly prints it to stdout even when
redirected: **do not log or share it**. If opening fails, use `--no-browser`.

The page clears the URL fragment, then exchanges the ticket via same-origin
`POST /api/login` for a separate in-memory Bearer token. No cookies or browser
storage are used. The link itself cannot call management endpoints. For a new
link after refresh, logout or expiry, run the `kill -USR1 <web-pid>` command
printed at startup (use the **WebUI** PID, not the core PID). Issuing a link
replaces any pending link. Redeeming it replaces the previous session. Explicit
disconnect sends `POST /api/logout` to revoke the temporary token; closing the
tab only clears local state. Restarting the UI invalidates all temporary tokens.

#### Manual login: persistent file token

`-k` disables browser launch and one-time login, retaining the original default
socket `/run/trojan-c-client/control.sock`. Example using a private file:

```bash
key=$(mktemp)
openssl rand -hex 32 > "$key"
# View the token privately, then enter it in the page, not in the URL.
./trojan-web -k "$key" -s /run/trojan-c-client/control.sock -p 8080
# After stopping the dashboard with Ctrl+C:
rm -f "$key"
```

Open **http://127.0.0.1:8080/** exactly (not `localhost`). Check the startup
message before entering the token. The file must be a regular non-symlink,
owned by the WebUI user, with no group/other permissions, containing 64 hex
digits and an optional newline. Restart with a new file to rotate the token.
The UI keeps it in page memory only. Disconnect or close the page before
stopping the listener. This is local HTTP, not HTTPS: do not expose it through
port forwarding or a reverse proxy. The token authorizes all enabled operations;
read-only mode is an HTTP policy, not an OS sandbox for the socket owner.

The default management commands are `GET /api/status` and `GET /api/stats`. Start with
`--allow-reload` to also show a confirmation button for `POST /api/reload`.
All three require a Bearer token. Reload requires an exact matching Origin,
accepts no body and is never automatically retried. HTTP 200 carries the v1
control reply: check `ok` for the actual result. HTTP 502 means communication
failed; a reload may already have taken effect. There is no configuration editor.
Standard binary archives omit the WebUI; the source archive includes it.

### Local management socket (Linux, optional)

Set the top-level `control_socket` in a client or server configuration. The
empty string or an omitted key disables it unless `--web` is used. For `trojan-c@client.service`:

```json
"control_socket": "/run/trojan-c-client/control.sock"
```

The systemd template creates `/run/trojan-c-<instance>` with mode `0700`.
For a standalone process, create a private directory owned by the service UID
first. Use an absolute filesystem path (at most 107 bytes on Linux), not an
abstract socket. The parent must not be group- or world-writable. `-t` checks
path syntax only. Startup fails if binding fails or an entry already exists.
After an unclean exit, confirm that no instance is using a stale socket before
removing it. Normal shutdown removes only the original socket inode.

Protocol v1 uses Unix `SOCK_SEQPACKET`, **not** a TCP port or a stream. Open a
new connection for each command and send exactly one lowercase ASCII packet
(up to 32 bytes, no newline or NUL). Receive one JSON packet (allow 4096
bytes), then close. Only the service UID or root may connect (`SO_PEERCRED`,
mode `0600`). Instances sharing a UID are in the same trust domain. There are
16 request slots with a two-second idle limit, separate from proxy limits.

| Command | Successful response |
|---|---|
| `ping` | `{"v":1,"ok":true,"data":"pong"}` |
| `status` | `data` contains `version`, `pid`, `mode`, `state`, `uptime_s`. |
| `stats` | `data` contains the same numeric counters as SIGUSR1. |
| `reload` | `{"v":1,"ok":true}` after the original configuration has been reloaded. No path argument is allowed. |

Errors use `{"v":1,"ok":false,"error":"reload_failed"}`. Other codes are
`busy`, `bad_request`, `unknown_command` and `internal`. A disconnected caller
may miss the result; inspect `stats` or the journal before retrying a reload.
The API does not return credentials, configuration contents or per-peer data.

```python
import json, socket
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as ctl:
    ctl.settimeout(5)
    ctl.connect('/run/trojan-c-client/control.sock')
    ctl.sendall(b'stats')
    print(json.loads(ctl.recv(4096)))
```

### Reloading a running instance

Replace the configuration atomically at the original `-c` path. Validate it
with the same working directory and permissions as the running process, then
signal that process or use the installed systemd template:

```bash
trojan -t -c /etc/trojan-c/server.json
kill -HUP <pid>   # or: systemctl reload trojan-c@server.service
```

Signal-based reload is asynchronous. Check stderr or the journal for `reload successful`
or `reload failed`; systemctl only confirms signal dispatch. Repeated signals
can coalesce. The event loop reads the file and builds a fresh TLS context
between event batches, so keep configuration and credentials on fast local
storage. Invalid JSON, unusable TLS material, or changes to `run_type`,
`local_addr`, `local_port`, `tcp.reuse_port` or `control_socket` leave the old
generation active. Changing these listener settings requires a restart, as does
changing server `tcp.fast_open` or its active `tcp.fast_open_qlen`.

New inbound connections get the new passwords, credentials, upstream and
socket/timeout settings. Existing connections (including pending handshakes
and UDP associations) retain their generation until closed. Restart for
immediate revocation. Admission limits, logging, reporting, DNS cache policy
and shutdown grace apply process-wide. Reload flushes the DNS cache without
cancelling outstanding lookups. Counters survive reloads.

### Dependencies

- GCC or compatible C compiler
- OpenSSL (>= 1.1.0)
- Linux with epoll support
- Meson 0.60+ and Ninja (for Meson builds)

## Configuration

### Client Configuration (client.json)

```json
{
    "run_type": "client",
    "local_addr": "127.0.0.1",
    "local_port": 1080,
    "remote_addr": "your-server.com",
    "remote_port": 443,
    "password": ["your-password"],
    "log_level": 1,
    "ssl": {
        "verify": true,
        "verify_hostname": true,
        "cert": "",
        "sni": "",
        "partial_write": true,
        "accept_moving_write_buffer": true
    },
    "tcp": {
        "no_delay": true,
        "keep_alive": true
    }
}
```

### Server Configuration (server.json)

```json
{
    "run_type": "server",
    "local_addr": "0.0.0.0",
    "local_port": 443,
    "remote_addr": "127.0.0.1",
    "remote_port": 80,
    "password": ["your-password"],
    "log_level": 1,
    "ssl": {
        "cert": "/path/to/certificate.crt",
        "key": "/path/to/private.key",
        "partial_write": true,
        "accept_moving_write_buffer": true
    },
    "tcp": {
        "no_delay": true,
        "keep_alive": true
    }
}
```

### Compatibility with upstream configuration

In server mode, `remote_addr` and `remote_port` select the fallback endpoint
(default `127.0.0.1:80`). Explicit `target_addr` and `target_port` override
the corresponding values independently. `ssl.alpn` is an ordered array of
protocols; when both peers offer a match, server order wins. Server-side
`ssl.alpn_port_override` maps up to 16 negotiated protocol names to fallback
ports. `tcp.prefer_ipv4` prioritizes IPv4 results without dropping IPv6 retries.
The upstream disabled `mysql` section is accepted; `enabled: true` is rejected.
This is not full upstream feature parity: NAT/forward modes and MySQL are not
implemented. `plain_http_response` and `dhparam` are parsed for compatibility
but not applied.

### TCP Fast Open (Linux, optional)

Merge these fields into `tcp` on the client and server to opt in:

```json
"tcp": {
    "fast_open": true,
    "fast_open_qlen": 20
}
```

`fast_open` defaults to false. The client requests `TCP_FASTOPEN_CONNECT`
(Linux 4.11+) only on outgoing TLS connections to its configured server,
including preconnections. With a cached cookie, the first write triggers the
SYN. Only the TLS ClientHello (possibly just its first segment) is eligible.
No TLS 0-RTT data is sent. The Trojan header, authentication and any pipelined
application data wait for successful TLS negotiation. SOCKS listeners and
outgoing target connections do not opt in. Client changes apply on reload.

The server sets `TCP_FASTOPEN` on its TLS listener. `fast_open_qlen` is the
server's pending Fast Open queue length (default 20, positive when enabled).
If the option is unavailable, normal TCP remains usable. A failed deferred
connect may retry the same address once without Fast Open. Certificate checks
are not bypassed and application data is never replayed.

Check `sysctl net.ipv4.tcp_fastopen` on each host (client bit 1, server bit 2).
The program never changes sysctls. The first connection, a missing cookie or
network policy may cause a normal handshake even when the socket option was
accepted. Kernel-internal fallback is not counted by `tfo_fallbacks`. Check
`trojan-ctl stats` for `tfo_syn_data` (requires `TCP_INFO` with `TCPI_OPT_SYN_DATA`);
option acceptance alone does not indicate a latency saving.

`make test` checks the first TLS flight and exercises fallback with a separate
test-only binary. On a Linux host with both client and server TFO enabled,
require actual SYN data in the loopback tests with:

```bash
make trojan build/make-release/test-tfo
python3 -B tests/tfo.py ./trojan build/make-release/test-tfo --require-syn-data
```

### Single-use TLS preconnections (client only)

To move DNS, TCP connect and TLS handshake work ahead of a SOCKS request,
set these **top-level** fields in the client JSON:

```json
{
    "preconnect_size": 2,
    "preconnect_timeout": 5
}
```

`preconnect_size` defaults to **0** (off). It bounds the total number of idle
and in-progress sockets (0–16), not active tunnels. `preconnect_timeout` is the
idle lifetime in seconds after handshake (1–3600, default 5). Set it comfortably
below the server's deadline for receiving the first Trojan header, allowing for
network latency and handshake time. No server configuration change is required.

The client sends no Trojan header or application traffic until it has a valid
SOCKS5 CONNECT or UDP ASSOCIATE request. It takes the oldest healthy TLS socket
once and replenishes the pool asynchronously. A miss dials normally without
waiting for speculative work. There is no multiplexing, reuse of an assigned
socket, keepalive payload or automatic replay after assignment. The same TLS
verification and optional session resumption settings apply to both paths.

Idle sockets cost descriptors, TLS handshakes and server admission slots even
without traffic. Expired sockets are replaced; repeated failures delay refills
by 1–30 seconds. Start small and monitor the `preconnect_*` counters. Successful
reloads discard idle and pending sockets without interrupting assigned tunnels;
a rejected reload keeps the current pool. Run `python3 -B tests/preconnect.py
./trojan` for local checks.

### TLS session resumption

For TLS 1.3 resumption enable tickets on both peers, as in the example files:

```json
"ssl": {
    "reuse_session": true,
    "session_ticket": true,
    "session_timeout": 600
}
```

`reuse_session` defaults to true; `session_timeout` is in seconds (default
600). Setting `reuse_session` to false or the timeout to zero disables all
resumption. If `session_ticket` is omitted or false, TLS 1.2 can still use
session IDs, but TLS 1.3 uses full handshakes. OpenSSL may impose shorter
lifetimes. No 0-RTT application data is sent.

Each TCP tunnel or UDP association still uses its own TCP connection and sends
a new Trojan request. Only TLS handshake state is reused. The client keeps
one reusable TLS 1.2 session or up to eight single-use TLS 1.3 tickets in
memory per upstream configuration. TLS 1.3 tickets arrive after handshake
completion; connections opened immediately in parallel may need full handshakes.
Successful reloads retire the client cache and replace the server TLS context.
If the peer declines resumption, OpenSSL can negotiate a full handshake instead.

Use `kill -USR1 <pid>` and compare counter deltas: `tls_resumed / tls_ok` is
the fraction of successful handshakes that resumed. Run
`python3 -B tests/resumption.py ./trojan` for the local protocol checks.

### Authentication, TLS and limits

`run_type` must be `client` or `server`. Supply a `password` array of 1–64
nonempty strings, each up to 255 bytes. The client sends the first entry; the
server accepts any entry. Treat the precomputed SHA-224 digests as credentials.
The client requires `remote_addr`. The server requires `ssl.cert` (PEM chain)
and `ssl.key` (matching PEM key). Use `ssl.key_password` for an encrypted key;
no interactive prompt is used.

`ssl.min_version` defaults to `"1.2"`; set it to `"1.3"` for TLS 1.3 only.
`ssl.cipher` controls TLS 1.2. The default is ECDHE with AES-GCM or
ChaCha20-Poly1305. OpenSSL cipher expressions are expanded and filtered in
order: only ECDHE or DHE with RSA/ECDSA authentication and one of those AEAD
algorithms is allowed. Mixed lists produce a warning when suites are removed.
Static RSA key exchange and CBC are no longer accepted. An expression leaving
no permitted suite or lowering the OpenSSL security level fails validation,
even if the configured minimum is TLS 1.3. Check existing configurations with
`trojan -t -c ...` before upgrading. The program never rewrites the file.

`ssl.cipher_tls13` defaults to OpenSSL's TLS 1.3 settings. If explicitly set,
use colon-separated supported AEAD suite names without empty elements or
spaces. An unknown name anywhere fails validation. TLS 1.3 requires OpenSSL
1.1.1 or newer. TLS early application data is not enabled.

For clients only, `ssl.profile` defaults to `"default"` (no changes). With
OpenSSL 3.0+ and TLS 1.3 support, these optional profiles select a subset of
the TLS negotiation preferences from the indicated uTLS references:

| Profile | Short name | Reference | Session tickets by default |
|---|---|---|---|
| `firefox120` | `firefox` | `HelloFirefox_120` | On |
| `chrome120` | `chrome` | `HelloChrome_120` | On |
| `ios14` | `ios` | `HelloIOS_14` | Off |

For example, merge into an existing client configuration:

```json
"ssl": {
    "profile": "chrome",
    "verify": true,
    "verify_hostname": true
}
```

These profiles require both verification flags. They prefer the reference's
ECDHE AEAD and TLS 1.3 cipher order, use ECDSA/RSA signatures without SHA-1,
request OCSP stapling where supported (not additional revocation validation),
and default to ALPN `h2`, `http/1.1`. Explicit `alpn` (including `[]`),
`session_ticket`, `min_version`, and nonempty `cipher`, `cipher_tls13`, `curves`
take precedence. Omit these fields when trying the profile defaults instead of
the explicit settings in `client.json.example`. The profile group lists use
classical groups only, **not** OpenSSL's newer hybrid post-quantum groups.
OpenSSL 3.5+ can send both initial X25519 and P-256 key shares for `firefox120`.
Keep `default` if relying on system group preferences or Ed25519 certificates.

This is not browser fingerprint replication or a uTLS backend. OpenSSL constructs
and orders the extensions. No legacy CBC/static RSA, synthetic extensions,
ECH, HTTP/2 or gRPC transport is added. ALPN alone does not implement HTTP/2.
The profile requires no Go compiler or runtime and can be changed on reload.

Client certificate-chain and hostname verification default to on. Disabling
either produces a warning. At startup, `-t` and reload, the server checks the
leaf certificate dates against the system clock and warns at 14 days remaining.
Invalid dates, expiry or a future start date reject the new configuration;
a failed reload leaves the previous generation active. This is not a chain
trust check and the server will not automatically rotate or stop at expiry.

| Top-level option | Default | Behavior |
| --- | ---: | --- |
| `max_connections` | 4096 | Maximum accepted sessions, including handshakes. Outbound sockets do not count twice. |
| `max_udp_sessions` | 256 | Additional per-process limit on UDP associations. Zero disables UDP. |
| `stats_interval` | 0 | Seconds between aggregate stderr reports. Zero disables periodic reporting. |
| `shutdown_timeout` | 2 | Seconds to drain existing connections after SIGINT/SIGTERM. Zero closes immediately. |

A second shutdown signal ends draining early. Shutdown still waits for running
system resolver calls. On descriptor exhaustion the listener pauses for one
second while established connections continue to run. Each UDP association
allocates two fixed frame buffers (about 129 KiB total) plus endpoint metadata;
these limits are not a cap on process RSS or kernel socket buffers.

### Addressing and timeouts

Use a numeric IPv4 or IPv6 address for `local_addr` (for example `127.0.0.1`
or `::1`, without brackets). Outbound TCP supports either family and hostnames.
IP literals bypass DNS. Two worker threads use the system resolver; the epoll
thread tries up to 16 returned addresses in order, moving to the next on TCP
failure or timeout. TLS still authenticates the configured hostname or SNI,
not an address returned by DNS. TLS failures do not trigger address retries.

Both modes accept the following top-level options (defaults in seconds):

| Option | Default | Applies to |
| --- | ---: | --- |
| `dns_timeout` | 5 | Total wait for resolution, including queue time |
| `dns_cache_ttl` | 60 | Lifetime of a positive cached result (not the authoritative DNS TTL) |
| `connect_timeout` | 10 | Per-address outbound TCP connect, excluding DNS resolution |
| `handshake_timeout` | 10 | SOCKS5 negotiation, outgoing TLS handshake, or incoming TLS handshake plus Trojan header |
| `idle_timeout` | 300 | TCP relay with no data read or written in either direction |
| `udp_timeout` | 60 | UDP association with no datagrams in either direction |

Set an individual timeout or cache TTL to `0` to disable it. Negative values
are rejected. Each process caches up to 64 names and allows at most 128 pending
queries. Expired results are discarded; a running system `getaddrinfo()` call
can still occupy a worker and delay process shutdown until it returns.

The event loop checks a monotonic deadline every 250 ms. It skips the full
connection scan until the earliest possible expiry. A TCP
half-close drains pending bytes and ends only that direction; the reverse path
remains available until its own EOF, a transport error, or idle expiry. UDP
sessions are not subject to the TCP idle timeout.

### UDP ASSOCIATE

The client binds a UDP port on the local address of the SOCKS5 control socket.
Keep that TCP connection open for the entire association. Only the TCP peer's
IP and requested UDP port are accepted. If the requested port is zero, the
first valid packet selects it. SOCKS5 fragmentation (`FRAG != 0`) is unsupported.

The server supports IPv4, IPv6 and domain destinations. A domain uses the first
system resolver result, with the same cache and query timeout as TCP. A lookup
pauses subsequent outbound frames on that association only. A failed lookup
or datagram send drops that packet, not the entire session. Each association
tracks up to 64 remote endpoints for filtering replies. UDP on the client and
target sides is best effort; the tunnel itself uses TLS over TCP.

### SSL Optimization Options

The following SSL optimization options can be configured in the `ssl` section:

- **`partial_write`** (default: `true`): Enable `SSL_MODE_ENABLE_PARTIAL_WRITE` for better non-blocking I/O performance. Allows `SSL_write()` to return the actual number of bytes written instead of requiring complete writes.

- **`accept_moving_write_buffer`** (default: `true`): Enable `SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER` for zero-copy optimizations. Allows retrying writes with different buffer addresses.

Both options are enabled by default for optimal performance. Disable them only if you encounter compatibility issues with specific clients/servers.

## Usage

### Run as Client

```bash
./trojan -c client.json
```

The client will start a SOCKS5 proxy on `127.0.0.1:1080`.

### Run as Server

```bash
./trojan -c server.json
```

The server will listen on `0.0.0.0:443` for Trojan connections.

### Test Configuration

```bash
./trojan -t -c config.json
```

This validates field types, ranges, duplicate and unknown keys, and loads the
TLS configuration without binding sockets. Configuration files are limited to
64 KiB. Replace the server example's certificate and key placeholders before
running `-t`. The check does not connect to the remote server or verify that
its identity matches the client configuration.

### Show Version

```bash
./trojan -v
```

### Show Help

```bash
./trojan -h
```

## Protocol

This implementation follows the [Trojan Protocol](https://trojan-gfw.github.io/trojan/protocol):

1. **TLS Handshake**: All connections start with a real TLS handshake
2. **Authentication**: SHA224(password) + CRLF sent as the first 58 bytes
3. **Socks5-like Request**: CMD + ATYP + DST.ADDR + DST.PORT + CRLF
4. **Data Transfer**: CONNECT (`0x01`) carries a raw byte stream. UDP ASSOCIATE
   (`0x03`) carries repeated `ATYP | ADDR | PORT | LENGTH | CRLF | PAYLOAD`
   frames with a two-byte big-endian payload length. Authentication is sent once.

## Architecture

- **epoll Loop**: One event loop owns connections; DNS workers exchange messages over a Unix socket pair.
- **Connection Management**: Each endpoint reuses one 16 KiB buffer for negotiation and outgoing data. A TCP pair uses two such buffers per process.
- **SSL Handling**: Non-blocking OpenSSL I/O using socket BIOs
- **SOCKS5**: Built-in SOCKS5 proxy support on client side

## Security Notes

### Local hardening defaults

- Make and Meson enable PIE, strong stack protection, full RELRO, a non-executable
  stack and format-security checks. Release builds request `_FORTIFY_SOURCE=2`
  unless supplied by the toolchain flags. Actual fortification depends on libc
  and optimization. The security tests check ELF properties when `readelf` is available.
- Before reading credentials, the process sets `umask 0077`, `no_new_privs`
  and both core size limits to zero. This does not drop existing privileges.
  Use a dedicated unprivileged account. Linux may ignore `RLIMIT_CORE` when
  piping dumps to a collector; review the host's dump policy separately.
- The service template further restricts namespace creation, executable writable
  memory, kernel logs, clock and hostname changes. Test custom OpenSSL providers
  with these restrictions before deployment.
- The JSON input must be a regular file, not world-writable. Server PEM keys
  must be regular files without group write or world read/write permissions.
  Prefer `0600` for owner-only files or `0640` with a trusted service group.
  Protect parent directories and renewal hooks as well. Symlinks are allowed;
  permissions are checked on the opened file at startup, `-t` and reload.
- TLS compression is disabled, as is renegotiation when supported by OpenSSL.

### Deployment

- Always use a valid TLS certificate on the server (Let's Encrypt recommended)
- Use strong, unique passwords
- Server will redirect invalid requests to the fallback address (acts like a normal HTTPS server)
- TLS 1.3 and strong cipher suites are supported

## License

GNU GPL v3 (see `LICENSE`). See `THIRD_PARTY_NOTICES` for the bundled JSON
parser and its license terms. Both files install under `share/licenses/trojan-c/`.

## Credits

Based on the original [trojan-gfw](https://github.com/trojan-gfw/trojan) project.
