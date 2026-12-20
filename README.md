# Trojan Proxy (C Implementation)

A [Trojan](https://trojan-gfw.github.io/trojan/protocol) client and server for Linux, written in C. The client provides a local SOCKS5 proxy for TCP and UDP. The server accepts Trojan connections over TLS and forwards non-Trojan requests to a fallback service.

## Configuration

Start with the minimal JSON examples below or see [client.json.example](client.json.example) and [server.json.example](server.json.example) for more options. Replace the sample password with the same strong, unique password on both ends. Keep configuration files private (`chmod 600`).

### Client — `client.json`

```json
{
    "run_type": "client",
    "local_addr": "127.0.0.1",
    "local_port": 1080,
    "remote_addr": "proxy.example.com",
    "remote_port": 443,
    "password": ["replace-this-password"]
}
```

Set `remote_addr` to your server's hostname. Point applications at the SOCKS5 proxy on `127.0.0.1:1080`.

- Certificate and hostname verification are enabled by default. If connecting by IP to a server with a DNS certificate, set `ssl.sni` to the certificate's hostname.
- For a private CA, set `ssl.cert` to the trusted CA file. Otherwise the client uses the system trust store.
- Optional client TLS profiles: `ssl.profile` accepts `default`, `firefox`, `chrome` or `ios`. Non-default profiles require OpenSSL 3.0+ with TLS 1.3.

### Server — `server.json`

```json
{
    "run_type": "server",
    "local_addr": "0.0.0.0",
    "local_port": 443,
    "remote_addr": "127.0.0.1",
    "remote_port": 80,
    "password": ["replace-this-password"],
    "ssl": {
        "cert": "/etc/trojan/fullchain.pem",
        "key": "/etc/trojan/privkey.pem"
    }
}
```

Set `ssl.cert` to the PEM certificate chain and `ssl.key` to the matching private key. You can share Nginx's certificate and key paths, including Let's Encrypt symlinks. Prefer `0600` or `0640` with a trusted group. A `0644` key triggers a warning but loads; group- or world-writable keys are rejected.

If `ssl.pem` contains both the leaf certificate and its private key, and `ca.cer` contains the intermediate certificates, replace the server's `ssl` section with:

```json
{
    "ssl": {
        "cert": "/etc/httpd/ssl/test.com/ssl.pem",
        "key": "/etc/httpd/ssl/test.com/ssl.pem",
        "chain": "/etc/httpd/ssl/test.com/ca.cer"
    }
}
```

Use PEM CA certificates for this chain only (up to 16 certificates, 1 MiB), not a system trust bundle. Omit `ssl.chain` or leave it empty when using `fullchain.pem`. Reload after renewing the files.

In server mode, `remote_addr` and `remote_port` specify the fallback service, not the Trojan listener. This example expects a plain HTTP server on `127.0.0.1:80`.

### DNS and outbound connections

For dual-stack destinations, `tcp.happy_eyeballs` (default `true`) alternates address families with up to two simultaneous TCP attempts. `tcp.happy_eyeballs_delay` sets the head start in milliseconds (10–2000, default 250). Set `tcp.prefer_ipv4` to `true` to try IPv4 first instead of following resolver order. Disable `tcp.happy_eyeballs` for sequential retries.

`dial_timeout` (default 15 seconds) limits each outbound connection, including DNS queueing, address retries and client TLS negotiation. Set it to `0` to disable only this overall limit. The separate `dns_timeout`, `connect_timeout` and `handshake_timeout` still apply.

Set `dns_workers` to the number of DNS threads per process (1–16, default 2). Changing this setting requires a restart. Up to 128 distinct lookups can be pending; requests for the same name share a lookup.

Both modes share a per-process DNS cache between TCP and UDP. Set `dns_cache_size` (default 256, maximum 4096) and `dns_cache_ttl` (default 60 seconds). Setting either to `0` disables caching. `dns_negative_ttl` caches missing names for 5 seconds by default; set it to `0` to disable only negative caching. Reloading clears the cache.

### TLS preconnections and experimental TCP multiplexing

For standard Trojan connections, set `preconnect_size` on the client to keep single-use TLS connections ready. Legacy `pool_size` does not enable preconnections or multiplexing.

**TCP multiplexing is experimental and off by default.** To try it, set `"mux": {"enabled": true}` on both ends and restart the server before the client. The server still accepts standard Trojan connections. UDP stays on the standard path. With mux enabled, client preconnections are used only for UDP.

Mux clients require certificate and hostname verification. The private ALPN `mux/1` is negotiated automatically; do not add it to `ssl.alpn` or `ssl.alpn_port_override`. A failed negotiation closes the connection without retrying as standard Trojan.

The first TCP request starts two physical connections (`mux.min_connections`). The client can grow to four (`mux.max_connections`) by default and retire idle connections above the minimum. Omit `mux.connections` for automatic scaling; this legacy fixed-size setting cannot be combined with either limit. Changing `mux.enabled` requires a restart.

### Check and run

Run the commands for your role. The `-t` option checks the configuration and local TLS files without starting the proxy.

```bash
# Client
./trojan -t -c client.json && ./trojan -c client.json

# Server
./trojan -t -c server.json && ./trojan -c server.json
```

For CLI monitoring, set `control_socket` to an absolute path in a private directory. Use `trojan-ctl -s /path/to/control.sock resources --watch` or replace `resources` with `performance`. Add `--json` for raw values (`_bp` = 0.01%, `accepts_milli_s` = 0.001 connections/s). Rates cover the time since the previous sample, initially since startup. Latencies are cumulative for successful operations. `dial_avg_us` includes DNS, TCP retries and client TLS. `dns_cache_hit_bp` counts both positive and negative hits per cache check, excluding numeric addresses and disabled caches.

If `trojan-web` is installed alongside `trojan`, add `--web` to the start command to open the local dashboard. It is read-only unless you also pass `--allow-reload`.
