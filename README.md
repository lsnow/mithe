# Trojan Proxy (C Implementation)

A high-performance Trojan proxy implementation in C using epoll for event-driven I/O and OpenSSL for TLS encryption.

## Features

- **Trojan Protocol Support**: Full implementation of the Trojan proxy protocol
- **TCP and UDP Support**: Both TCP proxy and UDP relay (SOCKS5 UDP ASSOCIATE)
- **Epoll-based**: High-performance event-driven architecture using Linux epoll
- **Async I/O**: Non-blocking connect and batch I/O processing for high performance
- **Client and Server Modes**: Run as either a SOCKS5-to-Trojan client or a Trojan server
- **Minimal Dependencies**: Only requires OpenSSL as a third-party library
- **Configuration Compatible**: Uses the same JSON configuration format as the original trojan-gfw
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

### Dependencies

- GCC or compatible C compiler
- OpenSSL (>= 1.1.0)
- Linux with epoll support
- Meson and Ninja (for meson build)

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
4. **Data Transfer**: After authentication, raw TCP data is tunneled through TLS

## Architecture

- **epoll Loop**: Single-threaded event-driven I/O using epoll
- **Connection Management**: Linked list of connection structures
- **SSL Handling**: Non-blocking SSL I/O using OpenSSL's memory BIO
- **SOCKS5**: Built-in SOCKS5 proxy support on client side

## Security Notes

- Always use a valid TLS certificate on the server (Let's Encrypt recommended)
- Use strong, unique passwords
- Server will redirect invalid requests to the fallback address (acts like a normal HTTPS server)
- TLS 1.3 and strong cipher suites are supported

## License

GPL v3 - See LICENSE file for details.

## Credits

Based on the original [trojan-gfw](https://github.com/trojan-gfw/trojan) project.
