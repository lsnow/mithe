# TCP multiplexing: design and boundaries

**23.1 implements configuration, 23.2 the v1 codec and 23.3 the stream index.**
`mux.enabled: true` still fails validation, startup and reload. Only the isolated
`test-mux-frame` and `test-mux-stream` programs use the codec and stream code.
The proxy sends no new bytes and allocates no mux transports or streams. The
transport integration described below is planned, not a claim of compatibility
with other implementations.

## Existing paths

| Component | Decision |
| --- | --- |
| `client_pool.c`, `server_session.c` | Keep out of `sources.txt`. Their global tables, pointer-derived IDs, cross-socket queue and direct target writes do not provide per-transport identity, framing, ordered partial writes or independent shutdown. `experimental_pool.h` is private to this prototype. `pool_size` remains accepted for old configurations only. |
| `preconnect.c` | Keep single-use. `preconnect_take()` detaches a TLS endpoint once; it is neither an active transport nor a stream allocator. |
| `connection.c`, `epoll_loop.c` | Reuse socket lifetime, deferred retirement and configuration generations. Do not map logical streams onto the existing symmetric `peer` link: closing one peer closes both endpoints. |
| `dial.c`, `race.c`, `resolver.c`, `tls.c` | Reuse normal asynchronous dialing, deadlines, address selection and TLS policy. The dial winner owns the socket; losing candidates never acquire streams. |

## Configuration contract

`mux` is optional. Validate all fields even when disabled. Unknown and duplicate
keys are errors. The two timer settings are independent of top-level timeouts.

| Key | Default | Allowed values and intended scope |
| --- | ---: | --- |
| `enabled` | false | Boolean; only false is supported in this build. |
| `connections` | 2 | Client only, 1–16 physical transports. Omit on servers. |
| `max_streams` | 128 | 1–1024 live streams per transport, including opening and half-closed streams. |
| `stream_window` | 65536 | 16384–1048576 bytes of receive credit per stream. |
| `connection_window` | 1048576 | At least `stream_window`, at most 16777216 bytes of aggregate receive credit per transport. |
| `idle_timeout` | 60 | 0–86400 seconds with no streams; 0 disables idle retirement. |
| `keepalive_interval` | 30 | 0–3600 seconds; 0 disables probes. Probes do not extend idle lifetime. |

## Frame format (v1)

The frame layer is private to this extension. It is not a Trojan header,
TLS negotiation mechanism or authentication method. A future transport must
confirm the version and authenticate before passing bytes to this decoder.
All integers are unsigned, in network byte order. No padding or terminator.

| Offset | Bytes | Meaning |
| ---: | ---: | --- |
| 0 | 1 | Version, exactly 1 |
| 1 | 1 | Type from the table below |
| 2 | 2 | Payload length only, at most 16376 bytes |
| 4 | 4 | Stream ID; zero denotes the whole transport |
| 8 | length | Payload |

A complete frame fits in 16384 bytes. TLS record boundaries have no meaning
for framing. `01 04 00 03 00 00 00 07 61 62 63` is DATA `abc` on stream 7.

| Type | Name | ID | Payload |
| ---: | --- | --- | --- |
| 1 | OPEN | nonzero | One destination as defined below, 5–259 bytes |
| 2 | OPEN_OK | nonzero | Empty |
| 3 | OPEN_ERROR | nonzero | One SOCKS5 failure code, 1–8 |
| 4 | DATA | nonzero | 1–16376 opaque bytes |
| 5 | FIN | nonzero | Empty; directional EOF |
| 6 | RESET | nonzero | Empty; abort both directions |
| 7 | WINDOW_UPDATE | either | 4-byte credit increment, nonzero; at most 1 MiB per stream or 16 MiB for the transport |
| 8 | PING | zero | 8 opaque bytes |
| 9 | PONG | zero | 8 bytes echoing the PING token |
| 10 | GOAWAY | zero | 4-byte last accepted stream ID, zero if none |

OPEN is `ATYP | address | port`. ATYP 1 and 4 use 4 and 16 binary address
bytes respectively. ATYP 3 uses one length byte followed by 1–255 bytes in
`0x21..0x7e` (use ASCII A-labels for internationalized names). The final
2-byte port must be nonzero. No trailing data is allowed. Name resolution
and destination policy are separate from this structural check.

### Decoder contract

Zero-initialize one `mux_decoder_t` per transport. `mux_frame_next` returns
at most one frame; advance by `consumed` and feed the remaining suffix again.
`MORE` consumes the entire available chunk, including a possible empty input.
`READY` borrows a contiguous payload directly, or uses the decoder's bounded
scratch storage when the body spans reads. Process the result before reusing
the input or decoder. Only incomplete bytes are retained, never input pointers.
`mux_frame_encode` validates before writing and returns zero on failure.

Unknown versions/types, bad scopes, impossible lengths and invalid bodies are
terminal errors. Do not scan for a new header or reinterpret bytes as standard
traffic. Call `mux_decoder_finish` once at EOF: it succeeds only at a frame
boundary on a healthy decoder. Stream existence, ordering, outstanding PINGs,
negotiated window limits and credit arithmetic belong to the later state
machines; a syntactically valid frame does not authorize a state transition.

## Logical stream index (23.3)

`mux_streams_new` creates one index per transport. It copies validated limits,
not the configuration pointer. The client allocates strictly increasing IDs
starting at 1; exhaustion requires a new transport, never wraparound. The server
accepts increasing IDs with gaps. Even an OPEN refused for lack of capacity
or memory advances its high-water mark. Local allocation failure publishes
no ID. IDs on different transports are independent.

| Operation | Allowed state | Result |
| --- | --- | --- |
| Client create / server accept | New ID, below capacity | Opening, counts toward `max_streams` |
| Confirm / reject | Opening | Open / removed |
| Append TX or RX | Confirmed, direction not sealed | Copy all bytes or none |
| FIN | Confirmed, direction not sealed | Seal that direction, preserve queued bytes |
| FIN done | Sealed and drained, not already acknowledged | Remove only after both directions are done |
| Reset / timeout | Any live stream | Remove and release both queues |

`MUX_TX` goes from the local endpoint to the transport, `MUX_RX` the reverse.
The first FIN yields a local or remote half-close; the second yields draining.
`mux_stream_fin_ready` is true only when previously queued bytes in that
specific direction have drained. Call `mux_stream_fin_done` after committing
the outgoing FIN or local shutdown. Resetting one ID does not close its siblings.

Payload queues allocate 4096-byte blocks on demand. The stream and aggregate
limits apply separately per direction to **queued bytes**, not allocator
metadata or unused space in head and tail blocks. `MUX_STREAM_BLOCKED` means
insufficient room, `MUX_STREAM_NOMEM` means allocation failed. Neither mutates
the queue. Peek borrows a contiguous head span until consumption or removal;
consume only the bytes actually transferred. These are local buffer bounds,
not negotiated peer credit or a fairness scheduler (23.7).

Pass nondecreasing monotonic milliseconds to the index. Opening and confirmed
streams have separate oldest-first timer lists. Pass zero to disable either
timeout. The opening deadline is fixed; confirmation starts the stream idle
timer. Successful data progress or FIN transitions refresh it, but peeks and
rejected operations do not. Before dispatching events, call
`mux_stream_expire_one` until it returns zero. Nonzero results identify already
removed streams. `mux_streams_free` releases the index and all remaining queues.
The caller owns sockets and must route any delayed callbacks by transport and ID.

## Transport ownership and lifecycle (planned)

- One event loop owns all mutable state. Its client transport registry is
  scoped to one configuration generation. The server tracks each accepted
  transport separately. A `connection_t` owns its FD, SSL object and generation
  reference. A `mux_transport_t` owns the frame decoder, pending writes,
  stream index, ready queue and aggregate credit for that TLS endpoint.
- A `mux_stream_t` belongs to exactly one transport. Key it by a nonzero,
  monotonically allocated ID scoped to that transport, never by a pointer or
  FD. Reserve zero for transport control. Drain before ID wrap. Do not migrate
  a stream or distribute its bytes across transports.
- Associate local SOCKS or target endpoints by transport and stream ID. Do not
  retain internal stream pointers. Detach both directions before closing an
  endpoint or transport. Only the
  owning event loop may resolve an ID or schedule a write. DNS workers never
  receive stream pointers.
- Transport: dialing → TLS → authenticated version confirmation → ready →
  draining → closed. Only ready transports accept new streams. A version or
  authentication failure is terminal, not permission to retry in another mode.
  Standard Trojan TCP and UDP remain distinct; UDP is not multiplexed.
- Stream: opening → open → half-closed in either direction → closed. Signal
  SOCKS success only after the target connection succeeds. FIN follows pending
  data in its direction; reset cancels just that stream. A transport failure
  terminates its streams without replaying application bytes.
- On close, reject new work, remove registry and scheduler entries, cancel
  pending dials, sever endpoint references and release credits exactly once.
  Retire objects only after current callbacks and the epoll batch finish.
  On reload, stop assigning old transports; drain them under their original
  configuration. A rejected reload must not affect existing connections.

## Resource and integration rules

Windows are credits, not reservations. Charge queued payload against both
stream and transport budgets before enqueueing; return credit only when
consumed. Bound metadata, control frames, pending opens and total process
memory separately. Never allocate `max_streams × stream_window` up front.
Use fair scheduling, preserve unsent suffixes on short writes and pin the
TLS write buffer across retries. The transport is the sole TLS writer.

Keep the enablement guard until authenticated framing, both endpoints,
resource limits, teardown and compatibility tests are ready. The isolated
modules do not change standard Trojan header parsing or enable the extension.
