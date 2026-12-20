# TCP multiplexing: design and boundaries

**The isolated client now scales from two to four physical transports by default.**
See the [cross-build results](mux-compare.md) for throughput, latency and resource trade-offs,
and [profiling](mux-profile.md) for individual changes and hotspot measurements.

`mux.enabled: true` still fails validation, startup and reload. The standard
executable installs no transport driver and does not link the mux codec,
stream index or TLS transport. Only `test-mux-transport` and the optional
`test-mux-profile` install the driver via link-time fixtures. Tests exercise both C peers as well as scripted
TLS peers. This is a private extension, not standard Trojan multiplexing.

## Monitoring (23.9)

With a control socket configured, use `trojan-ctl -s PATH performance` (also
`--json` or `--watch`). The same optional fields reach `/api/performance` and
the WebUI's collapsed advanced statistics. Standard processes omit the fields
and the panel. An idle mux driver reports zeros before the first connection.

| Field | Meaning on the reporting peer |
| --- | --- |
| `mux_connections` | Authenticated physical connections, including draining ones until detach |
| `mux_streams` | Confirmed logical TCP streams still attached, including half-closed streams |
| `mux_streams_peak` | Maximum simultaneous confirmed streams |
| `mux_streams_opened` | Successful opens since startup |
| `mux_streams_failed` | Opens refused, cancelled or lost before confirmation since startup |

Each peer counts locally: the server confirms on a completed OPEN_OK write,
the client on processing OPEN_OK. Totals can differ, e.g. when admission fails
before sending OPEN. A reset after confirmation does not count as an open
failure. These gauges and counters span configuration reloads. They are
updated on lifecycle transitions, without scanning streams or sampling DATA.
`tcp_active` already includes confirmed mux streams; do not add them again.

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
| `min_connections` | 2 | Client only, 2–16. Minimum pool size after first use, not startup preconnect. |
| `max_connections` | 4 | Client only, `min_connections`–16. Independent of the top-level connection limit. |
| `connections` | omitted | Legacy fixed client pool, 1–16. Mutually exclusive with both elastic settings. |
| `max_streams` | 128 | 1–1024 live streams per transport, including opening and half-closed streams. |
| `stream_window` | 65536 | 16384–16777216 bytes per stream. Above 1 MiB enables adaptive sending. |
| `connection_window` | 1048576 | At least `stream_window`, at most 16777216 bytes of aggregate receive credit per transport. |
| `idle_timeout` | 60 | 0–86400 seconds with no streams; 0 disables idle retirement. |
| `keepalive_interval` | 30 | 0–3600 seconds; 0 disables probes. Probes do not extend idle lifetime. |

### Elastic client pool

The reserved client configuration below selects the default policy. It does
not turn on mux in `trojan`. Only the isolated harness installs the driver.

```json
{"mux":{"enabled":false,"min_connections":2,"max_connections":4,"max_streams":128,"idle_timeout":60}}
```

- Start with no sockets. The first SOCKS TCP request in a generation starts
  the floor. Each admission counts occupied endpoints plus the new request.
  Above 75% of total slot capacity, start at most one additional dial, up to
  the ceiling. At 128 streams per transport, sustained opens trigger the third
  and fourth dials at streams 193 and 289. Byte rates do not drive this policy.
- Pending dials count toward the ceiling. Estimate their capacity from the
  last authenticated negotiation in this generation (otherwise the configured
  limit), then use their own offer when available. Actual negotiated limits
  always apply; reservations are not guarantees. Existing streams never move.
- After the idle timeout, retire only empty transports. Wait for pending dials
  to finish, preserve the ready floor and require occupancy after removal to
  be at most 75%. Recheck after every retirement, even in the same sweep.
- The floor is a client target, not an availability guarantee. DNS/TCP retry
  backoff, TLS failures, peer GOAWAY, resource limits and reload can temporarily
  leave fewer usable slots. An authenticated loss or GOAWAY can trigger a
  replacement after backoff even without new requests. The server independently
  enforces its idle timeout, including on the client's last two sockets. To
  avoid periodic server-initiated retirement on a trusted idle deployment,
  set **server** `mux.idle_timeout` to zero and keep heartbeats enabled.
- Explicit `connections` preserves the earlier policy: fill all configured
  slots on demand and allow every idle transport to retire. The cross-build
  benchmarks specify this key to keep physical counts comparable.

## Frame format (v1)

The frame layer is private to this extension. It is not a Trojan header,
TLS negotiation mechanism or authentication method. The transport confirms
the version and authenticates before passing bytes to this decoder.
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
| 7 | WINDOW_UPDATE | either | 4-byte credit increment, nonzero; at most 16 MiB and subject to the outstanding balance |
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
negotiated window limits and credit arithmetic belong to the endpoint and transport state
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

## Physical transport (23.4)

`mux_manager_install` attaches a registry to one event loop. On demand,
`mux_manager_fill` reserves slots **before** starting asynchronous DNS and TCP.
Pending and ready sockets share the configured ceiling. The client uses the
normal dialer, address races and TLS policy. A candidate emitting a TFO
ClientHello inherits the owner's transport selection. `mux_manager_pick`
returns the least loaded ready transport in the current generation that still
has stream capacity, or NULL. The server's existing `max_connections` limit
also applies before authentication.

The test server explicitly lists `trojan-mux/1` in `ssl.alpn`. Dedicated client
sockets offer only this ALPN. Standard clients and single-use preconnections
keep their configured ALPN and session cache; dedicated transports neither
offer nor cache those sessions. The client requires certificate and hostname
verification. Missing or mismatched ALPN aborts a dedicated client dial before
sending any credential. Other server ALPN selections use the normal Trojan
handler. Once mux is selected, errors never go to the HTTP fallback.

### Negotiation inside TLS

Settings are exactly 11 bytes, all integers unsigned and big-endian:
`version:u8 (=1) | max_streams:u16 | stream_window:u32 | connection_window:u32`.
Only these three limits are exchanged. The client and server independently
validate the ranges and window relationship from the configuration table.

1. Server sends its settings first. No application frames are accepted yet.
2. Client sends the component-wise minima followed by the 56 lowercase ASCII
   hex bytes of its first configured Trojan password digest. This is a bearer
   credential, not a challenge response. It is never sent as TLS early data.
3. Server compares against every configured digest with `CRYPTO_memcmp`,
   rejects increases over its offer, and acknowledges with exactly the 11
   accepted settings bytes. It does not echo the credential. Client requires
   a byte-for-byte match. The server provisions the index and decoder before
   acknowledging, the client after validating the reply. Failure closes the
   physical socket without retrying in another protocol.

The client's overall dial deadline includes this exchange. Both sides also
bound the negotiation by `handshake_timeout` (10 seconds for this exchange
when the setting is zero). Incomplete reads and writes preserve offsets;
control writes have stable storage and only one can be pending. The decoder
retains fragmented input; dispatch yields after 64 input/output steps and resumes
on readiness or the next event-loop sweep.

### Health and reclamation

Each side independently schedules an eight-byte random PING challenge. A
matching PONG is due within one interval. An unexpected, mismatched or late
reply closes the transport. Zero disables local probes, not replies to peer
probes. A pending PONG write has a 10-second deadline. Idle lifetime depends
on stream occupancy, not heartbeat traffic. Empty draining transports close;
new work cannot select draining or obsolete generations. The close hook
removes the registry entry, releases streams, decoder and negotiation storage,
and leaves FD/SSL retirement to `connection_close` and the epoll batch.

Idle retirement sends GOAWAY and does not immediately redial. Recovery and
shutdown rules are described in 23.8 below.

## Client endpoints (23.5)

Only the test harness can install the client CONNECT callback. UDP ASSOCIATE
continues through the standard single-use TLS path. A TCP request triggers
on-demand dialing and selects the least occupied ready transport. If none is
available, a request can reserve a slot on a pending dial. Both reservations
and active endpoints count toward admission. A full pool returns SOCKS general
failure. Pending requests exceeding the negotiated capacity are rejected.

The endpoint retains the parsed SOCKS request until it can encode OPEN. The
wire target is copied from the original ATYP, address and port bytes. Neither
pipelined data nor SOCKS success is sent before OPEN_OK. OPEN_ERROR returns
the peer's SOCKS failure code. The opening deadline starts at local admission
and includes waiting for TLS. Timeout returns code 6 if still opening.

One physical writer alternates frame input and output. It rotates through
endpoints and pulls at most one DATA frame per turn, retaining the encoded frame
across TLS retries. Local EPOLLET reads resume until EAGAIN. The receive queue
is bounded by the two negotiated windows described below. FIN follows queued
data, and the reverse direction remains usable. RESET releases only its own
endpoint. A physical failure closes all attached sockets without replay.

`tests/mux_client.py` uses a scripted peer to check wire bytes, delayed and
out-of-order acknowledgments, failure isolation, concurrent streams, bulk
transfer and both shutdown orders. It is not an end-to-end mux server test.

## Server endpoints (23.6)

Only an authenticated transport can process OPEN. The decoder validates the
exact destination length, domain bytes and port before `mux_server.c` copies
the address. The server consumes the stream ID even on refusal. A duplicate
or decreasing ID is a transport error. Capacity failure instead returns
OPEN_ERROR and leaves the other streams intact. A draining or superseded
transport cannot start a new target dial.

Each OPEN reserves a slot before submitting DNS. In addition to its normal
inbound socket limit, the server uses `max_connections` as a separate ceiling
on mux target endpoints across all transports in the event loop. This counts
resolving, connecting and connected targets; a dual-stack race is one logical
target with at most two candidate sockets. The negotiated `max_streams` also
bounds pending responses on each transport. A refusal needs only the pinned
control slot, not another endpoint allocation.

The normal resolver and dialer own DNS coalescing, cache hits, address retries,
Happy Eyeballs and deadlines. Only the winning TCP socket can trigger OPEN_OK.
The server confirms the stream after writing OPEN_OK, before forwarding target
data. DNS failure returns code 4, total dial expiry 6 and general failure 1.
The dial failure hook schedules a reply without re-entering TLS. RESET during
DNS or TCP setup cancels just that endpoint. Transport retirement detaches all
its endpoints and cancels their pending work before releasing the stream index.

`mux_endpoint.c` shares the bounded forwarding queues, event dispatch and
half-close handling between both roles. `tests/mux_server.py` checks the
server wire contract and runs a real SOCKS client → C mux client → C mux
server → TCP target path.

## Flow control and scheduling (23.7)

Each direction starts with `stream_window` per confirmed stream and
`connection_window` shared across the transport. Only DATA payload consumes
credit. The writer reserves both balances once when encoding a pinned frame,
not again on partial TLS writes. It never consumes more socket data than the
smaller available balance. Pipelined SOCKS bytes use the same accounting.
At zero credit the writer can still detect EOF with a non-consuming peek,
process FIN, RESET and other control frames, and serve other eligible streams.
A grant resumes a paused socket without needing another readable edge.

WINDOW_UPDATE carries a nonzero network-order increment. ID zero replenishes
the aggregate; a stream ID replenishes only that stream. A grant cannot lift
the sender above the negotiated limit. A stream violation resets its stream,
while aggregate overrun terminates the transport. Receiving DATA consumes
both windows before buffering. Only bytes accepted by the local socket count
as delivered. Updates are batched at half a window or 32 KiB, whichever is
smaller (128 KiB instead of 32 KiB for wide streams and their aggregate).
When wire credit is exhausted, any progress triggers an update.
Discarding unread bytes on reset restores aggregate capacity, not stream
capacity. Late DATA crossing RESET is charged and discarded the same way.
The sender never refunds in-flight DATA itself.

The writer rotates through endpoint IDs after every frame.
It skips blocked streams and alternates pending per-stream grants with data.
This is round-robin service, not a bandwidth guarantee. Leave aggregate headroom
above one stream window for isolation: an exhausted aggregate pauses **all**
DATA in that direction. This cannot eliminate TCP head-of-line blocking.

Before acknowledging settings the isolated event loop charges a shared
512 MiB admission budget: `connection_window + 8192 * max_streams + 65536`
bytes per transport for receive credit, partial blocks and framing. Admission
is refused if it would exceed the budget; teardown releases the charge. This
is a logical bound, not an allocation or an RSS limit. Socket buffers, OpenSSL
and endpoint metadata have additional costs. `tests/mux_flow.py` covers exact
credit boundaries, rotation, stalled readers in both directions, reset
accounting and budget reuse.

## Direct receive and block reuse (23.8.7)

After charging both wire windows, a confirmed stream with an open RX direction,
no pending SOCKS reply and no queued prefix can send directly from the frame
payload to the local socket. This works for both borrowed TLS input and split
frames assembled in decoder scratch. Never retain either pointer beyond the
callback. On a short write continue until completion or EAGAIN. Copy only the
unsent suffix into the RX queue. Further DATA joins the backlog in order;
EPOLLOUT resumes draining. Only successful local writes restore credit and
advance traffic counters. If queuing fails, reset the stream and restore only
the outstanding aggregate credit, not the prefix already delivered.

Each transport has a lazy free list capped at four 4096-byte payload blocks
(16 KiB plus metadata), shared by its streams. Draining, removing a stream or
rolling back a failed append can return blocks to this list. Reuse resets both
offsets and copies new bytes before exposing them. Excess blocks are freed,
and removing the last indexed stream releases all spares, even if TLS stays
open. Cached capacity is not queued data or peer credit. This is not a global
pool or a cap on actual resident memory.

## Batched TLS writes (23.8.6)

The writer collects up to 16 already-ready endpoint frames in the existing
16 KiB plaintext buffer, including headers. It does not wait for more data or
add a timer. Stop when the ready queue empties, the per-pump budget runs out,
the last stream ID is reached, or another base DATA turn plus its header
would not fit. Each frame consumes one budget unit, not one per TLS write.
DATA still takes at most one turn per stream per batch. Both levels of
WINDOW_UPDATE can share a write. Negotiation, direct OPEN refusals, heartbeat
and GOAWAY keep their separate control path and never overwrite a pending batch.

Descriptors hold only ID, type, payload length and end offset. Each successful
`SSL_write` advances a byte offset. Commit only complete frames in order,
including OPEN_OK, DATA accounting and FIN. A partial header or payload stays
pinned, and WANT_READ/WANT_WRITE retries use the unchanged suffix. A retired
endpoint is skipped on completion. Credit reservation still happens once at
encode time. No new frames are appended during retry, and the batch retains
one write deadline. A batch is not a new wire format: TLS can split it across
records and the receiver continues to decode frames incrementally.

## Ready endpoints and ID lookup (23.8.5)

Each transport keeps its own endpoint index, separate from the stream state
index. Allocate one bucket per negotiated stream slot during provisioning.
Use the full nonzero ID for comparisons in each collision chain. Index server
endpoints before dialing (failure may be synchronous), and client endpoints
only when assigned an ID. Keep terminal replies indexed until encoded. Lookup
is expected constant time for well-distributed IDs, not worst-case constant
time. The ownership list still serves GOAWAY cutoff, final EOF and teardown.

The writer pops a ready FIFO rather than rotating through every endpoint.
An endpoint has one work link, either ready, waiting for aggregate credit,
or detached. Repeated epoll edges cannot create duplicate entries. A DATA
sender rejoins at the tail after the pinned frame completes. EAGAIN on read
clears readiness. A positive zero-credit peek preserves it: wait for a stream
grant by ID, or park in the aggregate FIFO if stream credit is available.
An aggregate grant moves only that FIFO back to ready, in order. This work
is proportional to the number parked, not to the number of idle sockets.
Credit returns and terminal replies can bypass a pause. In particular, a
partial RX drain followed by EAGAIN must still schedule any grant now due.

Client admission deadlines use a separate FIFO including reservations made
before TLS is ready. A transport has one configuration generation and one
fixed dial timeout, so expiry stops at the first future deadline. Confirmation
and cancellation unlink arbitrary entries. Stream-level idle expiry continues
to use the existing stream timer queues. No new wire fields or settings.

## Adaptive DATA scheduling (23.8.4)

Each turn still permits one frame. A different stream starts at 4096 bytes.
If the same ID wins again after a DATA frame of at least 4096 bytes, allow
8192 bytes; after at least 8192 bytes, allow the full 16376-byte payload.
Use the previous endpoint frame's actual length, not the requested read size.
A short DATA frame below 4096 or an intervening endpoint control frame
returns the next turn to 4096. Idle siblings do not prevent growth. Streams
alternating under contention each keep the base quantum. This uses existing
encoded-frame metadata, not an additional scan or timer.

Both credit balances cap every read. When a larger quantum would leave
1–4095 bytes of credit, leave 4096 instead to avoid a tiny trailing frame.
Never wait for a full quantum: forward a short read immediately. The
4096-byte RX allocation block is independent of this policy.

## Direct DATA transmission (23.8.3)

The endpoint reads directly into the transport output buffer after the eight
header bytes. Previously it copied those bytes into a TX queue block and
back to the same buffer. Now `mux_frame_encode` validates the frame and writes
only the header when the payload is already in place. Pipelined SOCKS bytes
still need one copy from the handshake buffer. RX queues only data it cannot
deliver immediately.

The pump owns one pending batch and its TLS offset. A successful encode
reserves both credits once; retries reuse the same bytes, even if an endpoint
is retired. No next DATA or FIN can overtake that frame. Local reads and
completed writes refresh the stream timer via `mux_stream_direct_progress`.
Only completion updates traffic totals for a live endpoint. The generic TX
queue API remains available, but direct sends cannot bypass queued bytes.
The fixed transport buffer is not included in per-stream queued byte counts.

## Adaptive send windows (23.8.2)

The default 64 KiB stream and 1 MiB aggregate are unchanged. For high-delay
links the isolated client and server can both set `stream_window` to 8388608
and `connection_window` to 16777216. Each setting is still negotiated by
minimum; only a negotiated stream limit **above 1 MiB** activates growth.
The wire layout has not changed. Older clients reject server offers above
1 MiB before negotiating; upgrade both peers before raising the server limit.

A wide stream starts with a local 1 MiB flight cap per sending direction.
The remaining send credit is held back, not counted as outstanding. Each
valid stream grant releases up to one extra held byte per byte returned.
Thus sending and draining a full cap can double it, never exceeding the
negotiated limit. The invariant is `send + held + outstanding = limit`.
Check a grant against outstanding DATA **before** releasing held credit.
The aggregate uses its full negotiated limit from the start. Its grants
cannot grow individual streams. No extra credit is sent on the wire.

Growth tracks cumulative delivery, not a measured RTT or congestion window.
It does not shrink on idle; new streams start fresh. The receive limit and
admission charge always cover the full negotiation, not the initial cap.
For sizing, 1 Gbit/s × 30 ms is about 3.58 MiB of data in flight, before
allowing for batching, scheduling and other streams. See the
[delayed loopback measurements](mux-profile.md#delayed-loopback-2382).

## Recovery and graceful close (23.8)

Each client slot has its own monotonic retry deadline. A failed attempt blocks
new dials in that slot for 1, 2, 4, 8, 16, then at most 30 seconds per failure.
Authentication and version confirmation reset the delay. When an in-use
transport breaks, close only its endpoints and schedule a replacement on the
next eligible sweep if the pool still needs the slot. The replacement starts empty: there is no stream migration,
OPEN retry or application-data replay. DNS/TCP failures of the replacement
continue the automatic backoff. TLS or negotiation failure stops automatic
retry. Initial dials are demand-driven. A request with no eligible
ready or connecting slot receives SOCKS general failure instead of bypassing
backoff. Other slots remain usable.

GOAWAY stops admission immediately. Only clients open streams, so clients send
zero and servers send the highest ID admitted for target dialing (including
pending dials, excluding capacity refusals). On receipt the client fails
unassigned requests and streams above the boundary. A repeated boundary may
only stay the same or decrease; a future ID or a nonzero client boundary is a
protocol error. Existing eligible streams still exchange DATA, credit, FIN
and RESET. Exhausting the ID space starts a drain rather than wrapping.

Successful reload cancels old incomplete handshakes, clears retry timers and
drains ready transports under the original generation. Failed reload leaves
both streams and timers intact. A draining client transport releases its slot
but retains its admission charge. At most `pool ceiling + 16` physical client
transports may coexist, including overlap during reload or GOAWAY. Existing
stream idle deadlines still apply. Process shutdown additionally imposes the
configured `shutdown_timeout`; a second termination signal forces exit.

The writer finishes any pinned batch before sending GOAWAY and sends TLS
close_notify after the final stream retires. Readable data can accompany
RDHUP. A remote FIN stops stream grants. After GOAWAY and the final remote
FIN, stop emitting aggregate grants and new probes: the peer may already be
in TLS shutdown. After clean peer TLS EOF at a frame boundary, local RX queues
with both FINs seen still drain before closing. Other incomplete streams abort.
`tests/mux_recovery.py` exercises wire boundaries, delayed replacement, no
replay, reload, ID exhaustion, slow final writes and process shutdown.

## Transport ownership and remaining integration contracts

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
