# Isolated mux profiling (23.8.1)

This is an opt-in Linux loopback experiment, not a deployment configuration.
It does not enable mux in `trojan`. Use a separate Release build with symbols;
run native timing, cycle sampling, counters and syscall tracing **separately**.
Do not compare throughput from traced or instrumented runs with native runs.

## Reproduce

From the repository root, choose one build:

```sh
b=$(mktemp -d)/profile
CFLAGS='-g -fno-omit-frame-pointer' make -j4 WITH_WEB=0 OBJDIR="$b" \
    "$b/trojan" "$b/test-mux-transport" "$b/test-mux-profile"
# Or, using a new build path:
# meson setup "$b" --buildtype=debugoptimized -Dweb=false
# meson compile -C "$b" trojan test-mux-transport test-mux-profile
```

The driver creates temporary certificates, configurations, client, server
and target sockets. `--streams` counts established logical connections;
`--connections` controls physical mux slots (default 2, at most 1024 streams
per slot). Upload/download use only the first pair. Echo rotates a 64-byte
request/reply across all pairs. After a warm-up it verifies the physical TLS
handshake count, checks data integrity and waits for FDs to return to baseline.
The default mux windows are 64 KiB per stream and 1 MiB aggregate. Probes and
idle transport retirement are off. These examples use a private loopback
namespace; no host network changes or privilege setting changes are needed.

```sh
out=$(mktemp -d)
run() {
    unshare -U --map-current-user --keep-caps --net sh -ec \
        'ip link set lo up; exec python3 -B tests/mux_profile.py "$@"' sh "$b" "$@"
}
for mode in standard mux; do
    for n in 1 1000; do
        run --mode "$mode" --streams "$n" --amount 256
        run --mode "$mode" --streams "$n" --workload echo --amount 5000
        run --mode "$mode" --streams "$n" --tool counts --amount 64
        run --mode "$mode" --streams "$n" --tool counts --workload echo --amount 4000
    done
    for mib in 0 32; do
        run --mode "$mode" --tool strace --amount "$mib" --out "$out/$mode-$mib"
    done
done
run --tool perf --streams 1000 --amount 1024 --out "$out/up"
run --tool perf --streams 1000 --workload download --amount 512 --out "$out/down"
run --tool perf --streams 1000 --workload echo --amount 30000 --out "$out/echo"
perf report --stdio --no-children -i "$out/up/client.data"
perf annotate --stdio -i "$out/up/server.data" -s mux_endpoint_receive
```

`--amount` is MiB or complete echoes. Use a **new** `--out` directory for each
recording. `perf` needs access to the user-space cycles event on the measured
threads. If unavailable, use native timings and the independent counts build.
`strace -D -c` launches the two processes under summary-only tracing. It does
not attach to pre-existing services or dump data buffers.

## Baseline and interpretation

Source `5856711`, Linux x86-64, Ryzen 5 5600X, GCC 16.2.1 with `-O2 -g` and
`-fno-omit-frame-pointer`, OpenSSL 4.1.1. Native rows are medians of three
alternating runs (256 MiB upload, 5000 echoes). `cpu_us_per_unit` is main
thread CPU from `/proc/PID/schedstat`, in client/server order; the table sums
both for each run before taking the median. Python, DNS workers, setup and
teardown are excluded. Standard timing uses `trojan`; mux timing uses
`test-mux-transport`, including its periodic test observer. Values are
host-specific, not pass/fail thresholds.

| Mode | Streams | Upload MiB/s | CPU µs/MiB | Echoes/s | CPU µs/echo |
| --- | ---: | ---: | ---: | ---: | ---: |
| Standard | 1 | 731.98 | 1928 | 12501 | 47.50 |
| Mux | 1 | 271.55 | 5239 | 12332 | 54.31 |
| Standard | 1000 | 788.90 | 1954 | 8548 | 73.17 |
| Mux | 1000 | 205.04 | 7631 | 9029 | 97.39 |

### CPU samples

`perf record` samples user cycles on each main thread after setup, at a fixed
period of 500003 cycles. Below are self percentages of **all** samples per
process, including unattributed samples (about 22% for the 1000-stream upload).
They are not wall-time shares. Inlining can charge a helper to its caller.

| 1000 streams, one uploading 1 GiB | Client | Server |
| --- | ---: | ---: |
| `mux_endpoint_output` | 32.47% | 29.26% |
| `mux_transport_streams` | 9.67% | 7.85% |
| `mux_endpoint_written` | 8.45% | <1% |
| `mux_endpoint_receive` | 1.53% | 13.69% |

`perf annotate` places the output hotspot in queue rotation and eligibility
checks. Even an idle endpoint is removed and reinserted before `prepare`
checks readiness. The ID comparison and traversal in the inlined `find`
dominate server receive and client write completion. The 512 MiB download
reverses these roles: client receive 13.73%, server completion 8.55%. For
30000 rotating echoes the client also spends 12.39% in `mux_endpoint_expire`.
The endpoint list is distinct from the already hashed logical stream index.

### Allocation and TLS calls

`test-mux-profile` uses link-time wrappers and two SIGUSR2 snapshots taken
on the epoll thread. The handler only requests a snapshot. Counters include
project calls to malloc/calloc/free and TLS/socket APIs, **not** internal
allocations in shared libraries or kernel memory. `allocated_bytes` is
cumulative requested storage, not retained RSS. TLS call counts include
retries; `tls_bytes` counts only successful plaintext writes.

For 64 MiB upload with 1000 streams:

| Client + server | Standard | Mux |
| --- | ---: | ---: |
| Successful project allocations / frees | 0 / 0 | 33696 / 33696 |
| Requested bytes | 0 | 138827520 |
| TLS write calls (client / server) | 4228 / 0 | 16848 / 3992 |
| Encoded DATA / WINDOW_UPDATE | 0 / 0 | 16848 / 3992 |

The mux run allocated two 4120-byte blocks per DATA frame across both peers.
4000 small echoes produced 16000 allocations and as many frees. The current
TX path copies from the frame scratch buffer into a queue block and then back
into the encoded frame. The allocation count shows churn, not proof of a leak
or a measured CPU percentage for copying.

### Syscalls

One stream, both main threads combined. Subtract a matched zero-MiB run from
32 MiB because summary tracing includes startup and shutdown. Only the six
selected syscalls are counted. Counts include would-block calls and vary with
scheduling; tracing itself changes batching.

| Calls | Standard | Mux |
| --- | ---: | ---: |
| read / write | 2562 / 2114 | 9299 / 10527 |
| recvfrom / sendto | 2113 / 2094 | 9207 / 8548 |
| epoll_wait / epoll_ctl | 798 / 0 | 1676 / 36 |
| Total | 9681 | 39293 |

### Follow-up

For sparse activity prioritize a ready-only scheduler, direct endpoint ID
lookup and an opening-only expiry queue. For bulk transfers evaluate removal
of the TX round trip through a block, larger quanta and TLS batching separately.
Repeat the same native and diagnostic runs after each change. Preserve the
credit, fairness, partial-write and shutdown tests. This experiment does not
measure WAN delay, loss or TCP head-of-line blocking.

## Delayed loopback (23.8.2)

Use the `run` function above. `--delay-ms` inserts a bounded, pipelined
user-space relay between client and server, adding the specified delay in
**each** direction. It splits TCP into two local connections and cannot model
real TCP congestion, loss, link capacity or kernel RTT. The relay thread is
outside the measured processes. Keep the relay and profiler identical across
versions and change only the binary directory `b` and window sizes.

```sh
for direction in upload download; do
    for window in 1048576 8388608; do
        run --connections 1 --amount 32 --workload "$direction" --delay-ms 15 \
            --stream-window "$window" --connection-window 16777216
    done
    run --mode standard --amount 32 --workload "$direction" --delay-ms 15
done
```

Three interleaved runs per row and direction, one active stream, 32 MiB per
transfer, 15 ms each way, same host as above, Make Release `-O2`. Medians
include the initial window ramp but exclude tunnel establishment.

| Mode | Stream limit | Upload MiB/s | Download MiB/s |
| --- | ---: | ---: | ---: |
| Mux `aca89a1` | 1 MiB | 29.04 | 28.61 |
| Mux 23.8.2 | 1 MiB | 29.19 | 28.94 |
| Mux 23.8.2 adaptive | 8 MiB | 132.75 | 131.03 |
| Standard | — | 452.74 | 464.58 |

In separate 32 MiB upload counter runs the two mux settings produced 2024
and 506 WINDOW_UPDATE frames respectively, with 8456 and 8458 DATA frames.
This compares the **combined** effect of a higher ceiling, send ramp and
larger batches, not the benefit of the ramp in isolation. The unchanged
1 MiB configuration did not show a comparable gain. Standard mode was still
faster in this test.

## In-place DATA encoding (23.8.3)

Compare `0372fe9` with the direct TX path using separate Make Release builds
on the same host. Use the `run` function above with default windows, two mux
transports and no added delay. Run each native workload four times per build,
reversing build order between pairs of rounds (AB, BA, BA, AB). The table
reports medians; CPU is summed across both event loops before aggregation.

| Workload | Before | Direct TX | CPU µs/unit before → after |
| --- | ---: | ---: | ---: |
| 1 stream, 512 MiB upload | 274.57 MiB/s | 281.93 MiB/s | 5152 → 5025 |
| 1 stream, 512 MiB download | 292.97 MiB/s | 286.35 MiB/s | 4869 → 4927 |
| 1 stream, 5000 echoes | 12511/s | 12120/s | 53.67 → 54.83 |
| 1000 streams, one uploading 128 MiB | 191.72 MiB/s | 208.47 MiB/s | 8199 → 7628 |

The consistent change is allocation count, not throughput. Native samples
overlap, and the download and echo medians were lower after the change.
Separate `--tool counts` runs measured the following project allocations:

| Workload | Before, both peers | After, both peers | In-place DATA / all DATA after |
| --- | ---: | ---: | ---: |
| 1 stream, 64 MiB upload | 34380 | 17163 | 17163 / 17163 |
| 1 stream, 64 MiB download | 34366 | 17184 | 17184 / 17184 |
| 1 stream, 4000 echoes | 16000 | 8000 | 8000 / 8000 |
| 1000 streams, one uploading 64 MiB | 33586 | 16415 | 16415 / 16415 |

`inplace_frames` counts encoded DATA frames whose payload already starts at
`dst + MUX_HEADER_SIZE`. The sending process allocated no blocks during the
one-way measurements. The receiver still allocated one queue block per DATA
frame in these runs. Short TCP reads can change the number of frames across
runs. This does not imply zero-copy TLS or zero kernel copies.

## Adaptive DATA quantum (23.8.4)

Repeat the 23.8.3 native workloads in the same order (AB, BA, BA, AB), using
`35645ad` as A and the adaptive scheduler as B. Both use in-place DATA and
the default windows. These are fresh loopback medians, not comparisons with
measurements from another session. CPU is summed across both main threads.

| Workload | Fixed 4 KiB | Adaptive | CPU µs/unit before → after |
| --- | ---: | ---: | ---: |
| 1 stream, 512 MiB upload | 306.79 MiB/s | 400.56 MiB/s | 4691 → 3368 |
| 1 stream, 512 MiB download | 304.63 MiB/s | 405.03 MiB/s | 4686 → 3356 |
| 1 stream, 5000 echoes | 13577/s | 13167/s | 51.01 → 52.27 |
| 1000 streams, one uploading 128 MiB | 217.47 MiB/s | 325.75 MiB/s | 7352 → 4648 |

In separate `--tool counts` runs, 64 MiB upload used 17167 → 6109 DATA
frames and download used 17154 → 6118. Each corresponded to one sender TLS
write call. All DATA remained in place. The 4000-echo run still used 4000
DATA frames per side. Echo performance varied and its median fell 3.0%.

For 32 MiB upload, summary tracing minus a zero-MiB run gave 39506 → 24865
calls across both processes for the six selected syscalls. `recvfrom` fell
from 9161 to 3826 and `write` from 10516 to 4670. `sendto` did not fall
(8535 → 8778): RX still drains 4 KiB blocks. The larger quantum does not
remove this receiver cost or batch multiple DATA frames in one TLS write.

With the delayed-loopback settings above (8 MiB stream, 16 MiB aggregate,
15 ms each way, 32 MiB, three alternating rounds), medians changed from
135.58 to 136.89 MiB/s upload and 136.52 to 140.22 MiB/s download. The large
local gains did not carry over to this delayed workload.

## Ready queue and endpoint index (23.8.5)

Fresh Make Release comparison against `770e88a`, using the same default mux
windows and two physical transports. Four rounds per build (AB, BA, BA, AB).
Use `--streams 1000 --amount 128` for bulk, selecting `upload` or `download`
with `--workload`. Only the first pair transfers bulk data. For rotating
64-byte echoes use `--workload echo --amount 5000`. CPU columns are medians
of the two event loops' combined CPU time per MiB or per complete echo.

| 1000 streams | Before | Ready queue | CPU µs/unit before → after |
| --- | ---: | ---: | ---: |
| One uploading | 307.09 MiB/s | 367.96 MiB/s | 4900 → 3599 |
| One downloading | 309.97 MiB/s | 345.87 MiB/s | 4863 → 3823 |
| Rotating echoes | 9092/s | 9841/s | 99.43 → 66.37 |

Single-stream controls (512 MiB or 5000 echoes) showed no corresponding
improvement: upload 367.87 → 360.89 MiB/s, download 386.09 → 382.06 MiB/s,
echo 13304 → 13157/s. The extra links and bucket heads have a memory cost.
Median combined pre-transfer RSS for 1000-stream upload was 21858 → 21988 KiB;
this includes allocator variation, not just endpoint metadata.

Separate `--tool perf --streams 1000 --amount 1024` upload samples placed
33.59% → 0.40% of client cycles and 24.55% → below 0.05% of server cycles
in `mux_endpoint_output`. Server `mux_endpoint_receive` fell from 11.47%
to 0.64%. These are symbol self shares, not elapsed time: inlining and the
unattributed share (16–32%) vary. This workload does not measure fairness
among 1000 simultaneous bulk senders or worst-case hash collisions.

## Batched endpoint writes (23.8.6)

Compare `d4e6cfc` with bounded batches, Make Release on isolated loopback.
Four rounds in AB, BA, BA, AB order, default windows and two physical
transports. CPU is the median combined event-loop time per MiB or echo.

| Workload | Before | Batched | CPU µs/unit before → after |
| --- | ---: | ---: | ---: |
| 1 stream, 512 MiB upload | 378.88 MiB/s | 383.11 MiB/s | 3556 → 3469 |
| 1 stream, 512 MiB download | 372.91 MiB/s | 396.06 MiB/s | 3648 → 3419 |
| 1 stream, 5000 echoes | 12581/s | 12239/s | 54.13 → 54.76 |
| 1000 streams, one uploading 128 MiB | 353.72 MiB/s | 389.06 MiB/s | 3753 → 3458 |

The benefit depends on simultaneous readiness. In the `check_batch` workload
in `tests/mux_flow.py`, releasing aggregate credit for 20 parked writers
produced 20 in-place DATA frames of 257 bytes each. Separate counter snapshots
showed 20 → 2 TLS writes for the same 5140 plaintext bytes. The test also
limits TLS fragments to 517 bytes, splitting the third header after three
bytes, and checks the entire stream and subsequent FINs. This is a synchronized
burst, not the expected reduction for independent requests.

In separate `--tool counts --amount 64` upload runs, the receiver sent
3065 grants in 3065 TLS calls before, and 2998 in 1516 calls after. DATA from
the single sender still used one write per frame. For 4000 sequential echoes
each side made 4014 TLS writes in both versions. No coalescing timer was used;
the echo throughput median fell 2.7%, with overlapping samples.

## Direct RX and block reuse (23.8.7)

Fresh Make Release comparison with `04c949f`, default windows, two physical
transports, four alternating rounds (AB, BA, BA, AB). Native rows report
medians, with CPU summed across both event loops per MiB or complete echo.

| Workload | Before | Direct RX + reuse | CPU µs/unit before → after |
| --- | ---: | ---: | ---: |
| 1 stream, 512 MiB upload | 416.95 MiB/s | 553.92 MiB/s | 3236 → 2645 |
| 1 stream, 512 MiB download | 398.89 MiB/s | 547.39 MiB/s | 3298 → 2611 |
| 1 stream, 5000 echoes | 13202/s | 13167/s | 51.69 → 53.10 |
| 1000 streams, one uploading 128 MiB | 410.35 MiB/s | 579.34 MiB/s | 3219 → 2525 |

Separate `--tool counts` runs after warm-up:

| Workload | Project allocations, both peers | Local socket send calls, both peers |
| --- | ---: | ---: |
| 1 stream, 64 MiB upload | 17247 → 0 | 17247 → 5958 |
| 1 stream, 64 MiB download | 17199 → 0 | 17199 → 6068 |
| 1 stream, 4000 echoes | 8000 → 0 | 8000 → 8000 |
| 1000 streams, one uploading 64 MiB | 17598 → 0 | 17598 → 6011 |

These fast-reader runs bypassed the queue, not the kernel or TLS stack.
For a separate backpressure check, keep two streams on one transport with
16 KiB stream and 32 KiB aggregate credit. Send 8 MiB + 123 bytes four times,
pausing reads for 150 ms each round, checking the sibling and then draining
and comparing every byte. Sender SO_SNDBUF and reader SO_RCVBUF were set to
65536. Server-side allocation deltas were 2196/2197/2199/2189 before and
4/0/0/0 after. Greater backlogs can still allocate beyond four blocks; the
cap applies to retained **free** blocks. `tests/mux_stream.c` independently
checks reuse, the cap, allocation failure rollback and idle release. Reduced
allocation traffic is not an equivalent RSS reduction: pre-transfer combined
RSS for the 1000-stream upload was 22026 → 21978 KiB.
