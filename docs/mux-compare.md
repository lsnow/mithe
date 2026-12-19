# Cross-build TCP comparison (23.8.8)

At 1000 held streams, the optimized mux build delivered **2.35× the original
upload rate** with one active uploader. It still delivered **28.4% less than
standard TCP** and consumed 35.9% more event-loop CPU per uploaded MiB. Its
advantages were opening tunnels, FD usage and memory, not sustained throughput.
These measurements do not enable mux in the installed program.

## Reproduce

From the repository root with both commits available, use fresh Make builds
and the current driver. This is a manual Linux benchmark, not a default test.
The largest case needs over 10000 FDs per process and enough ephemeral ports.

```bash
set -eu
d=$(mktemp -d)
for rev in 5856711 22e061a; do
    mkdir "$d/$rev"
    git archive "$rev" | tar -x -C "$d/$rev"
    make -sj6 -C "$d/$rev" WITH_WEB=0 OBJDIR=bin bin/trojan bin/test-mux-transport
done
run() {
    name=$1; shift
    unshare -U --map-current-user --keep-caps --net sh -ec \
        'ip link set lo up; exec python3 -B tests/mux_compare.py "$@"' sh \
        "$d/5856711/bin" "$d/22e061a/bin" "$@" > "$d/$name.jsonl"
}
run main --streams 1000 --parallel 8 --controls
run single --streams 1 --mib 256
run medium --streams 100 --parallel 8
run five --streams 5000 --connections 6 --samples 5000 --mib 32 --parallel 8 --rounds 1 --controls
run lag --delay-ms 15 --streams 12 --samples 20 --rounds 3 --mib 2
run wide --delay-ms 15 --streams 12 --samples 20 --rounds 3 --mib 16 \
    --stream-window 1048576 --connection-window 16777216 --adaptive --controls
run churn --churn --samples 500 --controls
for k in 1 2 4; do
    run multi$k --streams 500 --parallel 16 --duplex --connections "$k" --samples 2000 --rounds 3
done
run full --streams 64 --parallel 64 --duplex --controls --rounds 3
```

## Method

103 native runs on isolated loopback, Linux 7.3.5 x86-64, Ryzen 5 5600X,
GCC 16.2.1 `-O2`, OpenSSL 4.1.1. Before = `5856711`, after = `22e061a`,
both using `test-mux-transport`. Standard and preconnect use the latter
revision's `trojan` with zero or two preconnected sockets. No profiler,
CPU pinning or system-wide tuning. Each row starts fresh peers, uses a
verified temporary certificate and warms up before timing. Mux uses two TLS
connections unless specified, 1024 streams per transport, no idle retirement
or keepalive, and 64 KiB / 1 MiB stream / aggregate credit unless specified.

The driver reverses variant order each round. Tables show medians across
four rounds unless indicated. Percentiles are nearest ranks within each run,
then medians, not pooled samples. CPU is the sum of the two event-loop thread
`schedstat` deltas per unit before taking medians; it excludes Python and DNS
workers. Array fields are client then server, except latency triples (P50,
P95, P99). RSS sums both peers after opening and before bulk transfer, not
peak or private memory. FD counts are per peer. All 103 runs checked payloads,
observed expected new handshake counts, returned to warm FD counts on both
peers and reached zero active client sessions. RSS immediately after close
can include allocator retention; there is no trim wait or soak here.

## 1000 held streams

Open time includes sequential SOCKS setup, target connection and first 64-byte
echo. It is not concurrent handshake capacity. Subsequent echoes rotate over
all streams, one outstanding at a time, 4000 samples. Rates in MiB/s use
128 MiB per workload: the first pair alone in each direction, then eight
concurrent uploads of 16 MiB each. The latter includes worker and payload setup.

| Mode | Opens/s | Open P50 µs | Echo P50 / P95 / P99 µs | RSS MiB | FD | Up | Down | 8 up |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| Before | 2227 | 330 | 96 / 199 / 343 | 21.23 | 1009 | 201.05 | 208.41 | 238.51 |
| After | 2508 | 304 | 84 / 185 / 318 | 21.46 | 1009 | 473.44 | 486.96 | 378.85 |
| Standard | 498 | 1839 | 105 / 216 / 350 | 86.09 | 2007 | 661.53 | 710.97 | 611.55 |
| Preconnect | 553 | 1675 | 105 / 222 / 369 | 86.27 | 2009 | 681.09 | 772.71 | 688.60 |

| Mode | CPU µs/open | µs/echo | µs/MiB up | Down | 8 up |
| --- | ---: | ---: | ---: | ---: | ---: |
| Before | 244 | 97.25 | 7894 | 7524 | 6632 |
| After | 192 | 63.61 | 2969 | 2878 | 3917 |
| Standard | 1818 | 74.86 | 2184 | 2067 | 2527 |
| Preconnect | 1801 | 75.98 | 2086 | 2080 | 2234 |

Compared with before, upload/download improved 135.5%/133.7%, while CPU per
MiB fell 62.4%/61.8%. RSS rose 0.23 MiB. Compared with standard, opens were
5.04× faster and RSS 75.1% lower, but download and eight-way upload trailed by
31.5% and 38.1%. Single-uploader ranges across rounds were 179–207 before,
408–495 after and 602–717 standard. Small differences elsewhere need more
samples; these are not confidence intervals.

## Scale, contention and duplex

| Held | Mode | Up MiB/s | Down MiB/s | 8 up MiB/s | Echo P99 µs | RSS MiB | FD |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | Before | 290.95 | 288.57 | — | 256 | 19.91 | 10 |
| 1 | After | 484.35 | 502.44 | — | 249 | 19.98 | 10 |
| 100 | Before | 272.91 | 279.36 | 290.82 | 318 | 20.10 | 109 |
| 100 | After | 501.33 | 496.44 | 368.18 | 342 | 20.12 | 109 |
| 5000 | Before | 165.33 | 158.26 | 148.56 | 440 | 26.86 | 5013 |
| 5000 | After | 444.94 | 394.80 | 359.09 | 340 | 27.89 | 5013 |
| 5000 | Standard | 548.03 | 658.48 | 512.45 | 326 | 351.52 | 10007 |
| 5000 | Preconnect | 553.94 | 670.46 | 597.10 | 365 | 351.66 | 10009 |

At 100 streams opens fell 6.6% (1996 → 1865/s) and echo P99 rose 7.4%.
The 5000 case was **one capacity run** with six TLS connections for mux,
5000 echoes and 32 MiB/workload. It did not saturate 5000 streams at once.
The single-stream case used 256 MiB per direction.

Three rounds below, 128 MiB total per workload. Parallel uploads use distinct
streams. Duplex is a separate test on **one** stream with 64 MiB each way,
reported as aggregate MiB/s. Python workers and startup costs can limit short
parallel transfers, especially at 64 × 2 MiB. More TLS connections did not
produce a consistent duplex improvement.

| Held / uploading | Mode | Parallel up MiB/s | Duplex MiB/s |
| --- | --- | ---: | ---: |
| 500 / 16 | 1 TLS, before → after | 251.94 → 347.92 | 238.32 → 531.44 |
| 500 / 16 | 2 TLS, before → after | 274.23 → 349.59 | 273.75 → 503.21 |
| 500 / 16 | 4 TLS, before → after | 276.26 → 356.27 | 270.09 → 526.38 |
| 64 / 64 | Before | 259.34 | 292.66 |
| 64 / 64 | After | 284.09 | 482.82 |
| 64 / 64 | Standard | 497.93 | 808.34 |
| 64 / 64 | Preconnect | 481.48 | 794.87 |

## Ticket-enabled short connections

Eight warm-ups then 500 sequential open, echo and bidirectional half-close
cycles per round, checking both EOFs. Standard and preconnect each resumed
500/500 handshakes per round; preconnect hit 500/500. Neither mux build
performed a new handshake in the measurement interval.

| Mode | Cycles/s | P50 / P99 µs | CPU µs/cycle |
| --- | ---: | --- | ---: |
| Before | 2284 | 378 / 1219 | 258 |
| After | 2374 | 381 / 986 | 257 |
| Standard | 827 | 1128 / 2431 | 1119 |
| Preconnect | 937 | 967 / 2324 | 1126 |

## Delayed loopback

Three rounds with 12 held streams, 20 echoes and a 15 ms user-space delay
in each direction (echo P50 about 31.5 ms). With default credit, transferring
2 MiB up/down measured 1.16/1.16 before and 1.31/1.32 MiB/s after. Do not
compare those small transfers directly with the **16 MiB** runs below.

| Mode | Stream / aggregate cap | Open P50 ms | Up MiB/s | Down MiB/s |
| --- | --- | ---: | ---: | ---: |
| Before | 1 / 16 MiB | 63.0 | 28.63 | 28.06 |
| After | 1 / 16 MiB | 63.4 | 28.73 | 28.52 |
| After, adaptive | 8 / 16 MiB | 63.3 | 101.12 | 98.37 |
| Standard | — | 82.3 | 294.92 | 330.97 |
| Preconnect | — | 49.8 | 340.36 | 306.30 |

At matching 1 MiB credit the code changes barely moved throughput. Raising
the cap on the new build accounts for the large gain, not the default path.
Preconnect also opened faster here than mux. The delay relay splits TCP
locally: it does not reproduce real SYN timing, congestion, loss, head-of-line
blocking under packet loss or Internet performance. These results do not
establish long-term stability or justify changing defaults.
