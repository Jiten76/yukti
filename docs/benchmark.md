# Ingest throughput

Measured 2026-12-20 with `benchmarks/bench_ingest.py` against Yukti 0.6.4. The result
files record development commit `490cfae`, which is not in the public history (public
releases are clean snapshots). The script published here is byte-identical to the one
that ran: sha256 `50e07aacaf5cd76966c4818d032ebc46a7a91666d5c059407cb32a8cd4216062`,
checked by `tests/test_bench_ingest.py`. Each figure is the median of five runs, each on a fresh server, after an
untimed warm-up. Each run sends 20,000 authenticated spans in OTLP exports of 100.

| Configuration | Median | Export p50 | Result file |
| --- | --- | --- | --- |
| In-memory evidence, one client connection | 6,338 spans/s | 15 ms | `benchmarks/results/2026-12-20-apple-m2-memory.json` |
| Durable chain file, one client connection | 2,948 spans/s | 33 ms | `benchmarks/results/2026-12-20-apple-m2-chain.json` |
| Durable chain file, four client connections | 2,791 spans/s | 141 ms | `benchmarks/results/2026-12-20-apple-m2-chain-c4.json` |

Machine: Apple M2, 8 cores, macOS (Darwin 23.1.0), Python 3.13.5. Per-run figures,
tail latency, and the full environment are in each result file.

## What is measured

One Yukti server process: the real `create_app`, one uvicorn worker, on 127.0.0.1,
with the background simulator and access log off. Every span carries a registered
ingest token, so it is authenticated, bound to an operator envelope, judged by the
full pipeline, and recorded. The figure is spans judged per second of wall time,
including HTTP and server-side JSON parsing.

The workload repeats ten spans: seven in-envelope queries (ALLOW), one aggregate
report to the permitted sink (ALLOW), one query to a target outside the envelope
(GATE), and one egress to an unlisted host (DENY). A run records no figure unless
every measured span comes back judged with that expected decision.

## What it shows

- Writing every decision to the durable chain file costs a little over half the
  in-memory throughput on this machine.
- Four client connections did not raise throughput against one worker: judging is
  CPU-bound in one process, so parallel clients only queue, and export latency rises.
- One durable run (run 4) was slower than the other four, with a 121 ms p99. It is
  kept in the result file and in the median.
- The same machine varies over a day. Repeat in-memory runs later the same day, with
  0.6.4 and 0.6.5 alternated, came in 5 to 8 percent below the table for both versions,
  with no difference between them. Read the figures as approximate to that degree.

## What it does not show

Multiple workers or hosts, TLS, a real network, regional evidence, WebSocket
listeners, or any other workload. These figures belong to the machine and
configuration above and are not a general capacity claim. Earlier changelog figures
(about 4,400 to 7,683 events per second) were one-off measurements and stay
withdrawn; this benchmark is not a re-statement of them.

## Reproduce

```bash
python benchmarks/bench_ingest.py --evidence memory
python benchmarks/bench_ingest.py --evidence chain
python benchmarks/bench_ingest.py --evidence chain --concurrency 4
```

Add `--out <file>` to write a result file. `tests/test_bench_ingest.py` runs a small
version in CI, checks that a wrong verdict records no figure, checks every committed
result for consistency, and fails if this page quotes a figure that no committed
result file holds.
