# Benchmarks

`make bench` measures every bar in the HLD's non-functional table and writes a JSON result to
`bench/results/`; `make bench-check` compares the newest result with the bars (REL-BENCH-002,
REL-BENCH-003). The numbers published in the README come from the two reference machines below
(REL-BENCH-001). CI runs the same suite on shared runners with the bars relaxed three times
(`make bench-check RELAX=3`, REL-BENCH-004); only reference-hardware results are published.

## Reference hardware

| | Apple Silicon (macOS) | x86_64 (Linux) |
|---|---|---|
| Model | `Mac16,13` (MacBook Air, Apple M4) | TBD |
| CPU | Apple M4, 10 cores | TBD (x86_64) |
| Memory | 24 GB | TBD |
| OS build | macOS 15.6 (24G84), Darwin 24.6.0 | Ubuntu 24.04, kernel 6.8 or newer, exact `uname -r` |
| Power | on AC, Low Power Mode off | on AC, `performance` governor |

The x86_64 Linux machine is still to be chosen (REL-BENCH-001). Until then Linux figures come from
the arm64 Lima VMs used for development and are labelled as such; they never stand in for a
reference number. Record the exact OS build with each published result.

## What is measured

| Measurement | How | Bar |
|---|---|---|
| Pre-spawn setup, warm | `setup_ns` from each session's `session.end`: muzzle's own work from entering `run` orchestration (after argument parsing and the password-database lookup) to just before the agent is spawned; p50 and p95 of 100 sessions | p50 < 1.5 ms |
| Pre-spawn setup, cold | the same, each run with fresh state and cache dirs (CA, trust files and profile cache built) | reported |
| End-to-end delta to `exec` | a tiny agent (`bench/stamp.c`) prints the wall clock as it starts; launch-to-stamp through `muzzle run` minus the same launched directly; p50 and p95 | published |
| Whole session | hyperfine, `muzzle run -- /usr/bin/true` minus `/usr/bin/true` | published |
| Comparison | `docker run --rm alpine true`; `limactl shell` (macOS) or Firecracker (Linux) | reported |
| Added request latency | tunnel, intercept, intercept with substitution and scrubbing | p99 < 1 ms |
| Idle rss | muzzle's rss 5 s into a `sleep 30` agent | < 15 MB |
| Workloads | `cargo build` and `npm ci` on offline fixtures, with and without muzzle | reported |
| Fork storm (macOS) | 200 short-lived children | reported |

### Why the end-to-end number is larger

The bar covers the part of start-up muzzle controls. The end-to-end delta also counts costs any
wrapper pays or that the design requires, measured on the Apple Silicon machine above:

| Part | Time |
|---|---|
| Loading the muzzle binary, over a trivial C program | about 1.0 ms, 0.5 ms of it Security.framework + CoreFoundation (upstream TLS verification, Keychain) |
| Home directory from the password database (`getpwuid`; `$HOME` is agent-influenced, so it isn't trusted) | 0.75–1.0 ms on macOS |
| Pre-spawn setup (the bar) | about 1.2 ms |
| Forking the agent and its sandboxed `exec`: a second process launch | about 1.5 ms |

At session end the audit seal makes the log durable (`F_FULLFSYNC`, about 5 ms on macOS), and on
Linux closing the guard's inotify instance waits for an SRCU grace period (about 16 ms on 5.15,
much less on 6.8). Both happen after the agent has exited.

## Results

macOS: v0.1.1 (commit `1aae99bc46c2`) on the Apple Silicon machine above, 2026-12-17, the full
`make bench` run in [`bench/results/published/macos-arm64.json`](../bench/results/published/macos-arm64.json),
which passed `make bench-check` at full bars; the README's table is that file. Linux: 0.1.0-era
thin-LTO release builds in the arm64 Lima development VMs, 2026-12-12; these are **not** reference
numbers.

| | macOS 15.6, M4 | Linux 6.8 (arm64 VM) | Linux 5.15 (arm64 VM) |
|---|---|---|---|
| Pre-spawn setup p50 / p95, warm (bar < 5 ms) | 1.45 / 1.74 ms | 0.89 ms p50 | 1.74 ms p50 |
| Pre-spawn setup p50, cold | 156 ms | | |
| End-to-end delta to the agent's `exec`, p50 / p95 | 5.32 / 6.76 ms | 1.84 / 2.50 ms | 2.87 / 7.56 ms |
| Whole session over `/usr/bin/true`, p50 | 12.4 ms | | |
| Added latency per request, p50 / p99: tunnel (bar p99 < 1 ms) | 0.014 / 0.000 ms | 0.050 / 0.037 ms | 0.033 / 0.046 ms |
| … intercept | 0.017 / 0.019 ms | 0.039 / 0.043 ms | 0.038 / 0.100 ms |
| … intercept with credential substitution and scrubbing | 0.126 / 0.144 ms | 0.142 / 0.153 ms | 0.144 / 0.227 ms |
| Idle rss of the muzzle process (bar < 15 MB) | 6.5 MB | | |

On Linux 5.15 the largest single step is the sessions-directory `fsync` when the log is created
(AUD-WR-006), about 0.57 ms on ext4 there; 5.15 is outside the reference (kernel ≥ 6.8). The cold
figure is dominated by creating the session CA and the trust files, once per machine. Latency is
the in-process harness `bench/latency.py` describes (10 000 keep-alive requests per mode); a p99
of 0.000 means the proxied p99 fell within the direct run's noise. Each exec-delta figure is a
difference of quantiles (through muzzle's p95 minus the direct launch's p95), so a noisy direct
run can put the p95 delta under the p50 delta. Workloads, macOS: `cargo build` +1.9 %, `npm ci`
+26.5 % (the npm figure varies run to run: 13.6–26.5 % across today's runs). The Docker and VM comparisons were skipped (no Docker or default Lima instance).

## Optimization log

### Dash registration (2026-12-25, Apple Silicon machine above, macOS 15.6, `bench` profile)

Measured on a loaded machine (load average 5.6, 53 days up): v0.1.1 measured 3.93 ms warm
pre-spawn there against its published 1.45 ms, so these figures compare builds within one
sitting only; the published bar waits on a re-run on a quiet machine. Method: warm pre-spawn
setup (`setup_ns`), each build 5 warm-up + 50 measured sessions per round, builds interleaved in
shuffled order, median of the round medians. Noise floor (A/A, the same build twice, 6 rounds):
0.2 % between medians, ±4 % between rounds. Acceptance threshold: keep a change only if it saves
at least 2 % (superseded the same day: the user takes ~5 ms as fast enough and prefers simpler code
to sub-millisecond gains).

| Change | Rounds | Before | After | Result |
|---|---|---|---|---|
| Look up the macOS fallback run dir (`confstr` + canonicalize) only when `<state>/run` is too long | 8 | 3.878 ms | 3.902 ms | rejected (no gain; reverted) |
| Bind the socket and write the facts on a thread beside the sandbox setup, joined before `sandbox.applied` (DASH-REG-001 unchanged) | 8 | 3.826 ms | 3.383 ms | measured −11.6 %, then reverted: the user set ~5 ms as fast enough (2026-12-25), so a 0.44 ms gain doesn't pay for a registration thread |

Per-step profile before the change, median of 35 sessions: registration 507 µs, the run dirs'
`deny_connect` entries 20 µs, starting the control socket's thread 38 µs. File creation is the
cost on this machine (one `open(O_CREAT)` 117 µs, `chmod` 71 µs). The dash costs about 0.75 ms of pre-spawn setup against the build before it
(3.25 → 3.96 ms in the same sitting).
The registry's own `register` measures 203–226 µs here; DASH-REG-007, its 100 µs budget, was
dropped with the HLD bar's move from 1.5 ms to 5 ms.
