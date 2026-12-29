#!/bin/sh
# make bench (REL-BENCH-002): prints a Markdown table and writes bench/results/<os>-<arch>-<UTC>.json,
# recording the muzzle version and commit, hardware model, chip and OS, never the host name:
# results are meant to be committed (REL-BENCH-005).
# Needs hyperfine and python3. Comparisons (Docker, Lima, Firecracker) and workloads run when
# available and are reported as skipped otherwise. Every run uses its own XDG dirs inside a
# private temp dir, so the developer's muzzle state is never touched.
set -eu

main() {
    root=$(cd "$(dirname "$0")/.." && pwd)
    muzzle="$root/target/release/muzzle"
    [ -x "$muzzle" ] || { echo "build first: cargo build --release -p muzzle" >&2; exit 1; }
    command -v hyperfine >/dev/null || { echo "make bench needs hyperfine" >&2; exit 1; }
    work=$(mktemp -d "${TMPDIR:-/tmp}/muzzle-bench.XXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    mkdir -p "$work/proj" "$root/bench/results"
    export XDG_CONFIG_HOME="$work/warm/config" XDG_STATE_HOME="$work/warm/state" XDG_CACHE_HOME="$work/warm/cache"
    cd "$work/proj"
    os=$(uname -s | tr '[:upper:]' '[:lower:]')
    out="$root/bench/results/$os-$(uname -m)-$(date -u +%Y%m%dT%H%M%SZ).json"
    version=$("$muzzle" version | sed -n '1s/^muzzle \([^ ]*\).*/\1/p')
    commit=$(git -C "$root" describe --always --dirty --abbrev=12 2>/dev/null || echo unknown)
    if [ "$os" = darwin ]; then
        model=$(sysctl -n hw.model)
        chip=$(sysctl -n machdep.cpu.brand_string)
        os_name="macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion))"
    else
        model=$(cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null || echo unknown)
        chip=$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -n 1)
        [ -n "$chip" ] || chip=$(uname -m)
        os_name="Linux $(uname -r)"
    fi

    # Pre-spawn setup (CLI-PERF-002), from `setup_ns` in each session's `session.end`: 5 warm-up
    # sessions, then 100 measured, warm.
    for _ in 1 2 3 4 5; do "$muzzle" run --non-interactive --quiet -- /usr/bin/true >/dev/null 2>&1; done
    before=$(session_count)
    i=0
    while [ $i -lt 100 ]; do "$muzzle" run --non-interactive --quiet -- /usr/bin/true >/dev/null 2>&1; i=$((i + 1)); done
    setup=$(setup_ms "$before")
    warm_p50=$(quantile "$setup" 0.50)
    warm_p95=$(quantile "$setup" 0.95)
    # Cold: each of 10 runs starts from empty muzzle dirs (no trust files, no profile cache).
    cold_p50=$(cold_setup_p50)

    # End-to-end delta to the agent's exec, and the whole-session delta over /usr/bin/true.
    exec_p50=skipped exec_p95=skipped
    if command -v cc >/dev/null; then
        cc -O2 -o "$work/proj/stamp" "$root/bench/stamp.c"
        set -- $(python3 "$root/bench/exec_delta.py" "$muzzle" "$work/proj/stamp")
        exec_p50=$1 exec_p95=$2
    fi
    base=$(timings /usr/bin/true)
    whole=$(timings "$muzzle run --non-interactive --quiet -- /usr/bin/true")
    whole_p50=$(diff_ms "$whole" "$base" 0.50)

    # Comparisons.
    docker_ms=skipped
    if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
        docker_ms=$(median_ms "docker run --rm alpine true")
    fi
    vm_ms=skipped
    if [ "$(uname -s)" = Darwin ] && command -v limactl >/dev/null; then
        vm_ms=$(median_ms "limactl shell default true")
    elif command -v firecracker >/dev/null && [ -n "${FIRECRACKER_TRUE:-}" ]; then
        vm_ms=$(median_ms "$FIRECRACKER_TRUE")
    fi

    # Per-request latency against a local TLS fixture: tunnel, intercept, and intercept with
    # substitution + scrubbing (bench/latency.py).
    lat_tunnel=$(request_latency tunnel)
    lat_intercept=$(request_latency intercept)
    lat_scrub=$(request_latency intercept_scrub)

    # Idle rss of the muzzle process 5 s after a `sleep 30` agent started.
    "$muzzle" run --non-interactive --quiet -- sleep 30 >/dev/null 2>&1 &
    pid=$!
    sleep 5
    rss_kb=$(ps -o rss= -p "$pid" | tr -d ' ')
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    rss_mb=$(awk -v k="$rss_kb" 'BEGIN { printf "%.1f", k / 1024 }')

    # Idle CPU and RSS of the long-running processes: a session, a detached supervisor with a
    # full history, the dash, `muzzle attach` and the supervisor while attached (bench/idle.py).
    idle_json=$(python3 -I "$root/bench/idle.py" "$muzzle" "$work/proj")
    cd "$work/proj"
    idle_get() { printf '%s' "$idle_json" | python3 -I -c "import json,sys; print(json.load(sys.stdin)['$1'])"; }

    # Real workloads on offline fixtures, with and without muzzle.
    cargo_pct=skipped npm_pct=skipped
    if command -v cargo >/dev/null; then
        cp -R "$root/bench/fixtures/crate" "$work/crate"
        cargo_pct=$(workload rust "$work/crate" "rm -rf target && cargo build --offline -q")
    fi
    if command -v npm >/dev/null && sh "$root/bench/fixtures/npm/make.sh" "$work/npm" >/dev/null 2>&1; then
        npm_pct=$(workload node "$work/npm" "rm -rf node_modules && npm ci --offline -q --no-audit --no-fund")
    fi

    # macOS: process-tracking cost under a fork storm.
    fork_ms=skipped
    if [ "$(uname -s)" = Darwin ]; then
        fork_ms=$(median_ms "$muzzle run --non-interactive --quiet -- sh -c 'i=0; while [ \$i -lt 200 ]; do (true &); i=\$((i+1)); done; wait'")
    fi

    cat >"$out" <<JSON
{"version": "$version", "commit": "$commit", "model": "$model", "chip": "$chip", "os": "$os_name",
 "setup": {"warm": {"p50_ms": $warm_p50, "p95_ms": $warm_p95}, "cold": {"p50_ms": $cold_p50}},
 "exec_delta": {"p50_ms": "$exec_p50", "p95_ms": "$exec_p95"},
 "whole_session_delta_p50_ms": $whole_p50,
 "comparison": {"docker_ms": "$docker_ms", "vm_ms": "$vm_ms"},
 "latency": {$lat_tunnel, $lat_intercept, $lat_scrub},
 "idle_rss_mb": $rss_mb,
 "idle": $idle_json,
 "workload": {"cargo_build_overhead_pct": "$cargo_pct", "npm_ci_overhead_pct": "$npm_pct"},
 "fork_storm_ms": "$fork_ms"}
JSON
    echo "| Benchmark | Result | Bar |"
    echo "|---|---|---|"
    echo "| pre-spawn setup p50 (warm) | ${warm_p50} ms | < 5 ms |"
    echo "| pre-spawn setup p95 (warm) | ${warm_p95} ms | |"
    echo "| pre-spawn setup p50 (cold) | ${cold_p50} ms | |"
    echo "| end-to-end delta to the agent's exec, p50 / p95 | ${exec_p50} / ${exec_p95} ms | published |"
    echo "| whole session over /usr/bin/true, p50 | ${whole_p50} ms | published |"
    echo "| docker run --rm alpine true | ${docker_ms} ms | reported |"
    echo "| VM (Lima / Firecracker) true | ${vm_ms} ms | reported |"
    echo "| added latency (tunnel, intercept, scrub) | {$lat_tunnel, $lat_intercept, $lat_scrub} | p99 < 1 ms |"
    echo "| idle rss | ${rss_mb} MB | < 15 MB |"
    echo "| idle CPU: session / detached / attached supervisor | $(idle_get session_cpu_pct) / $(idle_get detached_cpu_pct) / $(idle_get attached_supervisor_cpu_pct) % | < 1 % each |"
    echo "| idle CPU: dash / muzzle attach | $(idle_get dash_cpu_pct) / $(idle_get attach_cpu_pct) % | < 1 % each |"
    echo "| idle RSS: detached with full history / dash / muzzle attach | $(idle_get detached_rss_mb) / $(idle_get dash_rss_mb) / $(idle_get attach_rss_mb) MB | < 15 / 30 / 15 MB |"
    echo "| cargo build overhead | ${cargo_pct} % | reported |"
    echo "| npm ci overhead | ${npm_pct} % | reported |"
    echo "| fork storm (macOS) | ${fork_ms} ms | reported |"
    echo "written: $out"
}

# hyperfine run times of one command, in seconds, one per line.
timings() {
    hyperfine --warmup 5 --runs 100 -N --export-json "$work/h.json" -- "$1" >/dev/null 2>&1
    hf_times "$work/h.json"
}

# Wall-clock times from a hyperfine export: `times` (hyperfine 1.x) or `measurements` (2.x).
hf_times() {
    python3 - "$1" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))["results"][0]
ts = r.get("times") or [m["time_wall_clock"]["value"] for m in r["measurements"]]
for t in ts:
    print(t)
PY
}

# Number of session logs so far.
session_count() {
    ls "$XDG_STATE_HOME/muzzle/sessions/" 2>/dev/null | grep -c '^[0-9A-Z]*\.jsonl$' || true
}

# setup_ns of every session after the first $1, in ms, one per line (logs sort by ULID = time).
setup_ms() {
    python3 - "$XDG_STATE_HOME/muzzle/sessions" "$1" <<'PY'
import json, os, sys
d, skip = sys.argv[1], int(sys.argv[2])
logs = sorted(f for f in os.listdir(d) if f.endswith(".jsonl") and f != "index.jsonl")[skip:]
for f in logs:
    last = open(os.path.join(d, f)).read().splitlines()[-1]
    s = json.loads(last)["data"].get("setup_ns")
    if s is not None:
        print(int(s) / 1e6)
PY
}

quantile() {
    printf '%s\n' "$1" | python3 -c 'import sys; v = sorted(float(x) for x in sys.stdin if x.strip()); print(f"{v[min(len(v) - 1, int(float(sys.argv[1]) * len(v)))]:.3f}")' "$2"
}

# Cold pre-spawn setup p50: 10 runs, each with fresh muzzle dirs.
cold_setup_p50() {
    all=""
    i=0
    while [ $i -lt 10 ]; do
        d=$(mktemp -d "$work/cold.XXXXXX")
        XDG_CONFIG_HOME=$d/c XDG_STATE_HOME=$d/s XDG_CACHE_HOME=$d/k "$muzzle" run --non-interactive --quiet -- /usr/bin/true >/dev/null 2>&1
        all="$all
$(XDG_STATE_HOME=$d/s setup_ms 0)"
        i=$((i + 1))
    done
    quantile "$all" 0.50
}

# The q-quantile of (a) minus the q-quantile of (b), in ms.
diff_ms() {
    printf '%s\n' "$1" >"$work/a"
    printf '%s\n' "$2" >"$work/b"
    python3 - "$work/a" "$work/b" "$3" <<'PY'
import sys
a = sorted(float(x) for x in open(sys.argv[1]) if x.strip())
b = sorted(float(x) for x in open(sys.argv[2]) if x.strip())
q = float(sys.argv[3])
pick = lambda v: v[min(len(v) - 1, int(q * len(v)))]
print(f"{(pick(a) - pick(b)) * 1000:.3f}")
PY
}

median_ms() {
    hyperfine --warmup 1 --runs 10 -N --export-json "$work/m.json" -- "$1" >/dev/null 2>&1 || { echo skipped; return; }
    hf_times "$work/m.json" | python3 -c 'import statistics,sys; print(f"{statistics.median(float(x) for x in sys.stdin) * 1000:.1f}")'
}

# "<mode>": {"added_p50_ms": …, "added_p99_ms": …}
request_latency() {
    mode=$1
    if [ -f "$root/bench/latency.py" ]; then
        python3 "$root/bench/latency.py" "$mode" "$muzzle" "$work" && return
    fi
    printf '"%s": {"added_p50_ms": null, "added_p99_ms": null}' "$mode"
}

# Overhead in percent of a workload in $2 under muzzle, with the user layer extending preset
# $1 as a real user's would, or "failed" when either run fails.
workload() {
    preset=$1 dir=$2 cmd=$3
    cfg="$work/wl-$preset"
    mkdir -p "$cfg/muzzle"
    printf 'version = 1\nextends = ["%s"]\n' "$preset" >"$cfg/muzzle/config.toml"
    chmod 700 "$cfg" "$cfg/muzzle"
    chmod 600 "$cfg/muzzle/config.toml"
    plain=$(cd "$dir" && median_ms "sh -c '$cmd'")
    boxed=$(cd "$dir" && XDG_CONFIG_HOME=$cfg median_ms "$muzzle run --non-interactive --quiet -- sh -c '$cmd'")
    case "$plain$boxed" in *skipped*) echo failed; return ;; esac
    awk -v p="$plain" -v b="$boxed" 'BEGIN { printf "%.1f", (b - p) / p * 100 }'
}

main "$@"
