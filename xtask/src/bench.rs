//! `make bench-check` (REL-BENCH-003).

use serde_json::Value;

/// The HLD bars.
pub const STARTUP_P50_MS: f64 = 5.0;
pub const ADDED_P99_MS: f64 = 1.0;
pub const IDLE_RSS_MB: f64 = 15.0;
/// Idle is idle (DASH-PERF-012, -013): each long-running process under 1 % of one CPU.
pub const IDLE_CPU_PCT: f64 = 1.0;
/// The dash's RSS bar (DASH-PERF-002, -012).
pub const DASH_RSS_MB: f64 = 30.0;

fn num(v: &Value, path: &[&str]) -> Result<f64, String> {
    let mut cur = v;
    for p in path {
        cur = cur
            .get(p)
            .ok_or_else(|| format!("results lack {}", path.join(".")))?;
    }
    cur.as_f64()
        .ok_or_else(|| format!("{} is not a number", path.join(".")))
}

/// Compare a `bench/results/*.json` run against the bars, each multiplied by `relax`.
/// Returns the misses, one line each.
// @spec REL-BENCH-003
pub fn check(results: &Value, relax: f64) -> Result<Vec<String>, String> {
    let mut misses = vec![];
    let mut bar = |what: &str, got: f64, max: f64, unit: &str| {
        let max = max * relax;
        if got >= max {
            misses.push(format!("{what}: {got:.3} {unit} (bar < {max:.3} {unit})"));
        }
    };
    bar(
        "pre-spawn setup p50",
        num(results, &["setup", "warm", "p50_ms"])?,
        STARTUP_P50_MS,
        "ms",
    );
    let latency = results
        .get("latency")
        .and_then(Value::as_object)
        .ok_or("results lack latency")?;
    if latency.is_empty() {
        return Err("results lack latency".into());
    }
    for (path, l) in latency {
        bar(
            &format!("added p99 latency ({path})"),
            num(l, &["added_p99_ms"])?,
            ADDED_P99_MS,
            "ms",
        );
    }
    bar(
        "idle RSS",
        num(results, &["idle_rss_mb"])?,
        IDLE_RSS_MB,
        "MB",
    );
    for (key, what) in [
        ("session_cpu_pct", "idle CPU of a session"),
        ("detached_cpu_pct", "idle CPU of a detached supervisor"),
        (
            "attached_supervisor_cpu_pct",
            "idle CPU of an attached supervisor",
        ),
        ("dash_cpu_pct", "idle CPU of the dash"),
        ("attach_cpu_pct", "idle CPU of muzzle attach"),
    ] {
        bar(what, num(results, &["idle", key])?, IDLE_CPU_PCT, "%");
    }
    for (key, what, max) in [
        (
            "detached_rss_mb",
            "RSS of a detached supervisor with a full history",
            IDLE_RSS_MB,
        ),
        ("attach_rss_mb", "RSS of muzzle attach", IDLE_RSS_MB),
        ("dash_rss_mb", "RSS of the dash", DASH_RSS_MB),
    ] {
        bar(what, num(results, &["idle", key])?, max, "MB");
    }
    Ok(misses)
}
