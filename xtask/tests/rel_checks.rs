//! REL: spec citation check, binary size budget, bench bars, compatibility report.

use std::path::Path;

use serde_json::json;
use xtask::{bench, compat, size, specs};

fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

// @spec REL-CI-002
#[test]
fn ci_002_fixture() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    write(
        r,
        "docs/specs/x-specs.md",
        "- [x] **XA-001**: a.\n- [x] **XA-002**: b.\n- [ ] **XA-003**: c.\n- [D] **XA-004**: d.\n",
    );
    write(
        r,
        "crates/c/src/lib.rs",
        "// @spec XA-001, XA-002\nfn a() {}\n// @spec XA-009\nfn b() {}\n",
    );
    write(
        r,
        "crates/c/tests/t.rs",
        "// @spec XA-001\n#[test]\nfn t() {}\n",
    );
    let mut got = specs::check(r);
    got.sort_by_key(|p| format!("{p:?}"));
    assert_eq!(
        got,
        [
            specs::Problem::UnknownId("crates/c/src/lib.rs".into(), 3, "XA-009".into()),
            specs::Problem::Untested("XA-002".into())
        ],
        "code citations don't count as tests"
    );
}

// @spec REL-CI-002
#[test]
fn ci_002_this_repo() {
    let got = specs::check(repo());
    assert!(got.is_empty(), "{got:#?}");
}

// @spec REL-BLD-004
#[test]
fn bld_004_size() {
    assert!(size::check(size::Kind::Linux, "muzzle", 12 * 1024 * 1024).is_ok());
    let e = size::check(size::Kind::Linux, "muzzle-x86_64", 12 * 1024 * 1024 + 1).unwrap_err();
    assert!(e.contains("muzzle-x86_64") && e.contains("12"), "{e}");
    assert!(size::check(size::Kind::Universal2, "muzzle", 24 * 1024 * 1024).is_ok());
    assert!(size::check(size::Kind::Universal2, "muzzle", 24 * 1024 * 1024 + 1).is_err());
    assert!(
        xtask::run(&[
            "size-check".into(),
            "--linux".into(),
            file_of(13 << 20).to_str().unwrap().into()
        ]) != 0
    );
}

fn file_of(n: u64) -> std::path::PathBuf {
    let d = tempfile::tempdir().unwrap().keep();
    let p = d.join("muzzle");
    std::fs::File::create(&p).unwrap().set_len(n).unwrap();
    p
}

fn results(startup: f64, p99: f64, rss: f64) -> serde_json::Value {
    json!({
        "host": "ref", "setup": {"warm": {"p50_ms": startup, "p95_ms": startup * 2.0}},
        "latency": {"intercept_scrub": {"added_p50_ms": p99 / 2.0, "added_p99_ms": p99}, "tunnel": {"added_p50_ms": 0.01, "added_p99_ms": 0.02}},
        "idle_rss_mb": rss,
        "idle": idle(0.2, 8.0)
    })
}

fn idle(cpu: f64, rss: f64) -> serde_json::Value {
    json!({
        "session_cpu_pct": cpu, "session_rss_mb": rss, "detached_cpu_pct": cpu,
        "detached_rss_mb": rss, "dash_cpu_pct": cpu, "dash_rss_mb": rss * 2.0,
        "attach_cpu_pct": cpu, "attach_rss_mb": rss, "attached_supervisor_cpu_pct": cpu
    })
}

// @spec REL-BENCH-003, DASH-PERF-012, DASH-PERF-013
#[test]
fn bench_003_idle_cpu_and_rss_bars() {
    let with = |i: serde_json::Value| {
        let mut r = results(0.8, 0.5, 9.0);
        r["idle"] = i;
        bench::check(&r, 1.0).unwrap()
    };
    assert_eq!(with(idle(0.99, 14.9)), Vec::<String>::new());
    // Every process's CPU bar is 1 %: at 1.0 all five miss.
    let m = with(idle(1.0, 8.0));
    assert_eq!(m.len(), 5, "{m:?}");
    assert!(
        m.iter()
            .any(|l| l == "idle CPU of the dash: 1.000 % (bar < 1.000 %)"),
        "{m:?}"
    );
    // RSS: 15 MB for the detached supervisor and muzzle attach, 30 MB for the dash (2 × 15 here).
    let m = with(idle(0.2, 15.0));
    assert_eq!(
        m,
        vec![
            "RSS of a detached supervisor with a full history: 15.000 MB (bar < 15.000 MB)"
                .to_string(),
            "RSS of muzzle attach: 15.000 MB (bar < 15.000 MB)".to_string(),
            "RSS of the dash: 30.000 MB (bar < 30.000 MB)".to_string(),
        ]
    );
    // Relaxed 3× (CI), and a missing measurement is an error, not a pass.
    let mut r = results(0.8, 0.5, 9.0);
    r["idle"] = idle(2.9, 8.0);
    assert!(bench::check(&r, 3.0).unwrap().is_empty());
    r["idle"].as_object_mut().unwrap().remove("dash_cpu_pct");
    assert_eq!(
        bench::check(&r, 1.0),
        Err("results lack idle.dash_cpu_pct".to_string())
    );
}

// @spec REL-BENCH-003
#[test]
fn bench_003_bars() {
    assert_eq!(
        bench::check(&results(0.8, 0.5, 9.0), 1.0).unwrap(),
        Vec::<String>::new()
    );
    // The startup bar is 5 ms: 4.9 passes, 5.2 misses.
    assert_eq!(
        bench::check(&results(4.9, 0.5, 9.0), 1.0).unwrap(),
        Vec::<String>::new()
    );
    let m = bench::check(&results(5.2, 1.2, 16.0), 1.0).unwrap();
    assert_eq!(m.len(), 3, "{m:?}");
    assert!(
        bench::check(&results(5.2, 1.2, 16.0), 3.0)
            .unwrap()
            .is_empty(),
        "relaxed 3×"
    );
    assert!(
        bench::check(&json!({"host": "x"}), 1.0).is_err(),
        "missing results are an error, not a pass"
    );
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("r.json");
    std::fs::write(&f, results(5.2, 0.5, 9.0).to_string()).unwrap();
    assert_ne!(
        xtask::run(&["bench-check".into(), f.to_str().unwrap().into()]),
        0
    );
    assert_eq!(
        xtask::run(&[
            "bench-check".into(),
            f.to_str().unwrap().into(),
            "--relax".into(),
            "3".into()
        ]),
        0
    );
}

// @spec REL-COMPAT-002
#[test]
fn compat_002_report() {
    let d = tempfile::tempdir().unwrap();
    write(
        d.path(),
        "macos-15.json",
        r#"{"os":"macos-15","scenarios":[{"name":"git clone https","result":"pass"},{"name":"gate:cursor-agent","result":"fail","note":"x"}]}"#,
    );
    write(
        d.path(),
        "ubuntu-24.04.json",
        r#"{"os":"ubuntu-24.04","scenarios":[{"name":"git clone https","result":"pass"}]}"#,
    );
    let md = compat::report(d.path()).unwrap();
    assert!(
        md.contains("generated") && md.contains("do not edit"),
        "{md}"
    );
    for want in [
        "macos-15",
        "ubuntu-24.04",
        "git clone https",
        "gate:cursor-agent",
        "pass",
        "fail",
    ] {
        assert!(md.contains(want), "{want}:\n{md}");
    }
    assert_eq!(compat::report(d.path()).unwrap(), md, "deterministic");
}

// @spec REL-COMPAT-005
#[test]
fn compat_005_redact() {
    let secrets = vec!["ghs_abc123".to_string(), String::new()];
    assert_eq!(
        compat::redact("token ghs_abc123 and ghs_abc123x", &secrets),
        "token *** and ***x"
    );
    assert_eq!(compat::redact("nothing here", &secrets), "nothing here");
    assert_eq!(compat::redact("x", &[]), "x");
    assert_eq!(compat::SECRET_VARS, ["GITHUB_TOKEN", "GH_TOKEN"]);
}

// @spec REL-COMPAT-010
#[test]
fn compat_010_seed_ca() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let from = d.path().join("trusted");
    write(&from, "ca.key", "KEY");
    write(&from, "ca.crt", "CRT");
    write(&from, "ca.der", "DER");
    let state = d.path().join("scenario/state");
    compat::seed_ca(&from, &state).unwrap();
    let ca = state.join("muzzle/ca");
    for (f, body) in [("ca.key", "KEY"), ("ca.crt", "CRT"), ("ca.der", "DER")] {
        assert_eq!(std::fs::read_to_string(ca.join(f)).unwrap(), body, "{f}");
    }
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&ca.join("ca.key")), 0o600);
    assert_eq!(mode(&ca), 0o700);
    // Without a key there is nothing to share: an error, not a scenario with a fresh CA.
    let empty = d.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    assert!(compat::seed_ca(&empty, &d.path().join("other/state")).is_err());
    assert_eq!(compat::SHARED_CA_VAR, "MUZZLE_COMPAT_CA");
}
