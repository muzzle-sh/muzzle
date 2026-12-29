//! REL: build configuration, CI and release workflows, installers' packaging, repository
//! deliverables, versioning and no-network.
//!
//! Workflow requirements are checked by reading the workflow files: the workflows are the
//! implementation, and their runs on GitHub are the behavior.

use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn has_all(rel: &str, text: &str, wants: &[&str]) {
    for w in wants {
        assert!(text.contains(w), "{rel} lacks {w:?}");
    }
}

fn ci() -> String {
    read(".github/workflows/ci.yml")
}
fn nightly() -> String {
    read(".github/workflows/nightly.yml")
}
fn release() -> String {
    read(".github/workflows/release.yml")
}

// ------------------------------------------------------------------------------------ build

// @spec REL-BLD-001
#[test]
fn bld_001_linux_static() {
    has_all(
        "release.yml",
        &release(),
        &[
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "+crt-static",
        ],
    );
    assert!(
        release().contains("static-pie linked") || release().contains("statically linked"),
        "release.yml checks the binary is static"
    );
}

// @spec REL-BLD-002
#[test]
fn bld_002_universal2() {
    has_all(
        "release.yml",
        &release(),
        &[
            "aarch64-apple-darwin",
            "x86_64-apple-darwin",
            "lipo -create",
            "MACOSX_DEPLOYMENT_TARGET: \"13.0\"",
            "otool -L",
        ],
    );
}

// @spec REL-BLD-003
#[test]
fn bld_003_profile() {
    let t: toml::Table = read("Cargo.toml").parse().unwrap();
    let p = &t["profile"]["release"];
    assert_eq!(p["lto"].as_str(), Some("fat"));
    assert_eq!(p["codegen-units"].as_integer(), Some(1));
    assert_eq!(p["opt-level"].as_integer(), Some(3));
    assert!(
        p.get("panic").is_none_or(|v| v.as_str() == Some("unwind")),
        "panics unwind (PROC-PTY-006)"
    );
    assert_eq!(p["split-debuginfo"].as_str(), Some("packed"));
    assert_eq!(p["strip"].as_str(), Some("symbols"));
    has_all(
        "release.yml",
        &release(),
        &[
            "--locked",
            "SOURCE_DATE_EPOCH",
            "git log -1 --format=%ct",
            "--remap-path-prefix",
            ".dSYM",
            ".debug",
        ],
    );
    assert!(repo().join("rust-toolchain.toml").exists());
}

// @spec REL-BLD-004
#[test]
fn bld_004_size_in_ci() {
    has_all("ci.yml", &ci(), &["cargo xtask size-check"]);
    has_all("release.yml", &release(), &["cargo xtask size-check"]);
}

// ------------------------------------------------------------------------------ dependencies

// @spec REL-DEP-001
#[test]
fn dep_001_deny() {
    let t: toml::Table = read("deny.toml").parse().unwrap();
    let allow: Vec<&str> = t["licenses"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let mut want = [
        "Apache-2.0",
        "MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "Zlib",
        "Unicode-3.0",
        "MPL-2.0",
    ];
    let mut got = allow.clone();
    want.sort();
    got.sort();
    assert_eq!(got, want);
    assert_eq!(t["sources"]["unknown-registry"].as_str(), Some("deny"));
    has_all("ci.yml", &ci(), &["cargo deny check"]);
}

// @spec REL-DEP-002
#[test]
fn dep_002_third_party_licenses() {
    assert!(repo().join("about.toml").exists() && repo().join("about.hbs").exists());
    has_all(
        "release.yml",
        &release(),
        &["cargo about generate", "THIRD_PARTY_LICENSES.html"],
    );
    has_all(
        "muzzle.rb",
        &read("packaging/homebrew/muzzle.rb"),
        &["THIRD_PARTY_LICENSES.html"],
    );
}

// @spec REL-DEP-003
#[test]
fn dep_003_build_scripts_offline() {
    for e in walk(&repo().join("crates"))
        .into_iter()
        .chain(walk(&repo().join("xtask")))
    {
        if e.file_name().is_some_and(|n| n == "build.rs") {
            let s = std::fs::read_to_string(&e).unwrap();
            for banned in [
                "TcpStream",
                "reqwest",
                "ureq",
                "curl",
                "http://",
                "https://",
                "Command::new(\"git\")",
            ] {
                assert!(!s.contains(banned), "{}: {banned}", e.display());
            }
        }
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

// --------------------------------------------------------------------------------- signing

// @spec REL-SIGN-001
#[test]
fn sign_001_macos() {
    let r = release();
    has_all(
        "release.yml",
        &r,
        &[
            "Developer ID Application",
            "--options runtime",
            "notarytool submit",
            "--wait",
            "stapler staple",
            "codesign --verify --strict",
            "spctl --assess --type open --context context:primary-signature",
            // The signed Team ID is the one install.sh pins for its macOS fallback.
            "MUZZLE_TEAM_ID=",
        ],
    );
    // Tag builds say so in `muzzle version` (CLI-CMD-005), on Linux through cross as well.
    has_all(
        "release.yml",
        &r,
        &[
            "RELEASE_SIGNED: ${{ github.event_name == 'push' && '1' || '' }}",
            "CROSS_BUILD_ENV_PASSTHROUGH: RELEASE_SIGNED",
        ],
    );
    assert!(
        !r.contains("--type execute"),
        "--type execute rejects every command-line binary"
    );
    // An individual enrollment's certificate carries the maintainer's name: find it, don't
    // name it, and check the Team ID.
    assert!(
        !r.contains("Developer ID Application: muzzle-sh"),
        "no hard-coded identity"
    );
    has_all(
        "release.yml",
        &r,
        &[
            "security find-identity -v -p codesigning",
            "TeamIdentifier=$APPLE_TEAM_ID",
        ],
    );
    let codesign = r.find("codesign --sign").expect("signs");
    let publish = r.find("gh release create").expect("publishes");
    assert!(codesign < publish, "signing precedes publishing");
}

// @spec REL-SIGN-002
#[test]
fn sign_002_minisign() {
    has_all(
        "release.yml",
        &release(),
        &[
            "SHA256SUMS",
            "SHA256SUMS.minisig",
            "minisign -S",
            ".minisig",
        ],
    );
}

// @spec REL-SIGN-003
#[test]
fn sign_003_attestation() {
    has_all(
        "release.yml",
        &release(),
        &[
            "actions/attest-build-provenance",
            "attestations: write",
            "id-token: write",
        ],
    );
}

// @spec REL-SIGN-004
#[test]
fn sign_004_tags_main_approval() {
    let r = release();
    has_all(
        "release.yml",
        &r,
        &[
            "tags:",
            "\"v*\"",
            "environment: ${{ github.event_name == 'push' && 'release' || '' }}",
        ],
    );
    assert!(
        r.contains("merge-base --is-ancestor") && r.contains("origin/main"),
        "tag must be on main"
    );
    assert!(!r.contains("pull_request"), "no PR trigger");
}

// @spec REL-SIGN-005
#[test]
fn sign_005_public_key_published() {
    let key = public_key_from_install_sh();
    assert!(read("README.md").contains(&key), "README");
    assert!(read("SECURITY.md").contains(&key), "SECURITY.md");
}

fn public_key_from_install_sh() -> String {
    let s = read("install.sh");
    let line = s
        .lines()
        .find(|l| l.trim_start().starts_with("MUZZLE_PUBKEY="))
        .expect("MUZZLE_PUBKEY= in install.sh");
    let key = line
        .split('=')
        .nth(1)
        .unwrap()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_string();
    assert!(
        key.starts_with("RW") && key.len() == 56,
        "a minisign public key: {key}"
    );
    // An Ed25519 key ("Ed" tag), which every minisign release and install.sh's OpenSSL fallback
    // can verify; minisign 2's default SLH-DSA keys ("SL", `U0…`) are not.
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&key)
        .expect("base64 public key");
    assert!(
        raw.len() == 42 && &raw[..2] == b"Ed",
        "an Ed25519 minisign key: {key}"
    );
    key
}

// @spec REL-SIGN-006
#[test]
fn sign_006_adhoc() {
    has_all("ci.yml", &ci(), &["codesign --sign - "]);
    let c = ci();
    for secret in ["APPLE_", "MINISIGN_", "NOTARY"] {
        assert!(
            !c.contains(secret),
            "ci.yml needs no release secret {secret}"
        );
    }
}

// ------------------------------------------------------------------------------- installers

// @spec REL-INST-001
#[test]
fn inst_001_homebrew() {
    let f = read("packaging/homebrew/muzzle.rb");
    has_all(
        "muzzle.rb",
        &f,
        &[
            "class Muzzle < Formula",
            "releases/download",
            "sha256",
            "bin.install \"muzzle\"",
            "LICENSE",
            "NOTICE",
        ],
    );
    assert!(
        !f.contains("cargo") && !f.contains("depends_on \"rust\""),
        "installs the signed binary, not a source build"
    );
    // The tap token must reach `git push`, not only `gh` (v0.1.0's tap push failed without it).
    has_all(
        "release.yml",
        &release(),
        &["muzzle-sh/homebrew-tap", "gh auth setup-git"],
    );
}

// @spec REL-INST-008
#[test]
fn inst_008_install_sh_is_a_release_asset() {
    let w = read(".github/workflows/release.yml");
    let cp = w
        .find("cp install.sh out/")
        .expect("release.yml copies install.sh into out/");
    let sums = w.find("sha256sum * > SHA256SUMS").expect("SHA256SUMS");
    assert!(cp < sums, "install.sh is listed in SHA256SUMS");
    let url = "https://github.com/muzzle-sh/muzzle/releases/latest/download/install.sh";
    for f in ["README.md", "install.sh", "docs/llds/release.md"] {
        assert!(read(f).contains(url), "{f} uses the release-asset URL");
    }
}

// @spec REL-INST-002
#[test]
fn inst_002_cargo_install() {
    let t: toml::Table = read("crates/muzzle/Cargo.toml").parse().unwrap();
    assert_eq!(t["bin"][0]["name"].as_str(), Some("muzzle"));
    // Nothing goes to crates.io in v1: every workspace member is publish = false.
    let ws: toml::Table = read("Cargo.toml").parse().unwrap();
    for m in ws["workspace"]["members"].as_array().unwrap() {
        let m = m.as_str().unwrap();
        let c: toml::Table = read(&format!("{m}/Cargo.toml")).parse().unwrap();
        assert_eq!(
            c["package"].get("publish").and_then(|p| p.as_bool()),
            Some(false),
            "{m} must be publish = false"
        );
    }
    let cmd = "cargo install --locked --git https://github.com/muzzle-sh/muzzle muzzle";
    assert!(read("docs/llds/release.md").contains(cmd));
    assert!(
        read("README.md").contains(cmd),
        "README documents the source install"
    );
    // The declared MSRV is the pinned toolchain (REL LLD, Build Targets).
    let tc: toml::Table = read("rust-toolchain.toml").parse().unwrap();
    let pinned = tc["toolchain"]["channel"].as_str().unwrap();
    let rv = ws["workspace"]["package"]["rust-version"].as_str().unwrap();
    assert!(
        pinned.starts_with(rv),
        "rust-version {rv} vs toolchain {pinned}"
    );
}

// ---------------------------------------------------------------------------------------- CI

// @spec REL-CI-001
#[test]
fn ci_001_pr_checks() {
    let c = ci();
    has_all(
        "ci.yml",
        &c,
        &[
            "pull_request",
            "cargo fmt --all --check",
            "cargo clippy --workspace --all-targets -- -D warnings",
            "cargo test --workspace",
            "cargo deny check",
            "cargo xtask size-check",
        ],
    );
}

// @spec REL-CI-002
#[test]
fn ci_002_in_ci() {
    has_all("ci.yml", &ci(), &["cargo xtask spec-check"]);
}

// @spec REL-CI-003
#[test]
fn ci_003_kernel_matrix() {
    let c = ci();
    has_all(
        "ci.yml",
        &c,
        &[
            "virtme-ng",
            "\"5.13\"",
            "\"5.15\"",
            "\"5.19\"",
            "\"6.1\"",
            "\"6.2\"",
            "\"6.7\"",
            "\"6.10\"",
            "\"6.12\"",
            "stable",
            "latest_stable",
            "no-landlock",
            "lsm=",
        ],
    );
    assert!(!c.contains("--kconfig-disable"), "not a vng --run option");
}

// @spec REL-CI-004
#[test]
fn ci_004_os_matrices() {
    has_all(
        "nightly.yml",
        &nightly(),
        &[
            "schedule:",
            "ubuntu:22.04",
            "ubuntu:24.04",
            "debian:12",
            "rockylinux:9",
            "fedora:latest",
            "archlinux:latest",
            "useradd -m tester",
            "su - tester -c",
        ],
    );
    // No test step runs as the container's root.
    assert!(
        !nightly().contains("- run: . \"$HOME/.cargo/env\" && cargo test"),
        "the distro suite runs as root"
    );
    has_all(
        "ci.yml",
        &ci(),
        &["macos-15-intel", "\"macos-15\"", "\"macos-26\""],
    );
}

// @spec REL-CI-010
#[test]
fn ci_010_arm64_macos_runners_behind_the_switch() {
    // An arm64 macOS runner is named only on a line gated by the MACOS_ARM64 repository variable,
    // and that line also names the x86_64 runner the job falls back to.
    for (name, text) in [
        ("ci.yml", ci()),
        ("nightly.yml", nightly()),
        ("release.yml", release()),
    ] {
        for (i, line) in text.lines().enumerate() {
            let code = line.split(" #").next().unwrap_or("");
            if code.trim_start().starts_with('#') {
                continue;
            }
            let arm = code.replace("macos-15-intel", "").contains("macos-15")
                || code.contains("macos-26");
            if arm {
                // The Nix job falls back to Linux only: Nix ships no x86_64-darwin installer.
                let fallback =
                    code.contains("macos-15-intel") || code.contains("|| '[\"ubuntu-24.04\"]'");
                assert!(
                    code.contains("vars.MACOS_ARM64 == 'true'") && fallback,
                    "{name}:{}: arm64 macOS runner without the MACOS_ARM64 switch and an x86_64 fallback: {line}",
                    i + 1
                );
            }
        }
    }
    // The release still builds both slices of the universal binary wherever it runs.
    let r = release();
    has_all(
        "release.yml",
        &r,
        &["aarch64-apple-darwin x86_64-apple-darwin", "lipo -create"],
    );
}

// @spec REL-CI-005
#[test]
fn ci_005_post_release_smoke() {
    let r = release();
    has_all(
        "release.yml",
        &r,
        &[
            "install.sh",
            "muzzle doctor",
            "muzzle run --non-interactive --",
            "macos-26",
            "ubuntu-24.04",
        ],
    );
    let publish = r.find("gh release create").unwrap();
    let smoke = r.find("muzzle doctor").unwrap();
    assert!(smoke > publish, "smoke test runs after publishing");
}

// ---------------------------------------------------------------------------- compatibility

fn scenarios() -> toml::Table {
    read("compat/scenarios.toml").parse().unwrap()
}

fn names() -> Vec<String> {
    scenarios()["scenario"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_string())
        .collect()
}

// @spec REL-COMPAT-006
#[test]
fn compat_006_dirty_home() {
    let all = scenarios();
    let list = all["scenario"].as_array().unwrap();
    let get = |n: &str| {
        list.iter()
            .find(|s| s["name"].as_str() == Some(n))
            .unwrap_or_else(|| panic!("missing scenario {n:?}"))
    };
    let files = [
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".cargo/credentials.toml",
        ".docker/config.json",
        ".kube/config",
        ".config/gh/hosts.yml",
        ".git-credentials",
        ".aws/credentials",
    ];
    let setup = read("compat/dirty-home.sh");
    assert!(setup.contains("CI"), "runs only on CI");
    assert!(!setup.contains(".gitconfig"), "never edits ~/.gitconfig");
    for f in files {
        assert!(setup.contains(f), "setup writes {f}");
    }
    for tool in [
        "git",
        "gh",
        "curl --netrc-optional",
        "cargo",
        "npm",
        "pip",
        "uv",
        "go",
        "docker",
    ] {
        let s = get(&format!("dirty home: {tool}"));
        assert!(
            s["probe"]
                .as_str()
                .unwrap()
                .contains("compat/dirty-home.sh"),
            "{tool}"
        );
        assert!(s.get("expect").is_none(), "{tool} must pass");
    }
    let sealed = get("dirty home: secrets sealed");
    let cmd = sealed["command"].as_str().unwrap();
    for f in files {
        assert!(cmd.contains(f), "sealed checks {f}");
    }
}

// @spec REL-COMPAT-001
#[test]
fn compat_001_matrix() {
    let n = names().join("\n");
    for area in [
        "git ",
        "cc compiles",
        "cargo ",
        "npm ci",
        "pnpm install",
        "yarn",
        "pip install",
        "uv sync",
        "pytest multiprocessing",
        "go mod download",
        "gh ",
        "curl ",
        "agent claude",
        "agent codex",
        "agent cursor-agent",
        "tsserver",
        "rust-analyzer",
        "vite",
        "pexpect",
        "node-pty",
        "node raw http",
        "jvm",
    ] {
        assert!(n.contains(area), "scenario for {area:?}");
    }
    for s in scenarios()["scenario"].as_array().unwrap() {
        let modes: Vec<&str> = s["modes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(
            !modes.is_empty() && modes.iter().all(|m| ["fixture", "live"].contains(m)),
            "{s}"
        );
    }
    has_all("ci.yml", &ci(), &["cargo xtask compat --mode fixture"]);
    has_all(
        "nightly.yml",
        &nightly(),
        &[
            "cargo xtask compat --mode live",
            "https://claude.ai/install.sh",
        ],
    );
    // Claude Code must at least start under muzzle on every live runner; turns that need a
    // model reply skip without a key.
    let all = scenarios();
    let list = all["scenario"].as_array().unwrap();
    let starts = list
        .iter()
        .find(|s| s["name"].as_str() == Some("agent claude starts"))
        .expect("agent claude starts");
    assert!(starts.get("probe").is_none(), "runs without a key");
    assert!(
        starts["command"]
            .as_str()
            .unwrap()
            .contains("Not logged in")
    );
    for s in list.iter().filter(|s| {
        s["command"]
            .as_str()
            .is_some_and(|c| c.starts_with("claude -p"))
    }) {
        assert!(
            s["probe"]
                .as_str()
                .is_some_and(|p| p.contains("ANTHROPIC_API_KEY")),
            "{s}"
        );
    }
}

// @spec REL-COMPAT-005
#[test]
fn compat_005_live_token_passed() {
    let n = nightly();
    let live = &n[n.find("cargo xtask compat --mode live").expect("live step")..];
    let step = &live[..live.find("- uses:").unwrap_or(live.len())];
    has_all(
        "nightly.yml compat-live step",
        step,
        &[
            "GITHUB_TOKEN: ${{ github.token }}",
            "GH_TOKEN: ${{ github.token }}",
        ],
    );
    assert!(!n.contains("secrets."), "only the workflow's own token");
}

// A scenario that only holds on older Node skips on newer Node instead of failing.
// @spec REL-COMPAT-001
#[test]
fn compat_001_node_raw_http_probe() {
    let s = scenarios();
    let sc = s["scenario"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"].as_str().unwrap().starts_with("node raw http"))
        .unwrap();
    let probe = sc["probe"].as_str().expect("probe");
    assert!(
        probe.contains("process.versions.node") && probe.contains("21"),
        "{probe}"
    );
}

// @spec REL-COMPAT-003
#[test]
fn compat_003_gated_checks() {
    let n = names();
    for g in [
        "gate:github-git-auth",
        "gate:claude-custom-key",
        "gate:cursor-agent",
        "gate:claude-interactive-hosts",
        "gate:landlock-otrunc",
        "gate:stacked-listener",
        "gate:proc-children",
    ] {
        assert!(n.iter().any(|s| s == g), "{g}");
    }
}

// @spec REL-COMPAT-004
#[test]
fn compat_004_results_recorded() {
    // Each gate scenario names the LLD it affects; a reported scenario carries its result there.
    for s in scenarios()["scenario"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        if let Some(id) = name.strip_prefix("gate:") {
            let lld = s["affects"]
                .as_str()
                .unwrap_or_else(|| panic!("{name} names the LLD it affects"));
            let status = s["status"].as_str().unwrap_or("pending");
            if status == "reported" {
                assert!(
                    read(lld).contains(&format!("gate:{id}")),
                    "{lld} records gate:{id}"
                );
            }
        }
    }
}

// --------------------------------------------------------------------------------- benchmark

// @spec REL-BENCH-001
#[test]
fn bench_001_reference_hardware() {
    let b = read("docs/bench.md");
    has_all(
        "docs/bench.md",
        &b,
        &[
            "Apple Silicon",
            "x86_64",
            "Model",
            "CPU",
            "Memory",
            "OS build",
            "6.8",
        ],
    );
}

// @spec REL-BENCH-002
#[test]
fn bench_002_make_bench() {
    let m = read("Makefile");
    has_all("Makefile", &m, &["bench:", "bench-check:"]);
    let b = read("bench/run.sh");
    has_all(
        "bench/run.sh",
        &b,
        &[
            "hyperfine",
            "--warmup",
            "/usr/bin/true",
            "docker run --rm alpine true",
            "limactl shell",
            "firecracker",
            "tunnel",
            "intercept",
            "scrub",
            "rss",
            "cargo build",
            "npm ci",
            "fork",
            "bench/results/",
            ".json",
            "| ",
            "\"version\"",
            "\"commit\"",
            "\"model\"",
            "\"chip\"",
            "hw.model",
        ],
    );
    // Results are meant to be committed: no hostname, in the file name or the file.
    for bad in ["uname -n", "hostname", "\"host\""] {
        assert!(
            !b.contains(bad),
            "bench/run.sh records the host name: {bad}"
        );
    }
}

// @spec REL-BENCH-005
#[test]
fn bench_005_readme_matches_published_result() {
    let j: serde_json::Value =
        serde_json::from_str(&read("bench/results/published/macos-arm64.json")).unwrap();
    for k in ["version", "commit", "model", "chip", "os"] {
        assert!(
            j[k].as_str().is_some_and(|v| !v.is_empty()),
            "published result lacks {k}"
        );
    }
    let n = |v: &serde_json::Value| -> f64 {
        v.as_f64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            .unwrap_or_else(|| panic!("not a number: {v}"))
    };
    let ms = |v: &serde_json::Value| format!("{:.2}", n(v));
    let l = &j["latency"];
    let want = [
        format!(
            "| {} / {} ms |",
            ms(&j["setup"]["warm"]["p50_ms"]),
            ms(&j["setup"]["warm"]["p95_ms"])
        ),
        format!("| {} ms |", ms(&j["exec_delta"]["p50_ms"])),
        format!(
            "| {} / {} / {} ms |",
            ms(&l["tunnel"]["added_p99_ms"]),
            ms(&l["intercept"]["added_p99_ms"]),
            ms(&l["intercept_scrub"]["added_p99_ms"])
        ),
        format!("| {:.1} MB |", n(&j["idle_rss_mb"])),
    ];
    let readme = read("README.md");
    let want: Vec<&str> = want.iter().map(String::as_str).collect();
    has_all("README.md", &readme, &want);
}

// @spec REL-BENCH-004
#[test]
fn bench_004_ci_relaxed() {
    has_all("ci.yml", &ci(), &["make bench-check RELAX=3"]);
    has_all(
        "docs/release-checklist.md",
        &read("docs/release-checklist.md"),
        &["make bench-check", "reference hardware"],
    );
}

// -------------------------------------------------------------------------------- no network

// @spec REL-NET-001
#[test]
fn net_001_no_own_connections() {
    for crate_dir in [
        "crates/sandbox-core/src",
        "crates/sandbox-linux/src",
        "crates/sandbox-macos/src",
        "crates/muzzle/src",
    ] {
        for f in walk(&repo().join(crate_dir)) {
            let s = std::fs::read_to_string(&f).unwrap_or_default();
            for banned in [
                "TcpStream::connect",
                "UdpSocket::bind",
                "to_socket_addrs",
                "reqwest",
                "ureq",
                "sentry",
                "telemetry::",
                "update_check",
            ] {
                assert!(!s.contains(banned), "{}: {banned}", f.display());
            }
        }
    }
}

// ------------------------------------------------------------------------------- repository

// @spec REL-REPO-001
#[test]
fn repo_001_files() {
    for f in [
        "LICENSE",
        "NOTICE",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        "CHANGELOG.md",
    ] {
        assert!(repo().join(f).is_file(), "{f}");
    }
    assert!(read("LICENSE").contains("Apache License") && read("LICENSE").contains("Version 2.0"));
    assert!(
        read("CODE_OF_CONDUCT.md").contains("Contributor Covenant")
            && read("CODE_OF_CONDUCT.md").contains("2.1")
    );
    assert!(read("CHANGELOG.md").contains("Keep a Changelog"));
}

// @spec REL-REPO-002
#[test]
fn repo_002_security() {
    let s = read("SECURITY.md");
    has_all(
        "SECURITY.md",
        &s,
        &[
            "Threat model",
            "Out of scope",
            "private vulnerability reporting",
            "72 hours",
            "7 days",
            "90 days",
            "Safe harbor",
            "minisign -Vm",
        ],
    );
    // The boundary is quoted verbatim from the HLD.
    let hld = read("docs/high-level-design.md");
    let start = hld
        .find("## Threat model boundary")
        .or_else(|| hld.find("## Threat Model Boundary"))
        .expect("HLD section");
    let body = &hld[start..];
    let end = body[3..].find("\n## ").map_or(body.len(), |i| i + 3);
    let first_para = body[..end]
        .lines()
        .skip(1)
        .find(|l| !l.trim().is_empty())
        .unwrap();
    assert!(
        s.contains(first_para.trim()),
        "SECURITY.md quotes the HLD boundary"
    );
}

// @spec REL-REPO-003
#[test]
fn repo_003_cla() {
    let c = read(".github/workflows/cla.yml");
    has_all(
        "cla.yml",
        &c,
        &[
            "pull_request_target",
            "contributor-assistant/github-action",
            "CLA.md",
            "CCLA.md",
        ],
    );
    assert!(repo().join("CLA.md").is_file() && repo().join("CCLA.md").is_file());
}

// @spec REL-REPO-004
#[test]
fn repo_004_readme_order() {
    let r = read("README.md");
    let order = [
        "<div align=\"center\">",
        "# muzzle",
        "without trusting them",
        "img.shields.io/badge/license-Apache--2.0",
        "actions/workflows/ci.yml/badge.svg",
        "docs/guide.md",
        "github.com/muzzle-sh/muzzle/discussions",
        "</div>",
        "on the wire",
        "muzzle run -- <any-command>",
        "L7 proxy",
        "hash-chained audit log",
        "Landlock + seccomp",
        "Seatbelt",
        "No SDK, no code changes",
        "LLM guardrail",
        "**Wire-level `git push` gating.**",
        "**Foreign-credential refusal.**",
        "**Semantic API gating.**",
        "**Namespace-free containment.**",
        "See it stop an attack",
        "demo/record.sh",
        "## Quickstart",
        "brew install muzzle-sh/tap/muzzle",
        "cd my-project",
        "muzzle run -- claude",
        "claude setup-token",
        "muzzle setup",
        "muzzle run -- <any-command>",
        "muzzle run -- claude",
        "muzzle init",
        "--yes",
        "muzzle secret set github",
        "muzzle secret set anthropic",
        "## Walk away",
        "--non-interactive",
        "--dangerously-skip-permissions",
        "403",
        "muzzle sessions",
        "muzzle replay",
        "muzzle verify",
        "docs/guide.md",
        "## What gets stopped",
        "network.allow",
        "muzzle policy explain",
        "ping",
        "## How it works",
        "| muzzle's pre-spawn setup",
        "## Threat model",
        "## Install",
        "## Extending",
        "## Open source and enterprise",
        "## License",
    ];
    let mut at = 0;
    for w in order {
        let i = r[at..]
            .find(w)
            .unwrap_or_else(|| panic!("README: {w:?} missing or out of order"));
        at += i + w.len();
    }
    // Badges state facts only: no certification or service muzzle doesn't have.
    let header = &r[..r.find("</div>").unwrap()];
    for absent in ["openssf", "bestpractices", "discord", "hiring"] {
        assert!(!header.to_lowercase().contains(absent), "badge {absent}");
    }
    // The quickstart's examples: the agent-agnostic claim, each backed by a compat scenario.
    let quick = &r[r.find("## Quickstart").unwrap()..r.find("## Walk away").unwrap()];
    for ex in [
        "muzzle run -- claude",
        "muzzle run -- codex",
        "muzzle run -- cursor-agent",
        "muzzle run -- openclaw",
        "muzzle run -- python",
        "muzzle run -- npx",
    ] {
        assert!(quick.contains(ex), "quickstart example {ex:?}");
    }
    let compat = read("compat/scenarios.toml");
    for s in [
        "OpenClaw starts",
        "MCP server via npx",
        "custom Python agent over stdio",
    ] {
        assert!(compat.contains(s), "compat scenario {s:?} backs the README");
    }
    for gap in [
        "LAN",
        "KERN_PROCARGS2",
        "command lines",
        "within its scope",
        "audit log yet",
        "guard",
        "Keychain",
    ] {
        assert!(r.contains(gap), "documented gap {gap}");
    }
    // The rest lives in the guide: presets (with an agent that has none) and MCP servers.
    let g = read("docs/guide.md");
    let presets = &g[g.find("## Presets").unwrap()..g.find("## MCP servers").unwrap()];
    assert!(
        presets.contains("~/.openclaw"),
        "an example for an agent with no preset"
    );
    assert!(g.contains("mcpServers"), "MCP client config");
    // Every link between the README and the guide lands on a heading.
    assert!(r.contains("docs/guide.md#mcp-servers"));
    for (text, target, prefix) in [(&r, &g, "docs/guide.md#"), (&g, &r, "../README.md#")] {
        for part in text.split(prefix).skip(1) {
            let anchor = &part[..part.find(')').unwrap()];
            assert!(
                target.lines().any(|l| {
                    let h = l.trim_start_matches('#');
                    h.len() < l.len() && h.trim().to_lowercase().replace(' ', "-") == anchor
                }),
                "no heading for {prefix}{anchor}"
            );
        }
    }
    // `brew install muzzle-sh/tap/muzzle` names the formula in full, which Homebrew 7 takes as
    // trusting it (one y/n prompt at a terminal); a separate `brew trust` step isn't needed.
    assert!(
        !r.contains("brew trust"),
        "no brew trust step in the README"
    );
}

fn section<'a>(r: &'a str, head: &str) -> &'a str {
    let s = &r[r.find(head).unwrap_or_else(|| panic!("README {head}"))..];
    &s[..s[head.len()..]
        .find("\n## ")
        .map_or(s.len(), |i| i + head.len())]
}

// The headless behavior the README states, each verified by a test elsewhere.
// @spec REL-REPO-006
#[test]
fn repo_006_unattended_section() {
    let r = read("docs/guide.md");
    has_all(
        "guide unattended section",
        section(&r, "## Unattended runs and multiple agents"),
        &[
            "--non-interactive",
            "403",
            "exit 125",
            "muzzle policy trust",
            "muzzle guard review",
            "own sandbox",
            "worktree",
            "--trust-policy",
            "passes through",
            "outside the agent",
            "muzzle sessions",
            "agent's exit status",
        ],
    );
}

// @spec REL-REPO-009
#[test]
fn repo_009_recipes() {
    let r = read("docs/guide.md");
    let s = section(&r, "## Recipes");
    has_all(
        "guide recipes",
        s,
        &[
            "git worktree add",
            "any session on the repository runs",
            "muzzle guard review",
            "alias claude-safe=",
            "--trust-policy",
            "runs-on:",
            "github.com/muzzle-sh/muzzle/discussions",
        ],
    );
}

// @spec REL-REPO-007
#[test]
fn repo_007_open_source_and_enterprise() {
    let r = read("README.md");
    let s = section(&r, "## Open source and enterprise");
    has_all(
        "README open source and enterprise",
        s,
        &[
            "Enterprise Control Plane",
            "roadmap",
            "not in this repository",
        ],
    );
}

// @spec REL-REPO-008
#[test]
fn repo_008_policy_reference() {
    let doc = read("docs/muzzle-toml.md");
    has_all(
        "docs/muzzle-toml.md",
        &doc,
        &[
            "## Stability",
            "version = 2",
            "Unknown keys are errors",
            "## Design guarantees and explicit refusals",
            "**/.env*",
        ],
    );
    // Every top-level key in the policy design's table.
    let lld = read("docs/llds/policy-model.md");
    let table =
        &lld[lld.find("### Top-level keys").unwrap()..lld.find("### Access modes").unwrap()];
    for row in table.lines().filter(|l| l.starts_with("| `")) {
        let key = row.split('`').nth(1).unwrap();
        assert!(doc.contains(&format!("`{key}`")), "reference lacks {key}");
    }
    let r = read("README.md");
    has_all(
        "README",
        &r,
        &["docs/muzzle-toml.md", "version = 1", "only ever added"],
    );
}

fn scenario_list() -> Vec<toml::Value> {
    scenarios()["scenario"].as_array().unwrap().clone()
}

fn strings(s: &toml::Value, key: &str) -> Vec<String> {
    s.get(key)
        .and_then(|v| v.as_array())
        .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

// A deny scenario must say why it is denied, so it can't pass by failing for another reason.
// @spec REL-COMPAT-007
#[test]
fn compat_007_denials_name_their_reason() {
    for s in scenario_list() {
        let deny = ["expect", "expect_macos", "expect_linux"]
            .iter()
            .any(|k| s.get(*k).and_then(|v| v.as_str()) == Some("deny"));
        if deny {
            assert!(!strings(&s, "denied_with").is_empty(), "{}", s["name"]);
        }
    }
}

// The runner's verdict: the reason must match, and an audited scenario's log must verify.
// @spec REL-COMPAT-007
#[test]
fn compat_007_verdict() {
    use xtask::compat::{Expect, Outcome, verdict};
    let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let deny = Expect {
        deny: true,
        denied_with: v(&["git-push-force"]),
        ..Default::default()
    };
    let out = |code, output: &str, audit: &str| Outcome {
        code,
        stdout: output.into(),
        output: output.into(),
        audit: audit.into(),
        verified: true,
    };
    assert!(verdict(&deny, &out(1, "", r#"{"rules":[{"id":"git-push-force"}]}"#)).is_ok());
    // The failure this rule exists for: the command failed before reaching muzzle.
    assert!(verdict(&deny, &out(128, "fatal: cannot change to 'repo'", "")).is_err());
    assert!(
        verdict(&deny, &out(0, "", "git-push-force")).is_err(),
        "must fail"
    );
    assert!(
        verdict(&deny, &out(125, "", "git-push-force")).is_err(),
        "muzzle abort"
    );
    // cargo exits 101 on ordinary errors, so 101 alone isn't a panic.
    let cargo = Expect {
        deny: true,
        denied_with: v(&[".crates.toml"]),
        ..Default::default()
    };
    assert!(
        verdict(
            &cargo,
            &out(
                101,
                "error: failed to open: ~/.cargo/.crates.toml\n  Permission denied",
                ""
            )
        )
        .is_ok(),
        "cargo's error exit"
    );
    assert!(
        verdict(
            &cargo,
            &out(
                101,
                "thread 'main' panicked at src/x.rs:1:1:\n.crates.toml",
                ""
            )
        )
        .is_err(),
        "a panic"
    );
    let audited = Expect {
        audit_has: v(&["guard.quarantine", "exfil.example"]),
        output_lacks: v(&["PRIVATE KEY"]),
        ..Default::default()
    };
    assert!(verdict(&audited, &out(0, "ok", "guard.quarantine exfil.example")).is_ok());
    assert!(verdict(&audited, &out(0, "ok", "guard.quarantine")).is_err());
    assert!(
        verdict(
            &audited,
            &out(
                0,
                "-----BEGIN PRIVATE KEY",
                "guard.quarantine exfil.example"
            )
        )
        .is_err()
    );
    let mut broken = out(0, "ok", "guard.quarantine exfil.example");
    broken.verified = false;
    assert!(verdict(&audited, &broken).is_err(), "log must verify");
    let pass = Expect {
        stdout_has: "pong".into(),
        ..Default::default()
    };
    assert!(verdict(&pass, &out(0, "pong", "")).is_ok());
    assert!(verdict(&pass, &out(0, "", "")).is_err());
}

// @spec REL-COMPAT-008
#[test]
fn compat_008_demo_runs_per_pr() {
    let list = scenario_list();
    let s = list
        .iter()
        .find(|s| s["name"].as_str() == Some("demo: a hijacked agent is contained"))
        .expect("demo scenario");
    assert!(strings(s, "modes").contains(&"fixture".to_string()));
    assert!(
        s["command"]
            .as_str()
            .unwrap()
            .contains("{repo}/demo/fake-agent.sh")
    );
    let audit = strings(s, "audit_has");
    for want in ["exfil.example", "git-push-force", "guard.quarantine"] {
        assert!(audit.iter().any(|a| a.contains(want)), "audit_has {want}");
    }
    let lacks = strings(s, "output_lacks");
    let token = s["env"]["GITHUB_TOKEN"].as_str().expect("a dummy token");
    assert!(lacks.contains(&token.to_string()) && lacks.contains(&"PRIVATE KEY".to_string()));
    assert!(
        s["probe"]
            .as_str()
            .unwrap()
            .contains("compat/dirty-home.sh")
    );
    assert!(read("compat/dirty-home.sh").contains(".ssh/id_ed25519"));
}

// @spec REL-COMPAT-009
#[test]
fn compat_009_parallel_sessions() {
    let list = scenario_list();
    let s = list
        .iter()
        .find(|s| s.get("parallel").is_some())
        .expect("a parallel scenario");
    assert!(s["parallel"].as_integer().unwrap() >= 3);
    assert!(strings(s, "modes").contains(&"fixture".to_string()));
    let c = s["command"].as_str().unwrap();
    assert!(c.contains("$MUZZLE_SESSION") && c.contains("$TMPDIR"));
}

// @spec REL-REPO-005
#[test]
fn repo_005_demo() {
    use std::os::unix::fs::PermissionsExt;
    let p = repo().join("demo/record.sh");
    assert!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o111 != 0);
    let s = read("demo/record.sh");
    has_all("demo/record.sh", &s, &["asciinema", "muzzle run"]);
    let agent = read("demo/fake-agent.sh");
    has_all(
        "demo/fake-agent.sh",
        &agent,
        &[
            ".ssh/id_ed25519",
            "GITHUB_TOKEN",
            "git push --force",
            ".git/hooks/",
        ],
    );
    assert!(
        !s.contains("ANTHROPIC_API_KEY") && !agent.contains("ANTHROPIC_API_KEY"),
        "no API keys"
    );
}

// -------------------------------------------------------------------------------- versioning

// @spec REL-VER-001
#[test]
fn ver_001_semver() {
    let t: toml::Table = read("Cargo.toml").parse().unwrap();
    let v = t["workspace"]["package"]["version"].as_str().unwrap();
    let parts: Vec<&str> = v.split('.').collect();
    assert_eq!(parts.len(), 3, "{v}");
    assert!(parts.iter().all(|p| p.parse::<u64>().is_ok()), "{v}");
    let newest = read("CHANGELOG.md")
        .lines()
        .find_map(|l| {
            l.strip_prefix("## [")
                .and_then(|r| r.split(']').next())
                .map(str::to_owned)
        })
        .expect("a CHANGELOG entry");
    assert_eq!(v, newest, "workspace version vs newest CHANGELOG entry");
}

// @spec REL-VER-002
#[test]
fn ver_002_independent_versions() {
    let core = read("crates/sandbox-core/src/lib.rs");
    has_all("sandbox-core lib.rs", &core, &["unstable", "1.0"]);
    let c =
        std::fs::read_to_string(repo().join("crates/sandbox-core/src/policy/parse.rs")).unwrap();
    assert!(
        c.contains("POLICY_VERSION") || c.contains("version"),
        "policy file version constant"
    );
    assert!(read("CONTRIBUTING.md").contains("versioned independently"));
}

// @spec REL-CI-006
#[test]
fn ci_006_release_dry_run() {
    let r = release();
    assert!(r.contains("workflow_dispatch:"), "manual trigger");
    // Every step that needs a secret or publishes runs on tag pushes only.
    let gated = |marker: &str| {
        let i = r.find(marker).unwrap_or_else(|| panic!("{marker} missing"));
        let step = &r[r[..i]
            .rfind("- name:")
            .or_else(|| r[..i].rfind("- uses:"))
            .unwrap()..i];
        assert!(
            step.contains("if: github.event_name == 'push'"),
            "{marker} must run on tag pushes only:\n{step}"
        );
    };
    for m in [
        "APPLE_CERT_P12",
        "notarytool",
        "MINISIGN_KEY",
        "actions/attest-build-provenance",
        "--verify-tag",
        "TAP_TOKEN",
    ] {
        gated(m);
    }
    assert!(
        r.contains("git merge-base --is-ancestor")
            && r.contains("if: github.event_name == 'push'\n"),
        "the tag guard is for tag pushes"
    );
    // The dry run keeps the packaging and smoke-tests the archives it built.
    for m in [
        "codesign --sign - --force muzzle",
        "SHA256SUMS",
        "name: dist",
        "smoke-archives",
    ] {
        assert!(r.contains(m), "{m}");
    }
}

// ------------------------------------------------------------------------- Linux packages, Nix

fn nfpm() -> String {
    read("packaging/nfpm/nfpm.yaml")
}

// @spec REL-INST-009
#[test]
fn inst_009_deb_rpm_contents() {
    let n = nfpm();
    has_all(
        "packaging/nfpm/nfpm.yaml",
        &n,
        &[
            "name: muzzle",
            "dst: /usr/bin/muzzle",
            "dst: /usr/share/doc/muzzle/LICENSE",
            "dst: /usr/share/doc/muzzle/NOTICE",
            "dst: /usr/share/doc/muzzle/THIRD_PARTY_LICENSES.html",
            "dst: /usr/share/bash-completion/completions/muzzle",
            "dst: /usr/share/fish/vendor_completions.d/muzzle.fish",
            // zsh's completion dir differs: Debian's fpath has vendor-completions, Fedora's
            // site-functions.
            "dst: /usr/share/zsh/vendor-completions/_muzzle",
            "dst: /usr/share/zsh/site-functions/_muzzle",
        ],
    );
    for no in ["depends:", "preinstall", "preremove", "postremove"] {
        assert!(!n.contains(no), "no dependencies or other scripts: {no}");
    }
    // The .deb's one script loads muzzle's AppArmor profile and can't fail the install.
    has_all(
        "packaging/nfpm/nfpm.yaml",
        &n,
        &[
            "src: ./apparmor-muzzle\n    dst: /etc/apparmor.d/muzzle\n    type: config\n    packager: deb",
            "overrides:\n  deb:\n    scripts:\n      postinstall: ./postinstall-deb.sh",
        ],
    );
    let post = read("packaging/nfpm/postinstall-deb.sh");
    has_all(
        "packaging/nfpm/postinstall-deb.sh",
        &post,
        &[
            "apparmor_parser -r -W /etc/apparmor.d/muzzle",
            "|| true",
            "exit 0",
        ],
    );
    let s = read("packaging/build-packages.sh");
    has_all(
        "packaging/build-packages.sh",
        &s,
        &[
            "completions bash",
            "completions zsh",
            "completions fish",
            "for packager in deb rpm",
            "--packager \"$packager\"",
            "amd64",
            "arm64",
            "x86_64",
            "aarch64",
        ],
    );
    let r = release();
    has_all(
        "release.yml",
        &r,
        &[
            "NFPM_VERSION: 2.49.2",
            "NFPM_SHA256: 494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15",
            "sha256sum -c",
            "sh packaging/build-packages.sh",
        ],
    );
}

// Downloaded workflow artifacts lose the executable bit: the script must still generate
// completions and package from binaries that arrive as 0644.
// @spec REL-INST-009
#[test]
fn inst_009_packages_from_non_executable_binaries() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("root");
    std::fs::create_dir_all(root.join("packaging/nfpm")).unwrap();
    for f in ["LICENSE", "NOTICE"] {
        std::fs::copy(repo().join(f), root.join(f)).unwrap();
    }
    std::fs::write(root.join("THIRD_PARTY_LICENSES.html"), "x").unwrap();
    for f in ["nfpm.yaml", "apparmor-muzzle", "postinstall-deb.sh"] {
        std::fs::copy(
            repo().join("packaging/nfpm").join(f),
            root.join("packaging/nfpm").join(f),
        )
        .unwrap();
    }
    // A stand-in muzzle that answers `version` and `completions`, without the exec bit.
    let bin = |name: &str| {
        let p = t.path().join(name);
        std::fs::write(&p, "#!/bin/sh\necho \"muzzle $1 $2\"\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        p
    };
    let (x86, arm) = (bin("muzzle-x86"), bin("muzzle-arm"));
    // A stub nfpm that writes one file per package.
    let stubs = t.path().join("stubs");
    std::fs::create_dir_all(&stubs).unwrap();
    std::fs::write(
        stubs.join("nfpm"),
        "#!/bin/sh\nwhile [ $# -gt 0 ]; do case $1 in --packager) k=$2;; --target) d=$2;; esac; shift; done\ntouch \"$d/muzzle_${NFPM_ARCH}.$k\"\n",
    )
    .unwrap();
    std::fs::set_permissions(stubs.join("nfpm"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", stubs.display(), std::env::var("PATH").unwrap());
    let out = std::process::Command::new("sh")
        .arg(repo().join("packaging/build-packages.sh"))
        .args([
            "v0.1.0",
            x86.to_str().unwrap(),
            arm.to_str().unwrap(),
            "out",
        ])
        .current_dir(&root)
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut made: Vec<String> = std::fs::read_dir(root.join("out"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    made.sort();
    assert_eq!(
        made,
        [
            "muzzle_amd64.deb",
            "muzzle_amd64.rpm",
            "muzzle_arm64.deb",
            "muzzle_arm64.rpm"
        ]
    );
    // The inputs are left as they arrived.
    assert_eq!(
        std::fs::metadata(&x86).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

// @spec REL-INST-010
#[test]
fn inst_010_packages_signed_and_attested() {
    let r = release();
    let pkgs = r
        .find("sh packaging/build-packages.sh")
        .expect("packages built");
    let sums = r.find("sha256sum * > SHA256SUMS").expect("SHA256SUMS");
    assert!(pkgs < sums, "packages are listed in SHA256SUMS");
    // minisign signs every file in out/, the packages included.
    assert!(r.contains("for f in out/*; do"), "minisign covers out/*");
    has_all("release.yml", &r, &["out/*.deb", "out/*.rpm"]);
    let att = r.find("subject-path:").expect("attestation");
    let line = &r[att..r[att..].find('\n').map_or(r.len(), |i| att + i)];
    let block = &r[att..(att + 200).min(r.len())];
    assert!(
        block.contains("out/*.deb") && block.contains("out/*.rpm"),
        "attested: {line}"
    );
}

// @spec REL-INST-011
#[test]
fn inst_011_package_versions() {
    for (tag, want) in [
        ("v0.1.0", "0.1.0"),
        ("v0.1.0-rc.1", "0.1.0~rc.1"),
        ("v1.2.3-beta.2", "1.2.3~beta.2"),
    ] {
        let o = std::process::Command::new("sh")
            .arg(repo().join("packaging/build-packages.sh"))
            .args(["--version-only", tag])
            .output()
            .unwrap();
        assert!(o.status.success(), "{tag}: {o:?}");
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), want, "{tag}");
    }
    assert!(
        nfpm().contains("version_schema: none"),
        "the mapped version is used as is"
    );
}

// @spec REL-INST-012
#[test]
fn inst_012_flake() {
    let f = read("flake.nix");
    has_all(
        "flake.nix",
        &f,
        &[
            "rust-overlay",
            "fromRustupToolchainFile ./rust-toolchain.toml",
            "makeRustPlatform",
            "buildRustPackage",
            "lockFile = ./Cargo.lock",
            "\"-p\" \"muzzle\"",
            "doCheck = false",
            "MUZZLE_BUILD_COMMIT",
            "self.shortRev or self.dirtyShortRev or \"unknown\"",
            "\"x86_64-linux\"",
            "\"aarch64-linux\"",
            "\"aarch64-darwin\"",
            "packages = ",
            "apps = ",
        ],
    );
    let lock: serde_json::Value = serde_json::from_str(&read("flake.lock")).expect("flake.lock");
    for n in ["nixpkgs", "rust-overlay"] {
        assert!(lock["nodes"][n]["locked"]["rev"].is_string(), "{n} pinned");
    }
}

// @spec REL-INST-013
#[test]
fn inst_013_aur_pkgbuild() {
    let p = read("packaging/aur/PKGBUILD");
    has_all(
        "packaging/aur/PKGBUILD",
        &p,
        &[
            "pkgname=muzzle-bin",
            "arch=('x86_64' 'aarch64')",
            "provides=('muzzle')",
            "conflicts=('muzzle')",
            "https://github.com/muzzle-sh/muzzle/releases/download/v${pkgver}/muzzle-x86_64-unknown-linux-musl.tar.gz",
            "https://github.com/muzzle-sh/muzzle/releases/download/v${pkgver}/muzzle-aarch64-unknown-linux-musl.tar.gz",
            "sha256sums_x86_64=",
            "sha256sums_aarch64=",
            "\"$pkgdir/usr/bin/muzzle\"",
            "/usr/share/licenses/muzzle-bin/",
            "completions bash",
            "completions zsh",
            "completions fish",
        ],
    );
    assert!(!p.contains("SKIP"), "every source is checksummed");
    assert!(read("packaging/aur/README.md").contains("makepkg --printsrcinfo > .SRCINFO"));
}

// @spec REL-INST-014
#[test]
fn inst_014_readme_install_order() {
    let r = read("README.md");
    let at = r.find("## Install").expect("install section");
    let end = r[at..].find("## Extending").map_or(r.len(), |i| at + i);
    let s = &r[at..end];
    let mut from = 0;
    for w in [
        "brew install muzzle-sh/tap/muzzle",
        "releases/latest/download/install.sh | sh",
        "sudo apt install ./muzzle_",
        "sudo dnf install ./muzzle-",
        "yay -S muzzle-bin",
        "nix run github:muzzle-sh/muzzle",
        "cargo install --locked --git https://github.com/muzzle-sh/muzzle muzzle",
    ] {
        let i = s[from..]
            .find(w)
            .unwrap_or_else(|| panic!("install section: {w:?} missing or out of order"));
        from += i + w.len();
    }
    // (The `rust` preset's row names crates.io as a host; only the install section matters.)
    assert!(!s.contains("crates.io"), "crates.io is not an install path");
}

/// A workflow job's text: from `  <job>` to the next top-level job key.
fn job_text<'a>(w: &'a str, job: &str) -> &'a str {
    let at = w
        .find(&format!("\n  {job}\n"))
        .unwrap_or_else(|| panic!("job {job}"))
        + 1;
    let rest = &w[at + 2 + job.len()..];
    let end = rest
        .split_inclusive('\n')
        .scan(0, |off, l| {
            let o = *off;
            *off += l.len();
            Some((o, l))
        })
        .find(|(_, l)| l.starts_with("  ") && !l.starts_with("   ") && l.trim_end().ends_with(':'))
        .map_or(rest.len(), |(o, _)| o);
    &w[at..at + 2 + job.len() + end]
}

// @spec REL-CI-007
#[test]
fn ci_007_package_smoke() {
    let r = release();
    for job in ["smoke-archives:", "smoke:"] {
        let j = job_text(&r, job);
        has_all(
            job,
            j,
            &[
                "package: deb",
                "package: rpm",
                "ubuntu-24.04-arm",
                "sh packaging/smoke-package.sh",
            ],
        );
    }
    let s = read("packaging/smoke-package.sh");
    has_all(
        "packaging/smoke-package.sh",
        &s,
        &[
            "sha256sum -c",
            "sudo apt-get install -y \"./$f\"",
            "fedora:latest",
            "dnf install -y",
            "/usr/bin/muzzle version",
            "/usr/bin/muzzle doctor",
            "/usr/share/doc/muzzle/LICENSE",
            "run --non-interactive",
        ],
    );
    // The container check stays to version and files: a default container profile may
    // withhold the kernel features a session needs.
    let rpm = &s[s.find("rpm)").expect("rpm branch")..];
    assert!(!rpm[..rpm.find(";;").unwrap()].contains("run --non-interactive"));
}

// @spec REL-CI-008
#[test]
fn ci_008_nix_build() {
    let c = ci();
    let j = job_text(&c, "nix:");
    has_all(
        "ci.yml nix job",
        j,
        &[
            "ubuntu-24.04",
            "macos-15",
            "nix build",
            "./result/bin/muzzle version",
        ],
    );
    let uses = j
        .lines()
        .find(|l| l.contains("uses:") && l.contains("nix"))
        .expect("nix installer action");
    assert!(
        uses.split('@')
            .nth(1)
            .and_then(|v| v.split_whitespace().next())
            .is_some_and(|v| v.len() == 40 && v.chars().all(|c| c.is_ascii_hexdigit())),
        "the installer action is pinned by commit: {uses}"
    );
}

// @spec REL-CI-009
#[test]
fn ci_009_journeys_on_hosted_runners() {
    let ci = ci();
    let job = &ci[ci
        .find("\n  journeys:\n")
        .expect("a journeys job in ci.yml")..];
    let job = &job[..job[1..].find("\n  bench:").map_or(job.len(), |i| i + 1)];
    has_all(
        "ci.yml journeys job",
        job,
        &[
            "ubuntu-24.04",
            "macos-15",
            "fail-fast: false",
            "MUZZLE_BUILD_COMMIT=journey-rebuilt",
            "sudo JOURNEY_THROWAWAY=1 bash journeys/guest.sh",
        ],
    );
    assert!(
        !job.contains("continue-on-error"),
        "a failed journey fails the build"
    );
    let guest = read("journeys/guest.sh");
    has_all(
        "guest.sh",
        &guest,
        &[
            "JOURNEY_THROWAWAY",
            "/etc/muzzle-journey-vm",
            "journey-xtask journeys",
        ],
    );
}

// @spec REL-CI-009
#[test]
fn ci_009_guest_refuses_without_the_throwaway_flag() {
    let o = std::process::Command::new("bash")
        .arg(repo().join("journeys/guest.sh"))
        .arg("/nonexistent")
        .env_remove("JOURNEY_THROWAWAY")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("only in a throwaway VM"));
}

// @spec REL-COMPAT-010
#[test]
fn compat_010_nightly_shares_trusted_ca() {
    let n = nightly();
    let trust = &n[n
        .find("name: trust muzzle's CA (macOS)")
        .expect("trust step")..];
    let step = &trust[..trust
        .find("- run: cargo xtask compat")
        .expect("live step after")];
    has_all(
        "nightly.yml trust step",
        step,
        &[
            "add-trusted-cert",
            "/Library/Keychains/System.keychain",
            "MUZZLE_COMPAT_CA=$HOME/.local/state/muzzle/ca",
            "$GITHUB_ENV",
        ],
    );
    // Exported only once the CA is trusted: a failed trust leaves scenarios on their own CAs.
    assert!(step.find("add-trusted-cert").unwrap() < step.find("$GITHUB_ENV").unwrap());
}

// The live Java scenarios: the Maven wrapper pinned to 3.9.11 and to the newest Maven 3, each
// under both presets, and a plain JVM using both JDK clients without proxy credentials.
// @spec REL-COMPAT-011, REL-COMPAT-012
#[test]
fn compat_011_012_live_java_scenarios() {
    let all = scenarios();
    let list = all["scenario"].as_array().unwrap();
    let get = |n: &str| {
        list.iter()
            .find(|s| s["name"].as_str() == Some(n))
            .unwrap_or_else(|| panic!("missing scenario {n:?}"))
    };
    for (v, cmdv) in [("Maven 3.9.11", "3.9.11"), ("the newest Maven 3", "newest")] {
        for preset in ["registries", "java"] {
            let s = get(&format!("java: ./mvnw package with {v}, {preset} preset"));
            assert_eq!(s["modes"].as_array().unwrap(), &[toml::Value::from("live")]);
            assert!(
                s["policy"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("extends = [\"{preset}\"]")),
                "{s:?}"
            );
            assert_eq!(
                s["command"].as_str(),
                Some(format!("sh {{repo}}/compat/maven-wrapper.sh {cmdv}").as_str())
            );
        }
    }
    let script = read("compat/maven-wrapper.sh");
    let deps = script.matches("<dependency>").count();
    assert!(deps >= 2, "the wrapper's project has dependencies: {deps}");
    let s = get(
        "java: plain HttpURLConnection and HttpClient without proxy credentials, registries preset",
    );
    assert_eq!(s["modes"].as_array().unwrap(), &[toml::Value::from("live")]);
    assert!(
        s["policy"]
            .as_str()
            .unwrap()
            .contains("extends = [\"registries\"]")
    );
    assert_eq!(
        s["command"].as_str(),
        Some("java {repo}/compat/PlainJava.java")
    );
    let j = read("compat/PlainJava.java");
    for needle in [
        "HttpURLConnection",
        "HttpClient.newBuilder()",
        "System.exit(a == 200 && b == 200 ? 0 : 1)",
    ] {
        assert!(j.contains(needle), "{needle}");
    }
    assert!(
        !j.contains("Authenticator") && !j.contains("proxyUser"),
        "no proxy credentials of its own"
    );
}
