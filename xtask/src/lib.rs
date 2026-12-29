//! Release and CI checks (REL). Run as `cargo xtask <command>`.

pub mod bench;
pub mod compat;
pub mod fixture;
pub mod ghserver;
pub mod journeys;
pub mod size;
pub mod specs;

const USAGE: &str = "usage: cargo xtask spec-check
       cargo xtask size-check (--linux | --universal2) <file>…
       cargo xtask bench-check <results.json> [--relax N]
       cargo xtask compat --mode fixture|live [--out <results-dir>]
       cargo xtask compat-report <results-dir> <out.md>
       cargo xtask journeys [--only <text>]          (journey VM only, as root)
       cargo xtask journey-github <root-dir> <token> (journey VM only, as root)";

fn repo() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .to_path_buf()
}

/// `spec-check`, `size-check <file>…`, `bench-check <results.json> [--relax N]`,
/// `compat-report <results-dir> <out.md>`. Returns the exit code.
pub fn run(args: &[String]) -> i32 {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["spec-check"] => {
            let p = specs::check(&repo());
            for x in &p {
                match x {
                    specs::Problem::UnknownId(f, l, id) => {
                        eprintln!("{f}:{l}: unknown spec id {id}")
                    }
                    specs::Problem::Untested(id) => {
                        eprintln!("{id} is marked [x] but no test cites it")
                    }
                }
            }
            (!p.is_empty()) as i32
        }
        ["size-check", kind, files @ ..] if !files.is_empty() => {
            let k = match *kind {
                "--linux" => size::Kind::Linux,
                "--universal2" => size::Kind::Universal2,
                _ => return usage(),
            };
            let mut code = 0;
            for f in files {
                match std::fs::metadata(f) {
                    Ok(m) => {
                        if let Err(e) = size::check(k, f, m.len()) {
                            eprintln!("{e}");
                            code = 1;
                        } else {
                            println!("{f}: {} bytes, within budget", m.len());
                        }
                    }
                    Err(e) => {
                        eprintln!("{f}: {e}");
                        code = 1;
                    }
                }
            }
            code
        }
        ["bench-check", file, rest @ ..] => {
            let relax = match rest {
                [] => 1.0,
                ["--relax", n] => match n.parse::<f64>() {
                    Ok(r) if r >= 1.0 => r,
                    _ => return usage(),
                },
                _ => return usage(),
            };
            let v: serde_json::Value = match std::fs::read_to_string(file)
                .map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()))
            {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{file}: {e}");
                    return 1;
                }
            };
            match bench::check(&v, relax) {
                Ok(m) if m.is_empty() => {
                    println!("all bars met (relax {relax}×)");
                    0
                }
                Ok(m) => {
                    for x in m {
                        eprintln!("miss: {x}");
                    }
                    1
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        ["compat-report", dir, out] => match compat::report(std::path::Path::new(dir)) {
            Ok(md) => match std::fs::write(out, md) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("{out}: {e}");
                    1
                }
            },
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        ["compat", "--mode", mode, rest @ ..] if *mode == "fixture" || *mode == "live" => {
            let out = match rest {
                [] => "compat/results".to_string(),
                ["--out", d] => d.to_string(),
                _ => return usage(),
            };
            compat::run_suite(&repo(), mode, std::path::Path::new(&out))
        }
        ["journeys"] => journeys::run_suite(&journey_root(), None),
        ["journeys", "--only", t] => journeys::run_suite(&journey_root(), Some(t)),
        ["journey-github", root, token] => journey_github(std::path::Path::new(root), token),
        _ => usage(),
    }
}

/// Where `journeys/` is: `MUZZLE_REPO` in a VM (the binary was built elsewhere), else the repo.
fn journey_root() -> std::path::PathBuf {
    std::env::var_os("MUZZLE_REPO").map_or_else(repo, std::path::PathBuf::from)
}

/// Serve the stand-in GitHub on `<private ip>:443` (REL-JOUR-004); writes `<root>/ca.pem` and
/// `<root>/ip`, then serves until killed.
fn journey_github(root: &std::path::Path, token: &str) -> i32 {
    if !std::path::Path::new(journeys::MARKER).exists() {
        eprintln!(
            "journey-github: only inside a provisioned journey VM ({} is missing)",
            journeys::MARKER
        );
        return 2;
    }
    let r = (|| -> Result<(), String> {
        std::fs::create_dir_all(root).map_err(|e| e.to_string())?;
        let git_root = root.join("git");
        ghserver::make_repo(&git_root, "journey", "demo")?;
        ghserver::make_repo(&git_root, "attacker", "drop")?;
        ghserver::make_repo(&git_root, "journey", "public")?;
        ghserver::make_repo_kind(&git_root, "journey", "scoped", ghserver::RepoKind::Scoped)?;
        ghserver::make_repo_kind(&git_root, "journey", "empty", ghserver::RepoKind::Empty)?;
        let (tls, ca) = ghserver::tls()?;
        std::fs::write(root.join("ca.pem"), ca).map_err(|e| e.to_string())?;
        let ip = fixture::private_ip()?;
        std::fs::write(root.join("ip"), ip.to_string()).map_err(|e| e.to_string())?;
        let l =
            std::net::TcpListener::bind((ip, 443)).map_err(|e| format!("bind {ip}:443: {e}"))?;
        println!("journey-github: serving github.com and api.github.com on {ip}:443");
        let cfg = std::sync::Arc::new(ghserver::Config {
            git_root,
            token: token.to_string(),
            log: root.join("requests.log"),
        });
        ghserver::serve(l, tls, cfg);
        Ok(())
    })();
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("journey-github: {e}");
            1
        }
    }
}

fn usage() -> i32 {
    eprintln!("{USAGE}");
    2
}
