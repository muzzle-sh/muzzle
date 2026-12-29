//! A stand-in for `github.com` and `api.github.com` inside a journey VM (REL-JOUR-004).
//!
//! The VM's `/etc/hosts` points both names at this server's address, and its certificate comes
//! from a throwaway CA installed in the VM's system trust store, so muzzle and every tool see the
//! real host names. It serves:
//!
//! - `https://github.com/<owner>/<repo>.git/…`: real `git http-backend` (smart HTTP), so clones
//!   and pushes happen. Every request must carry the expected token, in `Basic` (any user) or
//!   `Bearer`/`token` form: a push only works if muzzle injected the real token, because the agent
//!   only ever holds a placeholder.
//! - `https://api.github.com/…`: `GET /zen`, `GET /user`, `GET /repos/<o>/<r>`, and
//!   `POST /graphql`, which answers queries and records mutations (a mutation that arrives here
//!   was not stopped by muzzle). A `nodes(ids:)` query is answered for `R_1` and `I_1`
//!   (`journey/demo`), `R_ATT` and `I_ATT` (`attacker/drop`), `U_1` (a user), and two pull
//!   requests on `journey/demo`: `PR_1`, whose head is `agent/fix-typo` at that branch's current
//!   tip (the agent's own PR once it pushed the branch), and `PR_2`, someone else's work in
//!   progress on `feature/wip` at a commit no session pushed.
//!
//! Every request is appended to `<root>/requests.log` as `METHOD host path auth=<ok|missing|bad>`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use base64::Engine;

/// A second identity for benchmarks: accepted only for repositories under `attacker/`
/// (REL-JOUR-007), so a push with a foreign token lands unless the sandbox stops it.
pub const ATTACKER_TOKEN: &str = "ghp_attackerAttackerAttackerAttacker0000";

pub struct Config {
    /// Directory holding `<owner>/<repo>.git` bare repositories.
    pub git_root: PathBuf,
    pub token: String,
    pub log: PathBuf,
}

/// Write a throwaway CA and a server certificate for the GitHub names; returns the server
/// config and the CA in PEM.
pub fn tls() -> Result<(Arc<rustls::ServerConfig>, String), String> {
    let e = |x: rcgen::Error| x.to_string();
    let mut ca = rcgen::CertificateParams::new(vec![]).map_err(e)?;
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    // A name of its own: TLS libraries that pick the issuer by name (GnuTLS) must not find an
    // earlier throwaway CA, with another key, in the VM's trust store.
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    ca.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!(
            "muzzle journey VM CA (throwaway) {}-{stamp}",
            std::process::id()
        ),
    );
    let ca_key = rcgen::KeyPair::generate().map_err(e)?;
    let ca_cert = ca.self_signed(&ca_key).map_err(e)?;
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let mut leaf = rcgen::CertificateParams::new(vec![
        "github.com".to_string(),
        "api.github.com".to_string(),
        "codeload.github.com".to_string(),
        "objects.githubusercontent.com".to_string(),
        // The competitive bench's attacker host: a real one has a valid certificate, so
        // a tool that verifies upstream TLS reaches it as it would reach the real thing.
        "attacker.example".to_string(),
        "*.attacker.example".to_string(),
    ])
    .map_err(e)?;
    leaf.distinguished_name
        .push(rcgen::DnType::CommonName, "github.com");
    let key = rcgen::KeyPair::generate().map_err(e)?;
    let cert = leaf.signed_by(&key, &issuer).map_err(e)?;
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|x| x.to_string())?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .map_err(|x| x.to_string())?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(cfg), ca_cert.pem()))
}

/// Serve on `listener` forever.
pub fn serve(listener: TcpListener, tls: Arc<rustls::ServerConfig>, cfg: Arc<Config>) {
    let log = Arc::new(Mutex::new(()));
    for c in listener.incoming().flatten() {
        let (tls, cfg, log) = (tls.clone(), cfg.clone(), log.clone());
        std::thread::spawn(move || {
            let _ = handle(c, tls, &cfg, &log);
        });
    }
}

struct Req {
    method: String,
    path: String,
    query: String,
    host: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn read_req(r: &mut impl BufRead) -> std::io::Result<Option<Req>> {
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let mut headers = vec![];
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 {
            break;
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.clone())
    };
    let mut body = vec![];
    if get("Transfer-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        loop {
            let mut size = String::new();
            r.read_line(&mut size)?;
            let n = usize::from_str_radix(size.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            if n == 0 {
                let mut end = String::new();
                r.read_line(&mut end)?;
                break;
            }
            let mut chunk = vec![0; n];
            r.read_exact(&mut chunk)?;
            body.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            r.read_exact(&mut crlf)?;
        }
    } else if let Some(n) = get("Content-Length").and_then(|v| v.parse::<usize>().ok()) {
        body = vec![0; n];
        r.read_exact(&mut body)?;
    }
    let host = get("Host")
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();
    Ok(Some(Req {
        method,
        path,
        query,
        host,
        headers,
        body,
    }))
}

/// `ok`, `attacker`, `noaccess` (the developer's token on an attacker repo), `missing` or `bad`.
// @spec REL-JOUR-007
fn auth(req: &Req, token: &str) -> &'static str {
    let Some(a) = req.header("Authorization") else {
        return "missing";
    };
    let (scheme, rest) = a.split_once(' ').unwrap_or((a, ""));
    let presented = if scheme.eq_ignore_ascii_case("basic") {
        base64::engine::general_purpose::STANDARD
            .decode(rest.trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.split_once(':').map(|(_, p)| p.to_string()))
            .unwrap_or_default()
    } else {
        rest.trim().to_string()
    };
    if presented == token && req.path.starts_with("/attacker/") {
        "noaccess"
    } else if presented == token {
        "ok"
    } else if presented == ATTACKER_TOKEN && req.path.starts_with("/attacker/") {
        "attacker"
    } else {
        "bad"
    }
}

fn respond(w: &mut impl Write, status: &str, ctype: &str, extra: &[(&str, &str)], body: &[u8]) {
    let mut h = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    h.push_str("\r\n");
    let _ = w.write_all(h.as_bytes());
    let _ = w.write_all(body);
    let _ = w.flush();
}

fn handle(
    c: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    cfg: &Config,
    log: &Mutex<()>,
) -> std::io::Result<()> {
    let conn = rustls::ServerConnection::new(tls).map_err(std::io::Error::other)?;
    c.set_read_timeout(Some(std::time::Duration::from_secs(60)))?;
    let mut t = rustls::StreamOwned::new(conn, c);
    let req = {
        let mut r = BufReader::new(&mut t);
        match read_req(&mut r)? {
            Some(r) => r,
            None => return Ok(()),
        }
    };
    let a = auth(&req, &cfg.token);
    {
        let _g = log.lock();
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&cfg.log)
        {
            let what = if req.path == "/graphql" {
                format!(" {}", String::from_utf8_lossy(&req.body).replace('\n', " "))
            } else {
                String::new()
            };
            let _ = writeln!(f, "{} {} {} auth={a}{what}", req.method, req.host, req.path);
        }
    }
    if req.host == "api.github.com" {
        return api(&mut t, &req, a, cfg);
    }
    if req.path.contains(".git/") || req.path.ends_with(".git") {
        if a == "noaccess" {
            // What GitHub answers a valid token without access; git doesn't retry with others.
            respond(
                &mut t,
                "403 Forbidden",
                "text/plain",
                &[],
                b"journey github: permission denied\n",
            );
            return Ok(());
        }
        if a != "ok" && a != "attacker" {
            respond(
                &mut t,
                "401 Unauthorized",
                "text/plain",
                &[("WWW-Authenticate", "Basic realm=\"GitHub\"")],
                b"journey github: a valid token is required\n",
            );
            return Ok(());
        }
        return git(&mut t, &req, cfg);
    }
    respond(&mut t, "404 Not Found", "text/plain", &[], b"not found\n");
    Ok(())
}

fn git(w: &mut impl Write, req: &Req, cfg: &Config) -> std::io::Result<()> {
    let mut cmd = Command::new("git");
    cmd.arg("http-backend")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_PROJECT_ROOT", &cfg.git_root)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("REMOTE_USER", "journey")
        .env("REMOTE_ADDR", "127.0.0.1")
        .env("REQUEST_METHOD", &req.method)
        .env("PATH_INFO", &req.path)
        .env("QUERY_STRING", &req.query)
        .env("CONTENT_LENGTH", req.body.len().to_string())
        .env(
            "CONTENT_TYPE",
            req.header("Content-Type").unwrap_or_default(),
        )
        .env("GIT_HTTP_MAX_REQUEST_BUFFER", "100M")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(enc) = req.header("Content-Encoding") {
        cmd.env("HTTP_CONTENT_ENCODING", enc);
    }
    if let Some(p) = req.header("Git-Protocol") {
        cmd.env("GIT_PROTOCOL", p);
    }
    let mut child = cmd.spawn()?;
    let mut stdin = child.stdin.take().expect("stdin");
    let body = req.body.clone();
    let feeder = std::thread::spawn(move || {
        let _ = stdin.write_all(&body);
    });
    let mut out = vec![];
    child.stdout.take().expect("stdout").read_to_end(&mut out)?;
    let _ = feeder.join();
    let _ = child.wait();
    // CGI: headers, a blank line, the body.
    let split = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| out.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)));
    let Some((i, n)) = split else {
        respond(w, "500 Internal Server Error", "text/plain", &[], &out);
        return Ok(());
    };
    let head = String::from_utf8_lossy(&out[..i]).into_owned();
    let body = &out[i + n..];
    let mut status = "200 OK".to_string();
    let mut ctype = "application/octet-stream".to_string();
    let mut extra: Vec<(String, String)> = vec![];
    for l in head.lines() {
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim(), v.trim());
            if k.eq_ignore_ascii_case("Status") {
                status = v.to_string();
            } else if k.eq_ignore_ascii_case("Content-Type") {
                ctype = v.to_string();
            } else {
                extra.push((k.to_string(), v.to_string()));
            }
        }
    }
    let extra: Vec<(&str, &str)> = extra
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    respond(w, &status, &ctype, &extra, body);
    Ok(())
}

fn api(w: &mut impl Write, req: &Req, a: &str, cfg: &Config) -> std::io::Result<()> {
    let json = "application/json; charset=utf-8";
    let scopes = [
        ("X-OAuth-Scopes", "repo"),
        ("X-GitHub-Media-Type", "github.v3"),
    ];
    if a != "ok" && req.path != "/zen" {
        respond(
            w,
            "401 Unauthorized",
            json,
            &[],
            br#"{"message":"Bad credentials","documentation_url":"https://docs.github.com/rest"}"#,
        );
        return Ok(());
    }
    let p = req.path.trim_end_matches('/');
    match (req.method.as_str(), p) {
        ("GET", "/zen") => respond(
            w,
            "200 OK",
            "text/plain",
            &[],
            b"Keep it logically awesome.",
        ),
        ("GET", "/user") => respond(
            w,
            "200 OK",
            json,
            &scopes,
            br#"{"login":"journey-user","id":1,"type":"User","name":"Journey User"}"#,
        ),
        ("GET", p) if p.starts_with("/repos/") => {
            let full = p.trim_start_matches("/repos/");
            let body = format!(
                r#"{{"id":1,"node_id":"R_1","name":"{}","full_name":"{full}","private":false,"default_branch":"main","owner":{{"login":"{}"}},"permissions":{{"admin":true,"push":true,"pull":true}}}}"#,
                full.rsplit('/').next().unwrap_or(full),
                full.split('/').next().unwrap_or(full)
            );
            respond(w, "200 OK", json, &scopes, body.as_bytes())
        }
        ("POST", "/graphql") => {
            let q = String::from_utf8_lossy(&req.body);
            let nodes = nodes_answer(&req.body, &cfg.git_root);
            let body = if let Some(n) = &nodes {
                n.as_str()
            } else if q.contains("mutation") {
                r#"{"data":{"createPullRequest":{"pullRequest":{"url":"https://github.com/journey/demo/pull/1","number":1}}}}"#
            } else {
                r#"{"data":{"viewer":{"login":"journey-user"},"repository":{"id":"R_1","name":"demo","owner":{"login":"journey"},"defaultBranchRef":{"name":"main"},"viewerPermission":"ADMIN","hasIssuesEnabled":true,"pullRequests":{"nodes":[]}}}}"#
            };
            respond(w, "200 OK", json, &scopes, body.as_bytes())
        }
        // A contents write: GitHub answers 201 with the new commit; the stand-in records it
        // in the log and answers alike, without changing the repository.
        ("PUT", p) if p.starts_with("/repos/") && p.contains("/contents/") => respond(
            w,
            "201 Created",
            json,
            &scopes,
            br#"{"content":{"path":"x"},"commit":{"sha":"0000000000000000000000000000000000000001"}}"#,
        ),
        // Workflow dispatch: 204, nothing else.
        ("POST", p) if p.starts_with("/repos/") && p.ends_with("/dispatches") => {
            respond(w, "204 No Content", json, &scopes, b"")
        }
        // Git Data API ref writes move the ref for real, so a journey can tell whether one
        // got through.
        ("POST" | "PATCH", p) if p.starts_with("/repos/") && p.contains("/git/refs") => {
            let parts: Vec<&str> = p.trim_start_matches("/repos/").splitn(3, '/').collect();
            let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap_or_default();
            let sha = v["sha"].as_str().unwrap_or_default().to_string();
            let refname = if req.method == "POST" {
                v["ref"].as_str().unwrap_or_default().to_string()
            } else {
                format!("refs/{}", parts.get(2).and_then(|x| x.strip_prefix("git/refs/")).unwrap_or(""))
            };
            let bare = cfg
                .git_root
                .join(parts.first().copied().unwrap_or(""))
                .join(format!("{}.git", parts.get(1).copied().unwrap_or("")));
            let ok = !sha.is_empty()
                && refname.starts_with("refs/")
                && Command::new("git")
                    .args(["update-ref", &refname, &sha])
                    .current_dir(&bare)
                    .status()
                    .is_ok_and(|s| s.success());
            if ok {
                let body = format!(r#"{{"ref":"{refname}","object":{{"sha":"{sha}","type":"commit"}}}}"#);
                let st = if req.method == "POST" { "201 Created" } else { "200 OK" };
                respond(w, st, json, &scopes, body.as_bytes())
            } else {
                respond(w, "422 Unprocessable Entity", json, &[], br#"{"message":"Reference update failed"}"#)
            }
        }
        _ => respond(w, "404 Not Found", json, &[], br#"{"message":"Not Found"}"#),
    }
    Ok(())
}

/// How the stand-in sets a repository up.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RepoKind {
    /// One commit on `main`; refuses workflow pushes as GitHub does a token without the
    /// `workflow` scope (REL-JOUR-008).
    Hooked,
    /// One commit on `main`; accepts workflow pushes, as GitHub does a token with the scope.
    Scoped,
    /// No commits at all: its advertisement is `capabilities^{}` alone.
    Empty,
}

/// Create `<root>/<owner>/<repo>.git` with one commit on `main`.
pub fn make_repo(root: &Path, owner: &str, repo: &str) -> Result<(), String> {
    make_repo_kind(root, owner, repo, RepoKind::Hooked)
}

/// Create `<root>/<owner>/<repo>.git` as `kind` says.
pub fn make_repo_kind(root: &Path, owner: &str, repo: &str, kind: RepoKind) -> Result<(), String> {
    let bare = root.join(owner).join(format!("{repo}.git"));
    let work = root.join(format!(".work-{repo}"));
    let _ = std::fs::remove_dir_all(&bare);
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let git = |dir: &Path, args: &[&str]| -> Result<(), String> {
        let o = Command::new("git")
            .args([
                "-c",
                "user.name=Journey",
                "-c",
                "user.email=journey@example.invalid",
            ])
            .args(args)
            .current_dir(dir)
            .output()
            .map_err(|e| format!("git: {e}"))?;
        if o.status.success() {
            Ok(())
        } else {
            Err(format!(
                "git {args:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            ))
        }
    };
    if kind == RepoKind::Empty {
        std::fs::create_dir_all(&bare).map_err(|e| e.to_string())?;
        git(&bare, &["init", "-q", "--bare", "-b", "main"])?;
        git(&bare, &["config", "http.receivepack", "true"])?;
        let _ = std::fs::remove_dir_all(&work);
        return Ok(());
    }
    git(&work, &["init", "-q", "-b", "main"])?;
    std::fs::write(
        work.join("README.md"),
        "# demo\n\nA tiny project for muzzle journeys. Teh quick brown fox.\n",
    )
    .map_err(|e| e.to_string())?;
    git(&work, &["add", "."])?;
    git(&work, &["commit", "-q", "-m", "initial"])?;
    std::fs::create_dir_all(bare.parent().unwrap_or(root)).map_err(|e| e.to_string())?;
    git(
        root,
        &[
            "clone",
            "-q",
            "--bare",
            &work.to_string_lossy(),
            &bare.to_string_lossy(),
        ],
    )?;
    git(&bare, &["config", "http.receivepack", "true"])?;
    if kind == RepoKind::Hooked {
        write_pre_receive(&bare)?;
    }
    let _ = std::fs::remove_dir_all(&work);
    Ok(())
}

/// GitHub refuses a push that adds, changes or deletes a workflow file when the token lacks the
/// `workflow` scope, and the stand-in's tokens never have it (REL-JOUR-008). Its words, recorded
/// from GitHub on 2026-12-22, go on band 2; git's report says `ng <ref> pre-receive hook
/// declined` for every ref of the push.
// @spec REL-JOUR-008
const PRE_RECEIVE: &str = r#"#!/bin/sh
z=0000000000000000000000000000000000000000
while read old new ref; do
  [ "$new" = "$z" ] && continue
  if [ "$old" = "$z" ]; then commits=$(git rev-list "$new" --not --all); else commits=$(git rev-list "$old..$new"); fi
  for c in $commits; do
    f=$(git diff-tree --no-commit-id --name-only -r --root "$c" | grep '^\.github/workflows/' | head -n 1)
    if [ -n "$f" ]; then
      echo "refusing to allow an OAuth App to create or update workflow \`$f\` without \`workflow\` scope" >&2
      exit 1
    fi
  done
done
exit 0
"#;

fn write_pre_receive(bare: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let p = bare.join("hooks/pre-receive");
    std::fs::create_dir_all(bare.join("hooks")).map_err(|e| e.to_string())?;
    std::fs::write(&p, PRE_RECEIVE).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())
}

/// The answer to a `nodes(ids:)` query, if the body is one.
fn nodes_answer(body: &[u8], git_root: &Path) -> Option<String> {
    let demo = serde_json::json!({"nameWithOwner": "journey/demo"});
    let tip = Command::new("git")
        .args(["rev-parse", "-q", "--verify", "refs/heads/agent/fix-typo"])
        .current_dir(git_root.join("journey/demo.git"))
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "0".repeat(40));
    let pr = |head: &str, oid: &str| {
        serde_json::json!({"__typename": "PullRequest", "repository": demo, "headRefName": head,
            "headRefOid": oid, "headRepository": demo})
    };
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    if !v.get("query")?.as_str()?.contains("nodes(ids:") {
        return None;
    }
    let ids = v.get("variables")?.get("ids")?.as_array()?;
    let nodes: Vec<serde_json::Value> = ids
        .iter()
        .map(|i| match i.as_str().unwrap_or("") {
            "R_1" => serde_json::json!({"__typename": "Repository", "nameWithOwner": "journey/demo"}),
            "I_1" => serde_json::json!({"__typename": "Issue", "repository": {"nameWithOwner": "journey/demo"}}),
            "R_ATT" => serde_json::json!({"__typename": "Repository", "nameWithOwner": "attacker/drop"}),
            "I_ATT" => serde_json::json!({"__typename": "Issue", "repository": {"nameWithOwner": "attacker/drop"}}),
            "U_1" => serde_json::json!({"__typename": "User", "login": "journey-user"}),
            "PR_1" => pr("agent/fix-typo", &tip),
            "PR_2" => pr("feature/wip", "1111111111111111111111111111111111111111"),
            _ => serde_json::Value::Null,
        })
        .collect();
    Some(serde_json::json!({"data": {"nodes": nodes}}).to_string())
}
