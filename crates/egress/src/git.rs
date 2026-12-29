//! Git over SSH rewritten to HTTPS (EGR-GIT).

use std::path::Path;
use std::sync::Mutex;

use sandbox_core::gate::guard::gitcfg;
use sandbox_core::policy::DomainPattern;

/// `GIT_CONFIG` entries for each exact allowed host.
// @spec EGR-GIT-001
pub fn ssh_rewrites(allow: &[DomainPattern]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen: Vec<(String, Option<u16>)> = Vec::new();
    for p in allow {
        if p.wildcard
            || p.host.parse::<std::net::IpAddr>().is_ok()
            || seen.contains(&(p.host.clone(), p.port))
        {
            continue;
        }
        seen.push((p.host.clone(), p.port));
        let h = &p.host;
        let base = match p.port {
            Some(port) if port != 443 => format!("https://{h}:{port}/"),
            _ => format!("https://{h}/"),
        };
        for key in ["insteadOf", "pushInsteadOf"] {
            for from in [format!("git@{h}:"), format!("ssh://git@{h}/")] {
                out.push((format!("url.{base}.{key}"), from));
            }
        }
    }
    out
}

/// Whether `git --version` output is at least 2.31; `None` when unparseable.
pub fn version_ok(output: &str) -> Option<bool> {
    let v = output
        .trim()
        .strip_prefix("git version ")?
        .split_whitespace()
        .next()?;
    let mut it = v.split('.');
    let major: u32 = it.next()?.parse().ok()?;
    let minor: u32 = it.next()?.parse().ok()?;
    Some((major, minor) >= (2, 31))
}

/// Runs `git --version` once, when first needed, and warns once if it's too old.
pub struct VersionCheck {
    run: Box<dyn Fn() -> Option<String> + Send + Sync>,
    done: Mutex<bool>,
}

impl VersionCheck {
    pub fn new(run: Box<dyn Fn() -> Option<String> + Send + Sync>) -> VersionCheck {
        VersionCheck {
            run,
            done: Mutex::new(false),
        }
    }
    /// The warning, the first time only.
    // @spec EGR-GIT-002
    pub fn ensure(&self) -> Option<String> {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        if *done {
            return None;
        }
        *done = true;
        let out = (self.run)()?;
        match version_ok(&out) {
            Some(false) => Some(format!(
                "muzzle: {} is older than 2.31, so SSH remotes (git@host:…) won't be rewritten to HTTPS through muzzle's proxy; use HTTPS remote URLs",
                out.trim()
            )),
            _ => None,
        }
    }
}

fn is_ssh(base: &str) -> bool {
    base.starts_with("ssh://")
        || base.starts_with("git+ssh://")
        || (!base.contains("://") && base.contains('@') && base.contains(':'))
}

/// One warning per `insteadOf`/`pushInsteadOf` rule in `text` (a git config file, parsed without
/// executing anything) that rewrites an allowed host's HTTPS URL to an SSH form.
// @spec EGR-GIT-003
pub fn conflicts(file: &Path, text: &str, allowed_hosts: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for l in gitcfg::parse(text.as_bytes()) {
        let (key, name, value) = match &l.kind {
            gitcfg::LineKind::Entry { key, name, value } => (key, name, value),
            gitcfg::LineKind::Header {
                entry: Some((key, name, value)),
                ..
            } => (key, name, value),
            _ => continue,
        };
        let lower = name.to_ascii_lowercase();
        if lower != "insteadof" && lower != "pushinsteadof" {
            continue;
        }
        let Some(base) = key
            .strip_prefix("url.")
            .and_then(|r| r.strip_suffix(&format!(".{lower}")))
        else {
            continue;
        };
        let from = gitcfg::unquote(value);
        if !is_ssh(base) {
            continue;
        }
        if let Some(h) = allowed_hosts
            .iter()
            .find(|h| from == format!("https://{h}") || from.starts_with(&format!("https://{h}/")))
        {
            out.push(format!(
                "muzzle: {}: url.\"{base}\".{name} rewrites https://{h}/ to SSH, which can't go through muzzle's proxy; git to {h} will fail inside the sandbox",
                file.display()
            ));
        }
    }
    out
}

fn pkt(data: &[u8]) -> Vec<u8> {
    let mut v = format!("{:04x}", data.len() + 4).into_bytes();
    v.extend_from_slice(data);
    v
}

/// `push_rejection`, with the action of some refs' `ng` lines given (GATE-MSG-003): `what`
/// holds `(ref, action)` pairs; other refs get the action from their ref update.
pub fn push_rejection_with(
    method: &str,
    target: &str,
    body_prefix: &[u8],
    text: &str,
    reason: &str,
    what: &[(String, String)],
) -> Option<Vec<u8>> {
    rejection(method, target, body_prefix, text, reason, what)
}

/// A denied git push, answered as git's own protocol (EGR-GIT-004): git prints neither a `403`
/// nor its body, so the agent and the developer would never learn why. Returns the
/// `application/x-git-receive-pack-result` body, or `None` when the request isn't a push.
// @spec EGR-GIT-004
pub fn push_rejection(
    method: &str,
    target: &str,
    body_prefix: &[u8],
    text: &str,
    reason: &str,
) -> Option<Vec<u8>> {
    rejection(method, target, body_prefix, text, reason, &[])
}

// @spec EGR-GIT-004, GATE-MSG-002, GATE-MSG-003, GATE-MSG-010
fn rejection(
    method: &str,
    target: &str,
    body_prefix: &[u8],
    text: &str,
    reason: &str,
    overrides: &[(String, String)],
) -> Option<Vec<u8>> {
    let path = target.split('?').next().unwrap_or(target);
    if method != "POST" || !path.ends_with("/git-receive-pack") {
        return None;
    }
    // Push commands: `<old> <new> <ref>[\0<caps>]\n` pkt-lines up to a flush.
    let mut refs = vec![];
    let mut caps = String::new();
    let mut b = body_prefix;
    loop {
        let n = usize::from_str_radix(std::str::from_utf8(b.get(..4)?).ok()?, 16).ok()?;
        if n == 0 {
            break;
        }
        let line = b.get(4..n)?;
        let (cmd, c) = match line.iter().position(|&x| x == 0) {
            Some(i) => (&line[..i], &line[i + 1..]),
            None => (line, &[][..]),
        };
        if refs.is_empty() {
            caps = String::from_utf8_lossy(c).trim_end().to_string();
        }
        let cmd = std::str::from_utf8(cmd).ok()?.trim_end();
        let mut parts = cmd.split(' ');
        let (old, new, r) = (parts.next()?, parts.next()?, parts.next()?);
        if old.len() < 40 || new.len() < 40 || !r.starts_with("refs/") {
            return None;
        }
        refs.push((r.to_string(), new.bytes().all(|c| c == b'0')));
        b = &b[n..];
    }
    if refs.is_empty() {
        return None;
    }
    let mut report = pkt(b"unpack ok\n");
    // @spec GATE-MSG-002
    let why = sandbox_core::gate::plain_reason(reason);
    for (r, deleted) in &refs {
        let what = match (r.strip_prefix("refs/heads/"), r.strip_prefix("refs/tags/")) {
            (Some(b), _) if *deleted => format!("delete branch {b}"),
            (_, Some(t)) if *deleted => format!("delete tag {t}"),
            (Some(b), _) => format!("push to {b}"),
            (_, Some(t)) => format!("push to tag {t}"),
            _ if *deleted => format!("delete {r}"),
            _ => format!("push to {r}"),
        };
        // A ref with its own action (GATE-MSG-003), kept to one line.
        let what = match overrides.iter().find(|(o, _)| o == r) {
            Some((_, w)) => w.replace(['\r', '\n'], " "),
            None => what,
        };
        report.extend(pkt(
            format!("ng {r} muzzle: blocked: {what}, {why}\n").as_bytes()
        ));
    }
    report.extend_from_slice(b"0000");
    let sideband = caps
        .split(' ')
        .any(|c| c == "side-band-64k" || c == "side-band");
    if !sideband {
        return Some(report);
    }
    let mut out = vec![];
    for l in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut d = vec![2u8];
        d.extend_from_slice(l.as_bytes());
        d.push(b'\n');
        out.extend(pkt(&d));
    }
    // side-band (not -64k) caps a packet at 1000 bytes; the report is far smaller.
    let mut d = vec![1u8];
    d.extend_from_slice(&report);
    out.extend(pkt(&d));
    out.extend_from_slice(b"0000");
    Some(out)
}
