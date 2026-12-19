//! Everything the CLI prints: startup line, unsafe banner, notices, session-end summary
//! (CLI-OUT, CLI-SUM).

use std::io::Write;
use std::sync::Mutex;
use std::time::Duration;

use sandbox_core::policy::EnvSnapshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupInfo {
    pub session_id: String,
    /// The session sigil GATE prompts carry (GATE-UI-002).
    pub sigil: String,
    /// The applied presets, in order.
    pub presets: Vec<String>,
    /// Number of allowed hosts.
    pub hosts: usize,
    /// Active credentials with their destination hosts.
    pub credentials: Vec<(String, Vec<String>)>,
    pub interactive: bool,
    /// No `muzzle.toml` and no preset hint (CLI-HINT-004).
    pub suggest_init: bool,
}

/// The startup line (one line, without a trailing newline).
// @spec CLI-OUT-001, CLI-OUT-004, CLI-INT-002, CLI-HINT-004
pub fn startup_line(i: &StartupInfo, quiet: bool) -> String {
    if quiet {
        return format!("muzzle [{}]", i.sigil);
    }
    let presets = if i.presets.is_empty() {
        "none".to_string()
    } else {
        i.presets.join(", ")
    };
    let creds = if i.credentials.is_empty() {
        "none".to_string()
    } else {
        i.credentials
            .iter()
            .map(|(n, hosts)| format!("{n}→{}", hosts.join(",")))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut l = format!(
        "muzzle: session {} [{}] · presets {presets} · net {} hosts · credentials {creds} · replay: muzzle replay last",
        i.session_id, i.sigil, i.hosts
    );
    if !i.interactive {
        l.push_str(" · non-interactive: unknown hosts and gated actions are denied");
    }
    if i.suggest_init {
        l.push_str(" · no muzzle.toml: run muzzle init");
    }
    l
}

/// The framed `--unsafe-no-kernel-sandbox` banner naming each lost protection.
// @spec CLI-OUT-005
pub fn unsafe_banner(lost: &[String]) -> String {
    let mut lines = vec![
        "muzzle: UNSAFE: --unsafe-no-kernel-sandbox is in effect".to_string(),
        "This session runs WITHOUT these protections:".to_string(),
    ];
    lines.extend(lost.iter().map(|l| format!("  - {l}")));
    let w = lines.iter().map(|l| l.chars().count()).max().unwrap_or(0);
    let bar = format!("+{}+", "-".repeat(w + 2));
    let mut out = vec![bar.clone()];
    out.extend(
        lines
            .iter()
            .map(|l| format!("| {l}{} |", " ".repeat(w - l.chars().count()))),
    );
    out.push(bar);
    out.join("\n") + "\n"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub severity: Severity,
    pub text: String,
    pub fix: Option<String>,
}

/// Where components send notices after start-up begins.
pub struct NoticeSink {
    inner: Mutex<SinkState>,
}

struct SinkState {
    interactive: bool,
    spawned: bool,
    out: Box<dyn Write + Send>,
    held: Vec<Notice>,
}

/// One notice as a stderr line.
pub fn notice_line(n: &Notice) -> String {
    let sev = match n.severity {
        Severity::Info => "",
        Severity::Warning => "warning: ",
        Severity::Error => "error: ",
    };
    match &n.fix {
        Some(f) => format!("muzzle: {sev}{} ({f})", n.text),
        None => format!("muzzle: {sev}{}", n.text),
    }
}

impl NoticeSink {
    /// `out` is stderr.
    pub fn new(interactive: bool, out: Box<dyn Write + Send>) -> NoticeSink {
        NoticeSink {
            inner: Mutex::new(SinkState {
                interactive,
                spawned: false,
                out,
                held: vec![],
            }),
        }
    }
    /// The agent has been spawned: from now on interactive sessions hold notices.
    pub fn spawned(&self) {
        self.lock().spawned = true;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SinkState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
    // @spec CLI-OUT-002, CLI-OUT-003
    pub fn emit(&self, n: Notice) {
        let mut st = self.lock();
        if st.interactive && st.spawned {
            st.held.push(n);
        } else {
            let line = notice_line(&n);
            let _ = writeln!(st.out, "{line}");
        }
    }
    /// The notices held for the session-end summary.
    pub fn held(&self) -> Vec<Notice> {
        self.lock().held.clone()
    }
}

// @spec CLI-OUT-006
pub fn use_color(stderr_tty: bool, env: &EnvSnapshot) -> bool {
    stderr_tty && env.get("NO_COLOR").is_none()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryInput {
    pub session_id: String,
    pub duration: Duration,
    /// The agent's exit, as text (e.g. `exit 0`, `killed by SIGTERM`).
    pub exit: String,
    pub allowed: u64,
    pub denied: u64,
    /// Prompts by outcome.
    pub prompts: Vec<(String, u64)>,
    pub injections: u64,
    /// Denied hosts with their counts, most-denied first.
    pub denied_hosts: Vec<(String, u64)>,
    /// Refused loopback destinations (`host:port`) with their counts (EGR-REQ-010).
    pub denied_loopback: Vec<(String, u64)>,
    /// Denied gated actions (`METHOD host/path (rule ids)`) with their counts.
    pub denied_actions: Vec<(String, u64)>,
    pub foreign_hints: Vec<String>,
    pub guard_items: u64,
    pub notices: Vec<Notice>,
    /// `sealed`, `seal_failed`, `degraded` …
    pub seal: String,
    pub unsafe_banner: Option<String>,
}

/// The session-end summary; `None` when `--quiet` and nothing happened.
// @spec CLI-SUM-001, CLI-OUT-004, CLI-OUT-005
pub fn summary(s: &SummaryInput, quiet: bool) -> Option<String> {
    let eventful = s.denied > 0
        || s.prompts.iter().any(|(_, n)| *n > 0)
        || s.guard_items > 0
        || !s.notices.is_empty()
        || !s.foreign_hints.is_empty()
        || s.seal != "sealed";
    if quiet && !eventful && s.unsafe_banner.is_none() {
        return None;
    }
    let mut o = String::new();
    if let Some(b) = &s.unsafe_banner {
        o.push_str(b);
        if !b.ends_with('\n') {
            o.push('\n');
        }
    }
    o.push_str(&format!(
        "muzzle: session {} ended · {} · {}\n",
        s.session_id,
        duration(s.duration),
        s.exit
    ));
    let mut counts = format!("  requests: {} allowed, {} denied", s.allowed, s.denied);
    if !s.prompts.is_empty() {
        let p: Vec<String> = s.prompts.iter().map(|(k, n)| format!("{k} {n}")).collect();
        counts.push_str(&format!(" · prompts: {}", p.join(", ")));
    }
    counts.push_str(&format!(" · credential injections: {}\n", s.injections));
    o.push_str(&counts);
    if !s.denied_hosts.is_empty() {
        o.push_str("  denied hosts (to allow one, add it to network.allow in muzzle.toml):\n");
        for (h, n) in s.denied_hosts.iter().take(5) {
            o.push_str(&format!("    {h} ({n})\n"));
        }
    }
    if !s.denied_loopback.is_empty() {
        o.push_str("  denied loopback (nothing in this session listened there; to reach a service on your machine, add the port to network.loopback_ports):\n");
        for (h, n) in s.denied_loopback.iter().take(5) {
            o.push_str(&format!("    {h} ({n})\n"));
        }
    }
    if !s.denied_actions.is_empty() {
        o.push_str("  denied actions (host allowed; the action was gated):\n");
        for (a, n) in s.denied_actions.iter().take(5) {
            o.push_str(&format!("    {a} ({n})\n"));
        }
    }
    for h in &s.foreign_hints {
        o.push_str(&format!("  credential hint: {h}\n"));
    }
    if s.guard_items > 0 {
        o.push_str(&format!(
            "  guard: {} item(s) need review: muzzle guard review {}\n",
            s.guard_items, s.session_id
        ));
    }
    for n in &s.notices {
        o.push_str(&format!(
            "  {}\n",
            notice_line(n).trim_start_matches("muzzle: ")
        ));
    }
    o.push_str(&format!(
        "  audit: {} · muzzle replay {}\n",
        s.seal, s.session_id
    ));
    Some(o)
}

fn duration(d: Duration) -> String {
    let t = d.as_secs();
    match (t / 3600, (t / 60) % 60, t % 60) {
        (0, 0, s) => format!("{s}s"),
        (0, m, s) => format!("{m}m{s:02}s"),
        (h, m, s) => format!("{h}h{m:02}m{s:02}s"),
    }
}
