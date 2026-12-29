//! A session's section, status detail and attention items (DASH-STAT).

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use super::proto::{AttentionItem, Section};

/// The window for "Working" signals (DASH-STAT-001).
pub const WORKING_WINDOW: Duration = Duration::from_secs(10);
/// The CPU share above which the tree counts as working (DASH-STAT-001).
pub const CPU_SHARE: f64 = 0.02;
/// A burst: this many denials with one key within the window (DASH-STAT-005).
pub const BURST_COUNT: usize = 3;
pub const BURST_WINDOW: Duration = Duration::from_secs(60);
/// The longest process name shown in the detail (DASH-STAT-003).
pub const NAME_CAP: usize = 40;

/// What a denial counts toward (DASH-STAT-005).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DenialKey {
    Rule(String),
    Host(String),
}

/// An unresolved guard item of the session's own, with its reason (DASH-STAT-006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardItem {
    pub n: u64,
    pub reason: String,
}

/// A guard item's reason: `quarantined: <path>` or `git config reverted: <keys> in <path>`,
/// the path relative to `project` when inside it (DASH-STAT-006).
// @spec DASH-STAT-006
pub fn guard_reason(kind: &str, path: &str, keys: &[String], project: &std::path::Path) -> String {
    let shown = if path.is_empty() {
        "(path not recorded)".to_string()
    } else {
        inside(path, project).unwrap_or_else(|| path.to_string())
    };
    match kind {
        "quarantine" => format!("quarantined: {shown}"),
        "revert" if keys.is_empty() => format!("git config reverted: {shown}"),
        "revert" => format!("git config reverted: {} in {shown}", keys.join(", ")),
        _ => format!("guarded: {shown}"),
    }
}

/// `path` relative to `project` when it lies strictly inside it, by whole components and
/// without normalizing `.` or `..` (a path holding them is shown as recorded).
fn inside(path: &str, project: &std::path::Path) -> Option<String> {
    use std::path::Component;
    let p = std::path::Path::new(path);
    if p.components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        || path.contains("/./")
        || path.ends_with("/.")
    {
        return None;
    }
    let rest = p.strip_prefix(project).ok()?;
    let rel = rest.to_str()?;
    (!rel.is_empty()).then(|| rel.to_string())
}

/// The longest attention reason (DASH-STAT-006).
pub const REASON_CAP: usize = 200;

/// How many CPU samples are kept (one a second while a dash is connected).
const CPU_KEEP: usize = 64;

#[derive(Default)]
pub struct Tracker {
    last_request: Option<Instant>,
    /// Model requests in flight, by ID, with their start.
    models: HashMap<u64, Instant>,
    /// When the newest model request started.
    last_model: Option<Instant>,
    cpu: VecDeque<(Instant, Duration)>,
    procs: HashMap<i32, (String, Instant)>,
    /// Denials since the last acknowledgment, by key.
    denials: HashMap<DenialKey, VecDeque<Instant>>,
    /// A raised burst's count: every matching denial since it was raised (DASH-STAT-006).
    raised: HashMap<DenialKey, usize>,
    /// Attention items in the order they arose.
    items: Vec<AttentionItem>,
}

fn burst_id(k: &DenialKey) -> String {
    match k {
        DenialKey::Rule(r) => format!("burst:rule:{r}"),
        DenialKey::Host(h) => format!("burst:host:{h}"),
    }
}

impl Tracker {
    pub fn new() -> Self {
        Tracker::default()
    }

    /// Replace the items whose ID starts with `prefix` by `want`, keeping the order of those
    /// that stay and appending the new ones.
    fn replace(&mut self, prefix: &str, want: Vec<AttentionItem>) {
        self.items
            .retain(|i| !i.id.starts_with(prefix) || want.iter().any(|w| w.id == i.id));
        for w in want {
            if !self.items.iter().any(|i| i.id == w.id) {
                self.items.push(w);
            }
        }
    }

    fn set_item(&mut self, id: &str, text: &str, on: bool) {
        let have = self.items.iter().position(|i| i.id == id);
        match (on, have) {
            (true, None) => self.items.push(AttentionItem {
                id: id.into(),
                text: text.into(),
            }),
            // A new text (a burst's count) keeps the item's place.
            (true, Some(p)) => {
                if self.items[p].text != text {
                    self.items[p].text = text.into();
                }
            }
            (false, Some(p)) => {
                self.items.remove(p);
            }
            _ => {}
        }
    }

    /// Any request through the proxy.
    pub fn request(&mut self, now: Instant) {
        if self.last_request.is_none_or(|t| now > t) {
            self.last_request = Some(now);
        }
    }
    /// A model-host request's headers were forwarded (DASH-STAT-002).
    pub fn model_start(&mut self, id: u64, now: Instant) {
        self.models.insert(id, now);
        if self.last_model.is_none_or(|t| now > t) {
            self.last_model = Some(now);
        }
        self.request(now);
    }
    /// A model-host request's response ended or its connection closed.
    pub fn model_end(&mut self, id: u64, now: Instant) {
        if self.models.remove(&id).is_some() {
            self.request(now);
        }
    }
    /// The process tree's cumulative CPU time at `now` (DASH-STAT-004).
    pub fn cpu(&mut self, total: Duration, now: Instant) {
        self.cpu.push_back((now, total));
        while self.cpu.len() > CPU_KEEP {
            self.cpu.pop_front();
        }
    }
    /// A descendant process started at `at`.
    pub fn process_started(&mut self, pid: i32, name: &str, at: Instant) {
        self.procs.insert(pid, (name.to_string(), at));
    }
    pub fn process_exited(&mut self, pid: i32) {
        self.procs.remove(&pid);
    }
    pub fn denial(&mut self, key: DenialKey, now: Instant) {
        let q = self.denials.entry(key.clone()).or_default();
        q.push_back(now);
        while q
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > BURST_WINDOW)
        {
            q.pop_front();
        }
        while q.len() > BURST_COUNT {
            q.pop_front();
        }
        let n = if let Some(n) = self.raised.get_mut(&key) {
            *n += 1;
            Some(*n)
        } else if q.len() >= BURST_COUNT {
            self.raised.insert(key.clone(), BURST_COUNT);
            Some(BURST_COUNT)
        } else {
            None
        };
        if let Some(n) = n {
            let text = match &key {
                DenialKey::Rule(r) => format!("{n} denials by rule {r}"),
                DenialKey::Host(h) => format!("{n} denials of {h}"),
            };
            self.set_item(
                &burst_id(&key),
                &crate::gate::ui::sanitize(&text, REASON_CAP),
                true,
            );
        }
    }
    /// Acknowledge a burst by its item ID; returns whether one was cleared.
    pub fn ack(&mut self, item: &str, now: Instant) -> bool {
        let _ = now;
        if !item.starts_with("burst:") {
            return false;
        }
        let Some(p) = self.items.iter().position(|i| i.id == item) else {
            return false;
        };
        self.items.remove(p);
        let key = self.denials.keys().find(|k| burst_id(k) == item).cloned();
        if let Some(k) = key {
            self.denials.remove(&k);
            self.raised.remove(&k);
        }
        true
    }
    /// Open prompts by ID, oldest first.
    pub fn set_prompts(&mut self, ids: &[u64]) {
        let want = ids
            .iter()
            .map(|i| AttentionItem {
                id: format!("prompt:{i}"),
                text: "prompt waiting".into(),
            })
            .collect();
        self.replace("prompt:", want);
    }
    /// Unresolved guard items of the session's own (their numbers).
    pub fn set_guard(&mut self, items: &[GuardItem]) {
        let want = items
            .iter()
            .map(|g| AttentionItem {
                id: format!("guard:{}", g.n),
                text: crate::gate::ui::sanitize(&g.reason, REASON_CAP),
            })
            .collect();
        self.replace("guard:", want);
    }
    pub fn set_flood(&mut self, on: bool) {
        self.set_item("flood", "flood guard denying prompts", on);
    }
    pub fn set_degraded(&mut self, on: bool) {
        self.set_item("degraded", "audit log failing", on);
    }

    fn cpu_busy(&self, now: Instant) -> bool {
        let in_window: Vec<&(Instant, Duration)> = self
            .cpu
            .iter()
            .filter(|(t, _)| *t <= now && now.saturating_duration_since(*t) <= WORKING_WINDOW)
            .collect();
        let (Some(first), Some(last)) = (in_window.first(), in_window.last()) else {
            return false;
        };
        let wall = last.0.saturating_duration_since(first.0).as_nanos();
        if wall == 0 {
            return false;
        }
        let used = last.1.saturating_sub(first.1).as_nanos();
        // More than 2 %, in integers: used / wall > 2 / 100.
        used * 100 > wall * 2
    }

    /// The section and detail at `now` (DASH-STAT-001, -003).
    // @spec DASH-STAT-001, DASH-STAT-003
    pub fn status(&self, now: Instant) -> (Section, String) {
        // A degraded log is an attention item like any other: its reason is the item's, and
        // the detail stays the activity's (DASH-PR-013).
        let detail = if !self.models.is_empty() {
            "thinking".to_string()
        } else {
            self.procs
                .values()
                .filter(|(_, at)| self.last_model.is_none_or(|m| *at > m))
                .max_by_key(|(_, at)| *at)
                .map(|(name, at)| {
                    format!(
                        "running: {} ({})",
                        crate::gate::ui::sanitize(name, NAME_CAP),
                        fmt_age(now.saturating_duration_since(*at))
                    )
                })
                .unwrap_or_default()
        };
        let section = if !self.items.is_empty() {
            Section::Attention
        } else {
            self.activity(now)
        };
        (section, detail)
    }
    /// The section without attention items: Working or Idle (DASH-STAT-007).
    // @spec DASH-STAT-007
    pub fn activity(&self, now: Instant) -> Section {
        if !self.models.is_empty()
            || self
                .last_request
                .is_some_and(|t| now.saturating_duration_since(t) < WORKING_WINDOW)
            || self.cpu_busy(now)
        {
            Section::Working
        } else {
            Section::Idle
        }
    }
    /// The attention items, in the order they arose.
    pub fn attention(&self) -> Vec<AttentionItem> {
        self.items.clone()
    }
}

/// An age as the detail shows it: `45s`, `2m10s`, `1h05m` (DASH-STAT-003).
pub fn fmt_age(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{s}s")
    } else if s < 3_600 {
        format!("{}m{:02}s", s / 60, s % 60)
    } else {
        format!("{}h{:02}m", s / 3_600, (s % 3_600) / 60)
    }
}
