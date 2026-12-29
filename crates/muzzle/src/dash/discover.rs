//! Finding sessions (DASH-UI-002, -003).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Rescan interval (DASH-UI-002).
pub const RESCAN: Duration = Duration::from_secs(2);
const FIRST: Duration = Duration::from_millis(100);
const CAP: Duration = Duration::from_secs(5);

/// Reconnect backoff: 100 ms doubling to 5 s (DASH-UI-003).
pub struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Backoff {
            next: Duration::ZERO,
        }
    }
}

impl Backoff {
    // @spec DASH-UI-003
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Duration {
        self.next = if self.next.is_zero() {
            FIRST
        } else {
            (self.next * 2).min(CAP)
        };
        self.next
    }
    pub fn reset(&mut self) {
        self.next = Duration::ZERO;
    }
}

/// A session seen in a run dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub id: String,
    pub dir: PathBuf,
}

/// Every session listed in the dash's run dirs (DASH-UI-002).
// @spec DASH-UI-002
pub fn scan(state_dir: &Path) -> Vec<Found> {
    let mut out: Vec<Found> = vec![];
    for dir in sandbox_core::dash::registry::run_dirs_for_dash(state_dir) {
        for id in sandbox_core::dash::registry::listed(&dir) {
            if !out.iter().any(|f| f.id == id) {
                out.push(Found {
                    id,
                    dir: dir.clone(),
                });
            }
        }
    }
    out
}

/// When each unconnected session may be tried again (DASH-UI-003).
#[derive(Default)]
pub struct Retry {
    by_id: HashMap<String, (Backoff, Instant)>,
}

impl Retry {
    pub fn due(&self, id: &str, now: Instant) -> bool {
        self.by_id.get(id).is_none_or(|(_, t)| now >= *t)
    }
    pub fn failed(&mut self, id: &str, now: Instant) {
        let e = self
            .by_id
            .entry(id.to_string())
            .or_insert_with(|| (Backoff::default(), now));
        e.1 = now + e.0.next();
    }
    pub fn connected(&mut self, id: &str) {
        self.by_id.remove(id);
    }
    /// The soonest retry, if any.
    pub fn soonest(&self) -> Option<Instant> {
        self.by_id.values().map(|(_, t)| *t).min()
    }
    pub fn forget(&mut self, id: &str) {
        self.by_id.remove(id);
    }
    /// Forget every session not in `listed`: a retry for a session that's gone would stay due
    /// forever, and the dash would rescan with no wait (DASH-UI-003, DASH-PERF-012).
    // @spec DASH-UI-003, DASH-PERF-012
    pub fn keep_only(&mut self, listed: &[Found]) {
        self.by_id
            .retain(|id, _| listed.iter().any(|f| &f.id == id));
    }
}
