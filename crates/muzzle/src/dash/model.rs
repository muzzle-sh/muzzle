//! The dash's state and key handling, independent of the terminal (DASH-UI-004..007).

use std::collections::{HashSet, VecDeque};

use super::attach::CompleteIn;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sandbox_core::dash::proto::{
    AttentionItem, Choice, ClientMsg, Facts, FeedEntry, PromptInfo, Section, ServerMsg, Summary,
};

/// The input guard before a prompt can be answered (DASH-UI-006).
pub const PROMPT_GUARD: Duration = Duration::from_millis(400);
/// Feed entries kept per session (DASH-UI-005).
const FEED_KEEP: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    Char(char),
    Up,
    Down,
    Left,
    Right,
    Tab,
    /// Shift-Tab (`ESC [ Z`).
    BackTab,
    Enter,
    Esc,
    Backspace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    Send {
        session: String,
        msg: ClientMsg,
    },
    Quit,
    /// Attach the dash's terminal to this session (DASH-ATT-016).
    Attach(String),
    /// Run `muzzle run --detach` for the form (DASH-DET-005).
    Start(StartReq),
}

/// A submitted new-session form (DASH-DET-004, -005).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartReq {
    pub dir: std::path::PathBuf,
    pub words: Vec<String>,
    pub name: Option<String>,
    pub desc: Option<String>,
}

/// The new-session form (DASH-DET-004). `field`: 0 directory, 1 command, 2 name,
/// 3 description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    pub dir: String,
    pub command: String,
    pub name: String,
    pub desc: String,
    pub field: usize,
    /// Why the last submit was refused.
    pub error: Option<String>,
}

impl Form {
    fn current(&mut self) -> &mut String {
        match self.field {
            0 => &mut self.dir,
            1 => &mut self.command,
            2 => &mut self.name,
            _ => &mut self.desc,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RowSection {
    Attention,
    Working,
    Idle,
    Ended,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub section: RowSection,
    pub id: String,
    pub name: String,
    pub agent: String,
    pub detail: String,
    pub sigil: String,
    /// Since the session started.
    pub age: Duration,
    /// Ended sessions: exit status and summary.
    pub ended: Option<(i32, String)>,
    /// Started with `--detach`: can be attached (DASH-UI-005).
    pub detached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Rename(String),
    Describe(String),
    /// `a` pressed on a network prompt: `Enter` confirms (DASH-UI-006).
    ConfirmAllow,
    /// `q` with prompts open (DASH-UI-007).
    ConfirmQuit,
    Help,
    /// `n` (DASH-DET-004).
    NewSession(Form),
    /// `X` on this session (DASH-STOP-002).
    ConfirmStop(String),
}

/// A prompt as the dash holds it: its facts and when they were received.
#[derive(Debug, Clone)]
pub struct Held {
    pub info: PromptInfo,
    pub received: Instant,
}

impl Held {
    /// What is left of its deadline at `now`, counted on this side's clock (DASH-PROTO-006).
    pub fn remaining(&self, now: Instant) -> Duration {
        Duration::from_millis(self.info.remaining_ms)
            .saturating_sub(now.saturating_duration_since(self.received))
    }
}

/// One session as the dash knows it.
pub struct Session {
    pub id: String,
    pub facts: Facts,
    pub section: RowSection,
    /// When it entered its section (DASH-UI-004).
    pub entered: Instant,
    /// First seen, to break ties.
    seq: u64,
    pub detail: String,
    pub prompts: Vec<Held>,
    pub attention: Vec<AttentionItem>,
    /// Guard items hidden in this dash (DASH-UI-007).
    hidden: HashSet<String>,
    /// The section the session itself reports (DASH-STAT-001).
    reported: RowSection,
    /// Its activity without attention items (DASH-STAT-007); `None` from an older muzzle.
    activity: Option<RowSection>,
    pub feed: VecDeque<FeedEntry>,
    pub ended: Option<(i32, Summary)>,
    /// Wall-clock ns when it ended: its age stops there.
    ended_ns: u64,
    /// The selected prompt in this session.
    sel_prompt: Option<u64>,
    /// When the flood item appeared (the guard for `F`).
    flood_since: Option<Instant>,
    /// Connected now.
    pub connected: bool,
}

/// An item's place in the kind order (DASH-UI-012): prompts, a degraded log, the flood guard,
/// bursts, guard items, then kinds this dash doesn't know.
fn kind_rank(id: &str) -> u8 {
    if id.starts_with("prompt:") {
        0
    } else if id == "degraded" {
        1
    } else if id == "flood" {
        2
    } else if id.starts_with("burst:") {
        3
    } else if id.starts_with("guard:") {
        4
    } else {
        5
    }
}

/// What clears an item, as the detail pane says it (DASH-UI-012).
pub fn clear_hint(id: &str) -> &'static str {
    match kind_rank(id) {
        2 => " — F ends it",
        3 => " — x clears",
        4 => " — blocked; muzzle guard review after the session · x hides",
        _ => "",
    }
}

impl Session {
    /// The visible items in kind order, arrival order within a kind (DASH-UI-012).
    pub fn visible_attention(&self) -> Vec<&AttentionItem> {
        let mut v: Vec<&AttentionItem> = self
            .attention
            .iter()
            .filter(|a| !self.hidden.contains(&a.id))
            .collect();
        v.sort_by_key(|a| kind_rank(&a.id));
        v
    }

    /// The row's detail (DASH-UI-005, DASH-UI-011): on an attention row the lead reason,
    /// `(+N)` for the others, then the activity detail.
    // @spec DASH-UI-011
    fn row_detail(&self) -> String {
        match self.section {
            RowSection::Idle | RowSection::Ended => String::new(),
            RowSection::Working => self.detail.clone(),
            RowSection::Attention => {
                let vis = self.visible_attention();
                let Some(first) = vis.first() else {
                    return self.detail.clone();
                };
                let mut t = first.text.clone();
                if vis.len() > 1 {
                    t.push_str(&format!(" (+{})", vis.len() - 1));
                }
                if !self.detail.is_empty() && self.detail != first.text {
                    t.push_str(" · ");
                    t.push_str(&self.detail);
                }
                t
            }
        }
    }
}

/// An activity as the dash places by it: Working or Idle, never Attention (DASH-STAT-007).
fn activity_of(a: Option<Section>) -> Option<RowSection> {
    match a {
        Some(Section::Working) => Some(RowSection::Working),
        Some(Section::Idle) => Some(RowSection::Idle),
        _ => None,
    }
}

fn section_of(s: Section) -> RowSection {
    match s {
        Section::Attention => RowSection::Attention,
        Section::Working => RowSection::Working,
        Section::Idle => RowSection::Idle,
    }
}

pub(crate) fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

pub fn summary_text(exit: i32, s: &Summary) -> String {
    format!(
        "exit {exit} · {} allowed, {} denied, {} prompt{}",
        s.allowed,
        s.denied,
        s.prompts,
        if s.prompts == 1 { "" } else { "s" }
    )
}

#[derive(Default)]
pub struct Model {
    sessions: Vec<Session>,
    next_seq: u64,
    selected: Option<String>,
    /// The session whose details dropdown is open: only ever the selected one (DASH-UI-016).
    open: Option<String>,
    mode: Option<Mode>,
    /// When the selected prompt (or the flood item) became visible and selected.
    visible_since: Option<Instant>,
    /// A line for the whole dash, e.g. why every session refuses it (DASH-SEC-003).
    pub notice: Option<String>,
    /// The new-session form's defaults (DASH-DET-004, -006): the dash's working directory and
    /// the last command started from this dash, in memory only.
    pub cwd: std::path::PathBuf,
    pub last_command: Option<String>,
}

impl Model {
    pub fn new() -> Self {
        Model::default()
    }

    fn find(&mut self, id: &str) -> Option<&mut Session> {
        self.sessions.iter_mut().find(|s| s.id == id)
    }

    pub fn session(&self, id: &str) -> Option<&Session> {
        self.sessions.iter().find(|s| s.id == id)
    }

    /// Place a live session: its own section, except that one whose every attention item is
    /// hidden here goes by its activity when it sent one (DASH-UI-013).
    // @spec DASH-UI-013
    fn place(s: &mut Session, now: Instant) {
        if s.ended.is_some() {
            return;
        }
        let sec = match (s.reported, s.activity) {
            (RowSection::Attention, Some(a))
                if !s.attention.is_empty()
                    && s.attention.iter().all(|i| s.hidden.contains(&i.id)) =>
            {
                a
            }
            (r, _) => r,
        };
        Self::set_section(s, sec, now);
    }

    fn set_section(s: &mut Session, sec: RowSection, now: Instant) {
        if s.section != sec {
            s.section = sec;
            s.entered = now;
        }
    }

    fn set_attention(s: &mut Session, items: Vec<AttentionItem>, now: Instant) {
        let had = s.attention.iter().any(|a| a.id == "flood");
        let has = items.iter().any(|a| a.id == "flood");
        if has && !had {
            s.flood_since = Some(now);
        } else if !has {
            s.flood_since = None;
        }
        s.attention = items;
    }

    /// Keep the selected prompt valid; a prompt newly in the selected slot gets its own guard.
    fn fix_prompt(&mut self, id: &str, now: Instant) {
        let selected = self.selected.as_deref() == Some(id);
        let Some(s) = self.find(id) else { return };
        let keep = s
            .sel_prompt
            .is_some_and(|p| s.prompts.iter().any(|h| h.info.id == p));
        if keep {
            return;
        }
        let next = s.prompts.first().map(|h| h.info.id);
        let changed = next != s.sel_prompt;
        s.sel_prompt = next;
        if selected && changed && next.is_some() {
            self.visible_since = Some(now);
        }
    }

    /// A session that now has prompts takes the selection when the selected session has none
    /// and nothing is being typed or confirmed; the guard runs from the move.
    // @spec DASH-UI-010
    fn focus_asker(&mut self, id: &str, now: Instant) {
        if self.mode.is_some() || self.selected.as_deref() == Some(id) {
            return;
        }
        let busy = self
            .selected_session()
            .is_some_and(|s| !s.prompts.is_empty());
        let asks = self.session(id).is_some_and(|s| !s.prompts.is_empty());
        if asks && !busy {
            self.selected = Some(id.to_string());
            self.visible_since = Some(now);
        }
    }

    /// A message from session `id`.
    pub fn message(&mut self, id: &str, m: ServerMsg, now: Instant) {
        self.message_inner(id, m, now);
        self.close_details(false);
    }

    fn message_inner(&mut self, id: &str, m: ServerMsg, now: Instant) {
        match m {
            ServerMsg::Welcome {
                facts,
                section,
                detail,
                activity,
                prompts,
                attention,
                feed,
                ..
            } => {
                let activity = activity_of(activity);
                let held: Vec<Held> = prompts
                    .into_iter()
                    .map(|info| Held {
                        info,
                        received: now,
                    })
                    .collect();
                if let Some(s) = self.find(id) {
                    // A reconnect: keep its place when its section is unchanged.
                    s.facts = facts;
                    s.ended = None;
                    s.reported = section_of(section);
                    s.activity = activity;
                    s.detail = detail;
                    s.prompts = held;
                    Self::set_attention(s, attention, now);
                    Self::place(s, now);
                    s.feed = feed.into_iter().collect();
                    s.connected = true;
                } else {
                    let seq = self.next_seq;
                    self.next_seq += 1;
                    let mut s = Session {
                        id: id.to_string(),
                        facts,
                        section: section_of(section),
                        entered: now,
                        seq,
                        detail,
                        prompts: held,
                        attention: vec![],
                        hidden: HashSet::new(),
                        reported: section_of(section),
                        activity,
                        feed: feed.into_iter().collect(),
                        ended: None,
                        ended_ns: 0,
                        sel_prompt: None,
                        flood_since: None,
                        connected: true,
                    };
                    Self::set_attention(&mut s, attention, now);
                    Self::place(&mut s, now);
                    self.sessions.push(s);
                    if self.selected.is_none() {
                        self.selected = Some(id.to_string());
                        self.visible_since = Some(now);
                    }
                }
                if let Some(s) = self.find(id) {
                    while s.feed.len() > FEED_KEEP {
                        s.feed.pop_front();
                    }
                }
                self.focus_asker(id, now);
                self.fix_prompt(id, now);
            }
            ServerMsg::PromptOpen(p) => {
                if let Some(s) = self.find(id) {
                    s.prompts.retain(|h| h.info.id != p.id);
                    s.prompts.push(Held {
                        info: p,
                        received: now,
                    });
                }
                self.focus_asker(id, now);
                self.fix_prompt(id, now);
            }
            ServerMsg::PromptClose { id: pid, .. } => {
                if let Some(s) = self.find(id) {
                    s.prompts.retain(|h| h.info.id != pid);
                }
                if self.mode == Some(Mode::ConfirmAllow) && self.selected_prompt().is_none() {
                    self.mode = None;
                }
                self.fix_prompt(id, now);
            }
            ServerMsg::Feed(e) => {
                if let Some(s) = self.find(id) {
                    s.feed.push_back(e);
                    while s.feed.len() > FEED_KEEP {
                        s.feed.pop_front();
                    }
                }
            }
            ServerMsg::Status {
                section,
                detail,
                activity,
                attention,
            } => {
                if let Some(s) = self.find(id)
                    && s.ended.is_none()
                {
                    s.reported = section_of(section);
                    s.activity = activity_of(activity);
                    s.detail = detail;
                    Self::set_attention(s, attention, now);
                    Self::place(s, now);
                }
            }
            ServerMsg::Renamed { name, desc } => {
                if let Some(s) = self.find(id) {
                    s.facts.name = name;
                    s.facts.desc = desc;
                }
            }
            ServerMsg::Ended { exit, summary } => {
                // @spec DASH-UI-015
                // The selection keeps its place in the list, not the ended session.
                let place = (self.selected.as_deref() == Some(id))
                    .then(|| self.order().iter().position(|s| s.id == id))
                    .flatten();
                if let Some(s) = self.find(id) {
                    s.ended = Some((exit, summary));
                    s.ended_ns = now_ns();
                    Self::set_section(s, RowSection::Ended, now);
                    s.prompts.clear();
                    s.attention.clear();
                    s.detail.clear();
                }
                if let Some(p) = place {
                    let ids: Vec<String> = self.order().iter().map(|s| s.id.clone()).collect();
                    if let Some(next) = ids.get(p.min(ids.len().saturating_sub(1))) {
                        self.selected = Some(next.clone());
                    }
                }
                self.fix_prompt(id, now);
            }
            // Attach messages arrive on attach connections only (not built yet).
            ServerMsg::Attached { .. }
            | ServerMsg::Out(_)
            | ServerMsg::History(_)
            | ServerMsg::Detached { .. } => {}
            // @spec DASH-SEC-003
            ServerMsg::Error { code, .. } => {
                if code == "sandboxed" {
                    self.notice = Some(format!(
                        "sessions refuse this dash: run it from an ordinary terminal; it is running inside a sandbox ({})",
                        if cfg!(target_os = "linux") {
                            "seccomp or no-new-privileges"
                        } else {
                            "a Seatbelt profile"
                        }
                    ));
                }
            }
        }
    }

    /// The connection to session `id` closed; `live` says whether the session still runs.
    pub fn disconnected(&mut self, id: &str, live: bool, now: Instant) {
        let _ = now;
        let Some(s) = self.find(id) else { return };
        s.connected = false;
        if live || s.ended.is_some() {
            return;
        }
        // Gone without `ended`: drop it.
        self.sessions.retain(|s| s.id != id);
        if self.selected.as_deref() == Some(id) {
            self.select_first(now);
        }
    }

    fn select_first(&mut self, now: Instant) {
        self.selected = self.order().first().map(|s| s.id.clone());
        self.visible_since = Some(now);
    }

    fn order(&self) -> Vec<&Session> {
        let mut v: Vec<&Session> = self.sessions.iter().collect();
        v.sort_by_key(|s| (s.section, s.entered, s.seq));
        v
    }

    fn guard_ok(&self, since: Option<Instant>, now: Instant) -> bool {
        let base = match (self.visible_since, since) {
            (Some(a), Some(b)) => a.max(b),
            (a, b) => a.or(b).unwrap_or(now),
        };
        now.saturating_duration_since(base) >= PROMPT_GUARD
    }

    fn move_sel(&mut self, delta: isize, now: Instant) {
        let ids: Vec<String> = self.order().iter().map(|s| s.id.clone()).collect();
        if ids.is_empty() {
            return;
        }
        let cur = self
            .selected
            .as_ref()
            .and_then(|s| ids.iter().position(|i| i == s))
            .unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, ids.len() as isize - 1) as usize;
        if ids.get(next) != self.selected.as_ref() {
            self.selected = Some(ids[next].clone());
            self.visible_since = Some(now);
            let id = ids[next].clone();
            self.fix_prompt(&id, now);
        }
    }

    fn any_prompts(&self) -> bool {
        self.sessions.iter().any(|s| !s.prompts.is_empty())
    }

    /// A key; what to send or do.
    // @spec DASH-UI-006, DASH-UI-007
    pub fn input(&mut self, i: Input, now: Instant) -> Vec<Out> {
        let out = self.input_inner(i, now);
        self.close_details(out.iter().any(|o| matches!(o, Out::Attach(_))));
        out
    }

    /// The selected session's details, if its dropdown is open (DASH-UI-016).
    pub fn details_open(&self) -> Option<&Session> {
        self.open
            .as_deref()
            .filter(|id| self.selected.as_deref() == Some(id))
            .and_then(|id| self.session(id))
    }

    /// The dropdown closes when the selection moved to another session, the dash attaches, or
    /// help, a stop or quit confirmation or the new-session form opens (DASH-UI-016).
    // @spec DASH-UI-016
    fn close_details(&mut self, attaching: bool) {
        let covered = matches!(
            self.mode,
            Some(Mode::Help | Mode::ConfirmStop(_) | Mode::ConfirmQuit | Mode::NewSession(_))
        );
        if attaching || covered || self.open != self.selected {
            self.open = None;
        }
    }

    fn input_inner(&mut self, i: Input, now: Instant) -> Vec<Out> {
        let mode = self.mode.clone().unwrap_or(Mode::Normal);
        match mode {
            Mode::NewSession(f) => return self.form_input(f, i, now),
            // @spec DASH-STOP-002
            Mode::ConfirmStop(id) => {
                self.mode = None;
                self.visible_since = Some(now);
                // Yes is the default: `y`, `Y` or Enter.
                if matches!(i, Input::Char('y' | 'Y') | Input::Enter) {
                    return vec![Out::Send {
                        session: id,
                        msg: ClientMsg::Stop,
                    }];
                }
                return vec![];
            }
            Mode::Help => {
                if matches!(
                    i,
                    Input::Esc | Input::Char('?') | Input::Char('q') | Input::Enter
                ) {
                    self.mode = None;
                    // The prompt is visible again from now: a fresh guard.
                    self.visible_since = Some(now);
                }
                return vec![];
            }
            Mode::Rename(mut t) | Mode::Describe(mut t) => {
                let rename = matches!(self.mode, Some(Mode::Rename(_)));
                match i {
                    Input::Char(c) => t.push(c),
                    Input::Backspace => {
                        t.pop();
                    }
                    Input::Esc => {
                        self.mode = None;
                        self.visible_since = Some(now);
                        return vec![];
                    }
                    Input::Enter => {
                        self.mode = None;
                        self.visible_since = Some(now);
                        let Some(session) = self.selected.clone() else {
                            return vec![];
                        };
                        let msg = if rename {
                            ClientMsg::Rename {
                                name: Some(t),
                                desc: None,
                            }
                        } else {
                            ClientMsg::Rename {
                                name: None,
                                desc: Some(t),
                            }
                        };
                        return vec![Out::Send { session, msg }];
                    }
                    _ => {}
                }
                self.mode = Some(if rename {
                    Mode::Rename(t)
                } else {
                    Mode::Describe(t)
                });
                return vec![];
            }
            Mode::ConfirmAllow => {
                self.mode = None;
                if i == Input::Enter
                    && let (Some(session), Some(prompt)) =
                        (self.selected.clone(), self.selected_prompt())
                {
                    return vec![Out::Send {
                        session,
                        msg: ClientMsg::Answer {
                            prompt,
                            choice: Choice::Allowlist,
                        },
                    }];
                }
                return vec![];
            }
            Mode::ConfirmQuit => {
                self.mode = None;
                if i == Input::Char('y') {
                    return vec![Out::Quit];
                }
                return vec![];
            }
            Mode::Normal => {}
        }
        match i {
            Input::Up | Input::Char('k') => self.move_sel(-1, now),
            Input::Down | Input::Char('j') => self.move_sel(1, now),
            Input::Tab | Input::Right | Input::Char('l') => self.cycle_prompt(1, now),
            Input::Left | Input::Char('h') => self.cycle_prompt(-1, now),
            Input::Char(c @ ('o' | 's' | 'd')) => {
                if !self.guard_ok(None, now) {
                    return vec![];
                }
                if let (Some(session), Some(prompt)) =
                    (self.selected.clone(), self.selected_prompt())
                {
                    let choice = match c {
                        'o' => Choice::ApproveOnce,
                        's' => Choice::AllowSession,
                        _ => Choice::Deny,
                    };
                    return vec![Out::Send {
                        session,
                        msg: ClientMsg::Answer { prompt, choice },
                    }];
                }
            }
            Input::Char('a') => {
                if !self.guard_ok(None, now) {
                    return vec![];
                }
                if let Some(p) = self.selected_held()
                    && p.info.kind == "network"
                {
                    self.mode = Some(Mode::ConfirmAllow);
                }
            }
            Input::Char('r') => {
                if let Some(s) = self.selected_session() {
                    self.mode = Some(Mode::Rename(s.facts.name.clone()));
                }
            }
            Input::Char('e') => {
                if let Some(s) = self.selected_session() {
                    self.mode = Some(Mode::Describe(s.facts.desc.clone()));
                }
            }
            Input::Char('x') => return self.dismiss(now),
            // @spec DASH-UI-016
            Input::Char(' ') => {
                self.open = if self.open.is_some() && self.open == self.selected {
                    None
                } else {
                    self.selected.clone()
                };
            }
            Input::Esc => self.open = None,
            Input::Char('F') => {
                let Some(id) = self.selected.clone() else {
                    return vec![];
                };
                let flood = self.session(&id).and_then(|s| {
                    s.attention
                        .iter()
                        .any(|a| a.id == "flood")
                        .then_some(s.flood_since)
                });
                if let Some(since) = flood
                    && self.guard_ok(since, now)
                {
                    return vec![Out::Send {
                        session: id,
                        msg: ClientMsg::FloodOverride,
                    }];
                }
            }
            Input::Char('?') => self.mode = Some(Mode::Help),
            // @spec DASH-DET-004
            Input::Char('n') => {
                self.mode = Some(Mode::NewSession(Form {
                    dir: self.cwd.display().to_string(),
                    command: self.last_command.clone().unwrap_or_else(|| "claude".into()),
                    name: String::new(),
                    desc: String::new(),
                    field: 0,
                    error: None,
                }));
            }
            // @spec DASH-STOP-002
            Input::Char('X') => {
                if let Some(s) = self.selected_session()
                    && s.ended.is_none()
                {
                    self.mode = Some(Mode::ConfirmStop(s.id.clone()));
                }
            }
            // @spec DASH-ATT-016
            Input::Enter => {
                if let Some(s) = self.selected_session()
                    && s.ended.is_none()
                {
                    if s.facts.detached {
                        return vec![Out::Attach(s.id.clone())];
                    }
                    self.notice = Some("started in a terminal: attach from there".into());
                }
            }
            Input::Char('q') => {
                if self.any_prompts() {
                    self.mode = Some(Mode::ConfirmQuit);
                } else {
                    return vec![Out::Quit];
                }
            }
            _ => {}
        }
        vec![]
    }

    /// Tab, `→`/`l` forward and `←`/`h` back through the selected session's prompts, wrapping;
    /// moving to another prompt restarts the answer guard (DASH-UI-007).
    fn cycle_prompt(&mut self, step: isize, now: Instant) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let mut moved = false;
        if let Some(s) = self.find(&id)
            && !s.prompts.is_empty()
        {
            let n = s.prompts.len() as isize;
            let pos = s
                .sel_prompt
                .and_then(|p| s.prompts.iter().position(|h| h.info.id == p))
                .unwrap_or(0);
            let next = s.prompts[(pos as isize + step).rem_euclid(n) as usize]
                .info
                .id;
            moved = next != s.prompts[pos].info.id;
            s.sel_prompt = Some(next);
        }
        if moved {
            self.visible_since = Some(now);
        }
    }

    /// A key in the new-session form (DASH-DET-004): text for the current field, `↓`/`↑` and
    /// Shift-Tab between fields, Tab to complete a path (DASH-DET-007) or move on, Esc to
    /// cancel, Enter to start.
    // @spec DASH-DET-004, DASH-DET-006, DASH-DET-007
    fn form_input(&mut self, mut f: Form, i: Input, now: Instant) -> Vec<Out> {
        match i {
            Input::Char(c) => f.current().push(c),
            Input::Backspace => {
                f.current().pop();
            }
            // The directory and command fields complete; the others move on (DASH-DET-007).
            Input::Tab if f.field == 0 => {
                f.dir = super::attach::complete(&self.cwd, &f.dir, CompleteIn::Directory)
            }
            // With no directory there's nothing to complete against: submit refuses it too.
            Input::Tab if f.field == 1 => {
                if !f.dir.trim().is_empty() {
                    let base = self.cwd.join(f.dir.trim());
                    f.command = super::attach::complete(&base, &f.command, CompleteIn::Command)
                }
            }
            Input::Tab | Input::Down => f.field = (f.field + 1) % 4,
            Input::Up | Input::BackTab => f.field = (f.field + 3) % 4,
            Input::Esc => {
                self.mode = None;
                self.visible_since = Some(now);
                return vec![];
            }
            Input::Enter => match self.submit(&f) {
                Ok(req) => {
                    self.last_command = Some(f.command.clone());
                    self.mode = None;
                    self.visible_since = Some(now);
                    return vec![Out::Start(req)];
                }
                Err(e) => f.error = Some(e),
            },
            Input::Left | Input::Right => {}
        }
        self.mode = Some(Mode::NewSession(f));
        vec![]
    }

    fn submit(&self, f: &Form) -> Result<StartReq, String> {
        let words = super::attach::split_words(&f.command).map_err(|e| match e {
            super::attach::WordsError::Empty => "give a command to run".to_string(),
            super::attach::WordsError::UnbalancedQuote => {
                "the command has an unbalanced quote".to_string()
            }
        })?;
        let raw = f.dir.trim();
        if raw.is_empty() {
            return Err("give a directory to start the session in".into());
        }
        let dir = std::path::Path::new(raw);
        let dir = if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            self.cwd.join(dir)
        };
        if !dir.is_dir() {
            return Err(format!("no such directory: {}", dir.display()));
        }
        let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
        Ok(StartReq {
            dir,
            words,
            name: opt(&f.name),
            desc: opt(&f.desc),
        })
    }

    /// `x`: dismiss an ended session, acknowledge a burst, or hide a guard item (DASH-UI-007).
    fn dismiss(&mut self, now: Instant) -> Vec<Out> {
        let Some(id) = self.selected.clone() else {
            return vec![];
        };
        let Some(s) = self.find(&id) else {
            return vec![];
        };
        if s.ended.is_some() {
            self.sessions.retain(|s| s.id != id);
            self.select_first(now);
            return vec![];
        }
        // The first visible burst or guard item in the pane's order (DASH-UI-007).
        let item = s
            .visible_attention()
            .into_iter()
            .find(|a| a.id.starts_with("burst:") || a.id.starts_with("guard:"))
            .map(|a| a.id.clone());
        match item {
            Some(i) if i.starts_with("burst:") => vec![Out::Send {
                session: id,
                msg: ClientMsg::Ack { item: i },
            }],
            Some(i) => {
                s.hidden.insert(i);
                Self::place(s, now);
                vec![]
            }
            None => vec![],
        }
    }

    /// The session list, in display order (DASH-UI-004).
    // @spec DASH-UI-004
    pub fn rows(&self, now: Instant) -> Vec<Row> {
        let _ = now;
        let wall = now_ns();
        self.order()
            .into_iter()
            .map(|s| Row {
                section: s.section,
                id: s.id.clone(),
                name: s.facts.name.clone(),
                agent: s.facts.agent.clone(),
                // Idle rows read as idle; attention rows say why (DASH-UI-005, DASH-UI-011).
                detail: s.row_detail(),
                sigil: s.facts.sigil.clone(),
                age: Duration::from_nanos(
                    if s.ended.is_some() { s.ended_ns } else { wall }
                        .saturating_sub(s.facts.start_ns),
                ),
                ended: s.ended.as_ref().map(|(e, sum)| (*e, summary_text(*e, sum))),
                detached: s.facts.detached,
            })
            .collect()
    }

    /// The form's `muzzle run --detach` finished (DASH-DET-005): the session ID it reported,
    /// or its exit code.
    // @spec DASH-DET-005
    pub fn start_finished(&mut self, r: Result<String, i32>) -> Vec<Out> {
        match r {
            Ok(id) => vec![Out::Attach(id)],
            Err(code) => {
                self.notice = Some(format!(
                    "the new session didn't start: muzzle run --detach exited {code}"
                ));
                vec![]
            }
        }
    }

    /// Other live sessions with prompts queued or shown, for the status line (DASH-ATT-011):
    /// name and count, in display order.
    pub fn waiting_elsewhere(&self, id: &str) -> Vec<(String, usize)> {
        self.order()
            .into_iter()
            .filter(|s| s.id != id && s.ended.is_none() && !s.prompts.is_empty())
            .map(|s| (s.facts.name.clone(), s.prompts.len()))
            .collect()
    }

    /// The attach to `id` ended (DASH-ATT-016): back to the list with `id` selected.
    // @spec DASH-ATT-016
    pub fn attach_ended(&mut self, id: &str) {
        self.mode = None;
        if self.session(id).is_some() {
            self.selected = Some(id.to_string());
        }
        self.visible_since = Some(Instant::now());
    }
    pub fn selected(&self) -> Option<String> {
        self.selected.clone()
    }
    pub fn selected_session(&self) -> Option<&Session> {
        self.selected.as_deref().and_then(|id| self.session(id))
    }
    fn selected_held(&self) -> Option<&Held> {
        let s = self.selected_session()?;
        let p = s.sel_prompt?;
        s.prompts.iter().find(|h| h.info.id == p)
    }
    /// The selected session's selected prompt ID.
    pub fn selected_prompt(&self) -> Option<u64> {
        self.selected_held().map(|h| h.info.id)
    }
    pub fn mode(&self) -> Mode {
        self.mode.clone().unwrap_or(Mode::Normal)
    }
    /// How many prompts are open across every session.
    pub fn open_prompts(&self) -> usize {
        self.sessions.iter().map(|s| s.prompts.len()).sum()
    }
    pub fn len(&self) -> usize {
        self.sessions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}
