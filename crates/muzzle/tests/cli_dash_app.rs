//! The dash app, without a terminal: DASH-UI-003..009 (model, keys, rendering, backoff,
//! terminal restore) and DASH-NAME-002 (`--name`/`--desc` parsing), CLI-CMD-001 (`dash`).

use std::ffi::OsString;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use muzzle_cli::args::{self, Cmd};
use muzzle_cli::dash::discover::{Backoff, RESCAN};
use muzzle_cli::dash::model::*;
use muzzle_cli::dash::render::{TerminalGuard, ago, lines};
use sandbox_core::dash::proto::*;

fn ms(base: Instant, n: u64) -> Instant {
    base + Duration::from_millis(n)
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn facts(id: &str, name: &str) -> Facts {
    Facts {
        session: id.into(),
        sigil: format!("S{id}"),
        name: name.into(),
        desc: format!("{name} desc"),
        project: format!("/r/{name}"),
        agent: "claude".into(),
        argc: 1,
        pid: 100,
        start_ns: now_ns(),
        interactive: false,
        detached: false,
    }
}

fn net_prompt(id: u64, host: &str) -> PromptInfo {
    PromptInfo {
        id,
        kind: "network".into(),
        class: None,
        rules: vec![],
        host: host.into(),
        port: 443,
        method: None,
        path: None,
        reasons: vec!["[builtin] domain not in allowlist".into()],
        details: vec![],
        remaining_ms: 300_000,
    }
}

fn action_prompt(id: u64) -> PromptInfo {
    PromptInfo {
        id,
        kind: "action".into(),
        class: Some("write".into()),
        rules: vec!["git-push-ci".into()],
        host: "github.com".into(),
        port: 443,
        method: Some("POST".into()),
        path: Some("/o/r.git/git-receive-pack".into()),
        reasons: vec!["[builtin] push changing CI definitions".into()],
        details: vec!["refs/heads/main: .github/workflows/ci.yml added".into()],
        remaining_ms: 300_000,
    }
}

fn welcome(
    f: Facts,
    section: Section,
    detail: &str,
    prompts: Vec<PromptInfo>,
    attention: Vec<AttentionItem>,
) -> ServerMsg {
    ServerMsg::Welcome {
        version: VERSION,
        facts: f,
        section,
        detail: detail.into(),
        activity: None,
        prompts,
        attention,
        feed: vec![],
    }
}

fn item(id: &str) -> AttentionItem {
    AttentionItem {
        id: id.into(),
        text: format!("text of {id}"),
    }
}

fn sends(out: &[Out]) -> Vec<(String, ClientMsg)> {
    out.iter()
        .filter_map(|o| match o {
            Out::Send { session, msg } => Some((session.clone(), msg.clone())),
            _ => None,
        })
        .collect()
}

/// A model with one session `A` that has one network prompt, selected, opened at `b`.
fn one_prompt(b: Instant) -> Model {
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "alpha"),
            Section::Attention,
            "",
            vec![net_prompt(7, "x.example")],
            vec![item("prompt:7")],
        ),
        b,
    );
    m
}

fn order(m: &Model, now: Instant) -> Vec<(RowSection, String)> {
    m.rows(now).into_iter().map(|r| (r.section, r.id)).collect()
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-004: sections and order

// @spec DASH-UI-004
#[test]
fn ui_004_sections_in_order_attention_working_idle_ended() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "I",
        welcome(facts("I", "idle"), Section::Idle, "", vec![], vec![]),
        ms(b, 0),
    );
    m.message(
        "W",
        welcome(facts("W", "work"), Section::Working, "", vec![], vec![]),
        ms(b, 1),
    );
    m.message(
        "E",
        welcome(facts("E", "ended"), Section::Idle, "", vec![], vec![]),
        ms(b, 2),
    );
    m.message(
        "E",
        ServerMsg::Ended {
            exit: 1,
            summary: Summary {
                allowed: 3,
                denied: 2,
                prompts: 1,
                guard: None,
            },
        },
        ms(b, 3),
    );
    m.message(
        "A",
        welcome(
            facts("A", "attn"),
            Section::Attention,
            "",
            vec![],
            vec![item("flood")],
        ),
        ms(b, 4),
    );
    assert_eq!(
        order(&m, ms(b, 10)),
        vec![
            (RowSection::Attention, "A".into()),
            (RowSection::Working, "W".into()),
            (RowSection::Idle, "I".into()),
            (RowSection::Ended, "E".into()),
        ]
    );
}

#[test]
fn ui_004_within_a_section_oldest_entry_first() {
    let b = Instant::now();
    let mut m = Model::new();
    for (i, id) in ["P", "Q", "R"].iter().enumerate() {
        m.message(
            id,
            welcome(facts(id, id), Section::Idle, "", vec![], vec![]),
            ms(b, i as u64),
        );
    }
    assert_eq!(
        order(&m, ms(b, 5))
            .iter()
            .map(|r| r.1.as_str())
            .collect::<Vec<_>>(),
        vec!["P", "Q", "R"]
    );
    // P becomes working, then back to idle: it now entered Idle last.
    m.message(
        "P",
        ServerMsg::Status {
            section: Section::Working,
            detail: "".into(),
            activity: None,
            attention: vec![],
        },
        ms(b, 10),
    );
    m.message(
        "P",
        ServerMsg::Status {
            section: Section::Idle,
            detail: "".into(),
            activity: None,
            attention: vec![],
        },
        ms(b, 20),
    );
    assert_eq!(
        order(&m, ms(b, 25))
            .iter()
            .map(|r| r.1.as_str())
            .collect::<Vec<_>>(),
        vec!["Q", "R", "P"]
    );
}

#[test]
fn ui_004_entry_time_is_when_it_entered_not_when_it_started() {
    let b = Instant::now();
    let mut m = Model::new();
    let mut old = facts("OLD", "old");
    old.start_ns -= 3_600_000_000_000;
    m.message(
        "NEW",
        welcome(facts("NEW", "new"), Section::Working, "", vec![], vec![]),
        ms(b, 0),
    );
    m.message(
        "OLD",
        welcome(old, Section::Idle, "", vec![], vec![]),
        ms(b, 1),
    );
    m.message(
        "OLD",
        ServerMsg::Status {
            section: Section::Working,
            detail: "".into(),
            activity: None,
            attention: vec![],
        },
        ms(b, 5),
    );
    assert_eq!(
        order(&m, ms(b, 6))
            .iter()
            .map(|r| r.1.as_str())
            .collect::<Vec<_>>(),
        vec!["NEW", "OLD"]
    );
}

#[test]
fn ui_004_a_status_with_the_same_section_keeps_the_entry_time() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "P",
        welcome(facts("P", "p"), Section::Working, "", vec![], vec![]),
        ms(b, 0),
    );
    m.message(
        "Q",
        welcome(facts("Q", "q"), Section::Working, "", vec![], vec![]),
        ms(b, 1),
    );
    m.message(
        "P",
        ServerMsg::Status {
            section: Section::Working,
            detail: "thinking".into(),
            activity: None,
            attention: vec![],
        },
        ms(b, 9),
    );
    assert_eq!(
        order(&m, ms(b, 10))
            .iter()
            .map(|r| r.1.as_str())
            .collect::<Vec<_>>(),
        vec!["P", "Q"]
    );
}

#[test]
fn ui_004_ended_rows_carry_exit_and_counts_until_dismissed() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "E",
        welcome(facts("E", "e"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "E",
        ServerMsg::Ended {
            exit: 3,
            summary: Summary {
                allowed: 240,
                denied: 11,
                prompts: 6,
                guard: None,
            },
        },
        b,
    );
    m.disconnected("E", false, b);
    let rows = m.rows(b);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].section, RowSection::Ended);
    let (exit, text) = rows[0].ended.clone().unwrap();
    assert_eq!(exit, 3);
    assert!(
        text.contains("240") && text.contains("11") && text.contains('6'),
        "{text}"
    );
    let out = m.input(Input::Char('x'), ms(b, 500));
    assert!(sends(&out).is_empty(), "dismissing is local");
    assert!(m.rows(ms(b, 500)).is_empty());
}

#[test]
fn ui_004_ended_rows_are_drawn_dimmed() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "E",
        welcome(facts("E", "gone"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "E",
        ServerMsg::Ended {
            exit: 0,
            summary: Summary {
                allowed: 1,
                denied: 0,
                prompts: 0,
                guard: None,
            },
        },
        b,
    );
    let text = lines(&m, 100, 20, b).join("\n");
    let row = text.lines().find(|l| l.contains("gone")).unwrap();
    assert!(row.contains("\x1b[2m"), "dim attribute: {row:?}");
}

#[test]
fn ui_004_a_live_session_that_reconnects_keeps_its_place() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "P",
        welcome(facts("P", "p"), Section::Idle, "", vec![], vec![]),
        ms(b, 0),
    );
    m.message(
        "Q",
        welcome(facts("Q", "q"), Section::Idle, "", vec![], vec![]),
        ms(b, 1),
    );
    m.disconnected("P", true, ms(b, 2));
    m.message(
        "P",
        welcome(facts("P", "p"), Section::Idle, "", vec![], vec![]),
        ms(b, 3),
    );
    assert_eq!(
        order(&m, ms(b, 4))
            .iter()
            .map(|r| r.1.as_str())
            .collect::<Vec<_>>(),
        vec!["P", "Q"]
    );
}

#[test]
fn ui_004_a_session_that_vanished_without_ended_is_removed() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "P",
        welcome(facts("P", "p"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.disconnected("P", false, b);
    assert!(
        m.rows(b)
            .iter()
            .all(|r| r.id != "P" || r.section == RowSection::Ended)
    );
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-005: what a row and the detail pane show

// @spec DASH-UI-005
#[test]
fn ui_005_row_fields() {
    let b = Instant::now();
    let mut m = Model::new();
    let mut f = facts("A", "rustcli");
    f.start_ns = now_ns() - 65_000_000_000;
    f.sigil = "K7QF".into();
    m.message(
        "A",
        welcome(
            f,
            Section::Working,
            "running: cargo (2m10s)",
            vec![],
            vec![],
        ),
        b,
    );
    let r = &m.rows(b)[0];
    assert_eq!(r.name, "rustcli");
    assert_eq!(r.agent, "claude");
    assert_eq!(r.detail, "running: cargo (2m10s)");
    assert_eq!(r.sigil, "K7QF");
    assert!(
        r.age >= Duration::from_secs(65) && r.age < Duration::from_secs(67),
        "{:?}",
        r.age
    );
    let text = lines(&m, 120, 30, b).join("\n");
    for want in [
        "rustcli",
        "claude",
        "running: cargo (2m10s)",
        "K7QF",
        "1m05s",
        "Working",
    ] {
        assert!(text.contains(want), "missing {want:?} in:\n{text}");
    }
}

#[test]
fn ui_005_section_headers_are_drawn() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![],
            vec![item("flood")],
        ),
        b,
    );
    m.message(
        "W",
        welcome(facts("W", "w"), Section::Working, "", vec![], vec![]),
        b,
    );
    m.message(
        "I",
        welcome(facts("I", "i"), Section::Idle, "", vec![], vec![]),
        b,
    );
    let text = lines(&m, 120, 40, b).join("\n");
    let pa = text.find("Needs attention").expect("attention header");
    let pw = text.find("Working").expect("working header");
    let pi = text.find("Idle").expect("idle header");
    assert!(pa < pw && pw < pi);
}

#[test]
fn ui_005_the_selected_sessions_prompts_are_shown_in_full() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![net_prompt(1, "first.example"), action_prompt(2)],
            vec![],
        ),
        b,
    );
    let text = lines(&m, 160, 50, b).join("\n");
    for want in [
        "first.example",
        "domain not in allowlist",
        "github.com",
        "POST",
        "/o/r.git/git-receive-pack",
        "git-push-ci",
        "push changing CI definitions",
        ".github/workflows/ci.yml added",
        "write",
    ] {
        assert!(text.contains(want), "missing {want:?}:\n{text}");
    }
}

#[test]
fn ui_005_unselected_sessions_prompts_are_not_expanded() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![net_prompt(1, "mine.example")],
            vec![],
        ),
        b,
    );
    m.message(
        "B",
        welcome(
            facts("B", "b"),
            Section::Attention,
            "",
            vec![net_prompt(2, "theirs.example")],
            vec![],
        ),
        ms(b, 1),
    );
    assert_eq!(m.selected().as_deref(), Some("A"));
    let text = lines(&m, 160, 50, b).join("\n");
    assert!(text.contains("mine.example"));
    assert!(!text.contains("theirs.example"), "{text}");
}

#[test]
fn ui_005_017_the_feed_is_closed_and_grouped_over_the_last_50() {
    let b = Instant::now();
    let mut m = Model::new();
    let feed: Vec<FeedEntry> = (0..60)
        .map(|n| FeedEntry {
            time_ns: n,
            kind: FeedKind::Denial {
                host: format!("h{n:02}.example"),
                rule: None,
                reason: "not_allowlisted".into(),
                plain: "the host isn't allowed in this session".into(),
            },
        })
        .collect();
    m.message(
        "A",
        ServerMsg::Welcome {
            version: VERSION,
            facts: facts("A", "a"),
            section: Section::Idle,
            detail: "".into(),
            activity: None,
            prompts: vec![],
            attention: vec![],
            feed: feed[..40].to_vec(),
        },
        b,
    );
    for e in &feed[40..] {
        m.message("A", ServerMsg::Feed(e.clone()), b);
    }
    // Closed, none of the feed is shown (DASH-UI-005); open, the dropdown groups the last 50
    // and names only those hosts' newest 5 groups (DASH-UI-017).
    let text = lines(&m, 160, 200, b).join("\n");
    assert!(!text.contains(".example"), "{text}");
    m.input(Input::Char(' '), b);
    let text = lines(&m, 160, 200, b).join("\n");
    assert!(!text.contains("h09.example"), "older than the last 50");
    for n in 55..60 {
        assert!(
            text.contains(&format!("denied h{n:02}.example")),
            "h{n:02}: {text}"
        );
    }
    assert!(text.contains("… 45 more"), "{text}");
}

#[test]
fn ui_005_lines_fit_the_screen() {
    let b = Instant::now();
    let mut m = Model::new();
    for i in 0..30 {
        let id = format!("S{i}");
        m.message(
            &id,
            welcome(
                facts(&id, &"n".repeat(40)),
                Section::Idle,
                &"d".repeat(200),
                vec![],
                vec![],
            ),
            b,
        );
    }
    for (w, h) in [(80u16, 24u16), (40, 10), (200, 60), (1, 1)] {
        let l = lines(&m, w, h, b);
        assert_eq!(l.len(), h as usize, "{w}x{h}");
        for line in &l {
            let visible = strip_sgr(line);
            assert!(
                visible.chars().count() <= w as usize,
                "{w}x{h}: {visible:?}"
            );
        }
    }
}

fn strip_sgr(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' && it.peek() == Some(&'[') {
            for d in it.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn ui_005_renamed_and_status_messages_update_the_row() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "old"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "A",
        ServerMsg::Renamed {
            name: "new".into(),
            desc: "d".into(),
        },
        b,
    );
    m.message(
        "A",
        ServerMsg::Status {
            section: Section::Working,
            detail: "thinking".into(),
            activity: None,
            attention: vec![],
        },
        b,
    );
    let r = &m.rows(b)[0];
    assert_eq!(
        (r.name.as_str(), r.detail.as_str(), r.section),
        ("new", "thinking", RowSection::Working)
    );
}

#[test]
fn ui_005_prompt_close_removes_the_prompt() {
    let b = Instant::now();
    let mut m = one_prompt(b);
    m.message(
        "A",
        ServerMsg::PromptClose {
            id: 7,
            outcome: "approve_once".into(),
            via: Via::Terminal,
        },
        b,
    );
    assert_eq!(m.selected_prompt(), None);
    assert!(!lines(&m, 120, 30, b).join("\n").contains("x.example"));
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-009: session strings are escaped whatever the session sent

// @spec DASH-UI-009
#[test]
fn ui_009_every_session_string_is_escaped() {
    let b = Instant::now();
    let evil = "a\u{1b}[2Jb\u{202e}c\u{200b}d\u{7}";
    let mut f = facts("A", evil);
    f.agent = evil.into();
    f.sigil = evil.into();
    let mut p = net_prompt(1, evil);
    p.reasons = vec![evil.into()];
    p.details = vec![evil.into()];
    let mut m = Model::new();
    m.message(
        "A",
        ServerMsg::Welcome {
            version: VERSION,
            facts: f,
            section: Section::Attention,
            detail: evil.into(),
            activity: None,
            prompts: vec![p],
            attention: vec![AttentionItem {
                id: "flood".into(),
                text: evil.into(),
            }],
            feed: vec![FeedEntry {
                time_ns: 1,
                kind: FeedKind::Denial {
                    host: evil.into(),
                    rule: Some(evil.into()),
                    reason: evil.into(),
                    plain: evil.into(),
                },
            }],
        },
        b,
    );
    let text = lines(&m, 400, 80, b).join("\n");
    let visible = strip_sgr(&text);
    for bad in ['\u{202e}', '\u{200b}', '\u{7}'] {
        assert!(!text.contains(bad), "raw {bad:?} reached the screen");
    }
    assert!(
        !text.contains("\u{1b}[2J"),
        "a session's escape sequence reached the screen"
    );
    assert!(
        visible.contains("\\u{1b}")
            && visible.contains("\\u{202e}")
            && visible.contains("\\u{200b}")
    );
}

#[test]
fn ui_009_renamed_and_status_strings_are_escaped_too() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "ok"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "A",
        ServerMsg::Renamed {
            name: "x\u{1b}]0;pwn\u{7}".into(),
            desc: "".into(),
        },
        b,
    );
    m.message(
        "A",
        ServerMsg::Status {
            section: Section::Working,
            detail: "\u{9b}31m".into(),
            activity: None,
            attention: vec![],
        },
        b,
    );
    let text = lines(&m, 200, 30, b).join("\n");
    assert!(
        !text.contains("\u{1b}]0;") && !text.contains('\u{9b}'),
        "{text:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-006: answering

// @spec DASH-UI-006
#[test]
fn ui_006_keys_send_their_choice_after_the_guard() {
    for (key, choice) in [
        ('o', Choice::ApproveOnce),
        ('s', Choice::AllowSession),
        ('d', Choice::Deny),
    ] {
        let b = Instant::now();
        let mut m = one_prompt(b);
        assert_eq!(
            sends(&m.input(Input::Char(key), ms(b, 399))),
            vec![],
            "{key} inside the guard"
        );
        assert_eq!(
            sends(&m.input(Input::Char(key), ms(b, 400))),
            vec![("A".to_string(), ClientMsg::Answer { prompt: 7, choice })],
            "{key}"
        );
    }
}

#[test]
fn ui_006_guard_is_400ms() {
    assert_eq!(PROMPT_GUARD, Duration::from_millis(400));
}

#[test]
fn ui_006_a_then_enter_allowlists_a_network_prompt() {
    let b = Instant::now();
    let mut m = one_prompt(b);
    assert_eq!(sends(&m.input(Input::Char('a'), ms(b, 500))), vec![]);
    assert_eq!(m.mode(), Mode::ConfirmAllow);
    assert!(
        lines(&m, 120, 30, ms(b, 500))
            .join("\n")
            .contains("x.example")
    );
    assert_eq!(
        sends(&m.input(Input::Enter, ms(b, 600))),
        vec![(
            "A".to_string(),
            ClientMsg::Answer {
                prompt: 7,
                choice: Choice::Allowlist
            }
        )]
    );
    assert_eq!(m.mode(), Mode::Normal);
}

#[test]
fn ui_006_a_then_any_other_key_cancels() {
    for k in [
        Input::Char('o'),
        Input::Char('d'),
        Input::Esc,
        Input::Char('a'),
        Input::Down,
        Input::Tab,
    ] {
        let b = Instant::now();
        let mut m = one_prompt(b);
        m.input(Input::Char('a'), ms(b, 500));
        assert_eq!(
            sends(&m.input(k.clone(), ms(b, 600))),
            vec![],
            "{k:?} cancels, sends nothing"
        );
        assert_eq!(m.mode(), Mode::Normal, "{k:?}");
    }
}

#[test]
fn ui_006_a_does_nothing_for_an_action_prompt() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![action_prompt(2)],
            vec![],
        ),
        b,
    );
    assert_eq!(sends(&m.input(Input::Char('a'), ms(b, 500))), vec![]);
    assert_eq!(m.mode(), Mode::Normal);
    assert_eq!(sends(&m.input(Input::Enter, ms(b, 600))), vec![]);
}

#[test]
fn ui_006_a_inside_the_guard_is_ignored() {
    let b = Instant::now();
    let mut m = one_prompt(b);
    m.input(Input::Char('a'), ms(b, 100));
    assert_eq!(m.mode(), Mode::Normal);
    assert_eq!(sends(&m.input(Input::Enter, ms(b, 500))), vec![]);
}

#[test]
fn ui_006_switching_prompts_restarts_the_guard() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![net_prompt(1, "one"), net_prompt(2, "two")],
            vec![],
        ),
        b,
    );
    assert_eq!(m.selected_prompt(), Some(1));
    m.input(Input::Tab, ms(b, 1_000));
    assert_eq!(m.selected_prompt(), Some(2));
    assert_eq!(
        sends(&m.input(Input::Char('o'), ms(b, 1_200))),
        vec![],
        "200 ms after it was selected"
    );
    assert_eq!(
        sends(&m.input(Input::Char('o'), ms(b, 1_400))),
        vec![(
            "A".to_string(),
            ClientMsg::Answer {
                prompt: 2,
                choice: Choice::ApproveOnce
            }
        )]
    );
}

#[test]
fn ui_006_switching_sessions_restarts_the_guard() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![net_prompt(1, "one")],
            vec![],
        ),
        b,
    );
    m.message(
        "B",
        welcome(
            facts("B", "b"),
            Section::Attention,
            "",
            vec![net_prompt(9, "nine")],
            vec![],
        ),
        b,
    );
    m.input(Input::Down, ms(b, 1_000));
    assert_eq!(m.selected().as_deref(), Some("B"));
    assert_eq!(sends(&m.input(Input::Char('d'), ms(b, 1_100))), vec![]);
    assert_eq!(
        sends(&m.input(Input::Char('d'), ms(b, 1_400))),
        vec![(
            "B".to_string(),
            ClientMsg::Answer {
                prompt: 9,
                choice: Choice::Deny
            }
        )]
    );
}

#[test]
fn ui_006_a_prompt_that_takes_the_selected_slot_gets_its_own_guard() {
    // The selected prompt closes (answered at the terminal) and the next slides into view: a
    // key pressed for the old one must not answer the new one.
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![net_prompt(1, "one"), net_prompt(2, "two")],
            vec![],
        ),
        b,
    );
    m.message(
        "A",
        ServerMsg::PromptClose {
            id: 1,
            outcome: "approve_once".into(),
            via: Via::Terminal,
        },
        ms(b, 1_000),
    );
    assert_eq!(m.selected_prompt(), Some(2));
    assert_eq!(sends(&m.input(Input::Char('o'), ms(b, 1_050))), vec![]);
    assert_eq!(sends(&m.input(Input::Char('o'), ms(b, 1_400))).len(), 1);
}

#[test]
fn ui_006_a_new_prompt_arriving_does_not_steal_the_selection() {
    let b = Instant::now();
    let mut m = one_prompt(b);
    m.message(
        "A",
        ServerMsg::PromptOpen(net_prompt(8, "later")),
        ms(b, 450),
    );
    assert_eq!(m.selected_prompt(), Some(7));
    assert_eq!(
        sends(&m.input(Input::Char('o'), ms(b, 460))),
        vec![(
            "A".to_string(),
            ClientMsg::Answer {
                prompt: 7,
                choice: Choice::ApproveOnce
            }
        )]
    );
}

#[test]
fn ui_006_the_first_prompt_arriving_in_a_selected_session_starts_its_guard_then() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "a"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "A",
        ServerMsg::PromptOpen(net_prompt(3, "new")),
        ms(b, 5_000),
    );
    assert_eq!(sends(&m.input(Input::Char('o'), ms(b, 5_100))), vec![]);
    assert_eq!(sends(&m.input(Input::Char('o'), ms(b, 5_400))).len(), 1);
}

#[test]
fn ui_006_help_and_rename_screens_hide_the_prompt_so_keys_do_nothing() {
    let b = Instant::now();
    let mut m = one_prompt(b);
    m.input(Input::Char('?'), ms(b, 500));
    assert_eq!(m.mode(), Mode::Help);
    assert_eq!(sends(&m.input(Input::Char('o'), ms(b, 600))), vec![]);
    m.input(Input::Esc, ms(b, 700));
    assert_eq!(m.mode(), Mode::Normal);
    // Back from help, the prompt is visible again from now: a fresh guard.
    assert_eq!(sends(&m.input(Input::Char('o'), ms(b, 800))), vec![]);
    assert_eq!(sends(&m.input(Input::Char('o'), ms(b, 1_100))).len(), 1);
}

#[test]
fn ui_006_no_prompt_no_answer() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "a"), Section::Idle, "", vec![], vec![]),
        b,
    );
    for k in ['o', 's', 'd', 'a'] {
        assert_eq!(sends(&m.input(Input::Char(k), ms(b, 5_000))), vec![], "{k}");
    }
}

#[test]
fn ui_006_no_sessions_no_crash() {
    let b = Instant::now();
    let mut m = Model::new();
    for k in [
        Input::Char('o'),
        Input::Up,
        Input::Down,
        Input::Tab,
        Input::Char('x'),
        Input::Char('r'),
        Input::Enter,
        Input::Char('F'),
    ] {
        assert_eq!(sends(&m.input(k, b)), vec![]);
    }
    assert_eq!(lines(&m, 80, 24, b).len(), 24);
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-007: navigation and other keys

// @spec DASH-UI-007
#[test]
fn ui_007_arrows_and_jk_move_the_selection_in_display_order() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "I",
        welcome(facts("I", "i"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![],
            vec![item("flood")],
        ),
        b,
    );
    m.message(
        "W",
        welcome(facts("W", "w"), Section::Working, "", vec![], vec![]),
        b,
    );
    assert_eq!(
        m.selected().as_deref(),
        Some("I"),
        "the first session stays selected as others arrive"
    );
    m.input(Input::Up, b);
    assert_eq!(m.selected().as_deref(), Some("W"));
    m.input(Input::Char('k'), b);
    assert_eq!(m.selected().as_deref(), Some("A"));
    m.input(Input::Char('j'), b);
    assert_eq!(m.selected().as_deref(), Some("W"));
    m.input(Input::Down, b);
    assert_eq!(m.selected().as_deref(), Some("I"));
}

#[test]
fn ui_007_the_selection_follows_its_session_when_rows_reorder() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "P",
        welcome(facts("P", "p"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "Q",
        welcome(facts("Q", "q"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.input(Input::Down, b);
    assert_eq!(m.selected().as_deref(), Some("Q"));
    m.message(
        "Q",
        ServerMsg::Status {
            section: Section::Attention,
            detail: "".into(),
            activity: None,
            attention: vec![item("flood")],
        },
        b,
    );
    assert_eq!(m.selected().as_deref(), Some("Q"));
}

#[test]
fn ui_007_tab_cycles_the_selected_sessions_prompts() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![net_prompt(1, "1"), net_prompt(2, "2"), net_prompt(3, "3")],
            vec![],
        ),
        b,
    );
    let mut seen = vec![m.selected_prompt().unwrap()];
    for _ in 0..3 {
        m.input(Input::Tab, b);
        seen.push(m.selected_prompt().unwrap());
    }
    assert_eq!(seen, vec![1, 2, 3, 1]);
}

#[test]
fn ui_007_r_renames_the_selected_session() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "old"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.input(Input::Char('r'), b);
    assert!(matches!(m.mode(), Mode::Rename(_)));
    // Typing keys there are text, not commands.
    for _ in 0..3 {
        m.input(Input::Backspace, b);
    }
    for c in "api".chars() {
        assert_eq!(sends(&m.input(Input::Char(c), b)), vec![]);
    }
    assert_eq!(m.mode(), Mode::Rename("api".into()));
    assert_eq!(
        sends(&m.input(Input::Enter, b)),
        vec![(
            "A".to_string(),
            ClientMsg::Rename {
                name: Some("api".into()),
                desc: None
            }
        )]
    );
    assert_eq!(m.mode(), Mode::Normal);
}

#[test]
fn ui_007_rename_starts_from_the_current_name_and_esc_cancels() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "old"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.input(Input::Char('r'), b);
    assert_eq!(m.mode(), Mode::Rename("old".into()));
    m.input(Input::Char('q'), b);
    assert_eq!(
        m.mode(),
        Mode::Rename("oldq".into()),
        "q is text here, not quit"
    );
    assert_eq!(sends(&m.input(Input::Esc, b)), vec![]);
    assert_eq!(m.mode(), Mode::Normal);
}

#[test]
fn ui_007_e_edits_the_description() {
    let b = Instant::now();
    let mut m = Model::new();
    let mut f = facts("A", "a");
    f.desc = String::new();
    m.message("A", welcome(f, Section::Idle, "", vec![], vec![]), b);
    m.input(Input::Char('e'), b);
    assert_eq!(m.mode(), Mode::Describe(String::new()));
    for c in "fix it".chars() {
        m.input(Input::Char(c), b);
    }
    assert_eq!(
        sends(&m.input(Input::Enter, b)),
        vec![(
            "A".to_string(),
            ClientMsg::Rename {
                name: None,
                desc: Some("fix it".into())
            }
        )]
    );
}

#[test]
fn ui_007_x_acknowledges_a_burst() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![],
            vec![item("burst:host:x.example")],
        ),
        b,
    );
    assert_eq!(
        sends(&m.input(Input::Char('x'), b)),
        vec![(
            "A".to_string(),
            ClientMsg::Ack {
                item: "burst:host:x.example".into()
            }
        )]
    );
}

#[test]
fn ui_007_x_hides_a_guard_item_in_this_dash_only() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![],
            vec![item("guard:4")],
        ),
        b,
    );
    assert_eq!(
        sends(&m.input(Input::Char('x'), b)),
        vec![],
        "nothing sent: it isn't resolved"
    );
    let text = lines(&m, 120, 30, b).join("\n");
    assert!(!text.contains("text of guard:4"), "{text}");
    // A later status that still carries it doesn't bring it back.
    m.message(
        "A",
        ServerMsg::Status {
            section: Section::Attention,
            detail: "".into(),
            activity: None,
            attention: vec![item("guard:4")],
        },
        b,
    );
    assert!(!lines(&m, 120, 30, b).join("\n").contains("text of guard:4"));
}

#[test]
fn ui_007_x_does_not_dismiss_prompts_or_floods() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "a"),
            Section::Attention,
            "",
            vec![net_prompt(1, "p")],
            vec![item("prompt:1"), item("flood")],
        ),
        b,
    );
    assert_eq!(sends(&m.input(Input::Char('x'), ms(b, 1_000))), vec![]);
    assert_eq!(m.selected_prompt(), Some(1));
}

#[test]
fn ui_007_shift_f_overrides_an_active_flood_after_the_guard() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "a"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "A",
        ServerMsg::Status {
            section: Section::Attention,
            detail: "".into(),
            activity: None,
            attention: vec![item("flood")],
        },
        ms(b, 1_000),
    );
    assert_eq!(
        sends(&m.input(Input::Char('F'), ms(b, 1_200))),
        vec![],
        "inside the guard"
    );
    assert_eq!(
        sends(&m.input(Input::Char('F'), ms(b, 1_400))),
        vec![("A".to_string(), ClientMsg::FloodOverride)]
    );
}

#[test]
fn ui_007_f_without_a_flood_and_lowercase_f_do_nothing() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "a"), Section::Idle, "", vec![], vec![]),
        b,
    );
    assert_eq!(sends(&m.input(Input::Char('F'), ms(b, 5_000))), vec![]);
    m.message(
        "A",
        ServerMsg::Status {
            section: Section::Attention,
            detail: "".into(),
            activity: None,
            attention: vec![item("flood")],
        },
        ms(b, 5_000),
    );
    assert_eq!(sends(&m.input(Input::Char('f'), ms(b, 9_000))), vec![]);
}

#[test]
fn ui_007_help_screen() {
    let b = Instant::now();
    let mut m = Model::new();
    m.input(Input::Char('?'), b);
    assert_eq!(m.mode(), Mode::Help);
    let text = lines(&m, 100, 40, b).join("\n");
    for k in ["o", "s", "a", "d", "Tab", "r", "e", "x", "F", "q"] {
        assert!(text.contains(k), "help names {k}");
    }
}

#[test]
fn ui_007_q_quits_at_once_without_prompts() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "a"), Section::Idle, "", vec![], vec![]),
        b,
    );
    assert_eq!(m.input(Input::Char('q'), b), vec![Out::Quit]);
}

#[test]
fn ui_007_q_with_prompts_open_asks_first() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "a"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "B",
        welcome(
            facts("B", "b"),
            Section::Attention,
            "",
            vec![net_prompt(1, "p")],
            vec![],
        ),
        b,
    );
    assert_eq!(
        m.input(Input::Char('q'), b),
        vec![],
        "any session's prompt counts"
    );
    assert_eq!(m.mode(), Mode::ConfirmQuit);
    assert!(
        lines(&m, 100, 30, b)
            .join("\n")
            .to_lowercase()
            .contains("quit")
    );
    assert_eq!(m.input(Input::Char('n'), b), vec![]);
    assert_eq!(m.mode(), Mode::Normal);
    m.input(Input::Char('q'), b);
    assert_eq!(m.input(Input::Esc, b), vec![]);
    assert_eq!(m.mode(), Mode::Normal);
    m.input(Input::Char('q'), b);
    assert_eq!(m.input(Input::Char('y'), b), vec![Out::Quit]);
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-003: reconnect backoff; DASH-UI-002: rescan interval

// @spec DASH-UI-003
#[test]
fn ui_003_backoff_doubles_from_100ms_to_5s() {
    let mut b = Backoff::default();
    let got: Vec<u64> = (0..9).map(|_| b.next().as_millis() as u64).collect();
    assert_eq!(
        got,
        vec![100, 200, 400, 800, 1_600, 3_200, 5_000, 5_000, 5_000]
    );
    b.reset();
    assert_eq!(b.next(), Duration::from_millis(100));
}

// @spec DASH-UI-002
#[test]
fn ui_002_rescan_every_2s() {
    assert_eq!(RESCAN, Duration::from_secs(2));
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-008: terminal restore (the writer half; raw mode and signals in cli_dash_session.rs)

// @spec DASH-UI-008
#[test]
fn ui_008_guard_enters_and_restores_the_screen() {
    let mut buf = Vec::new();
    {
        let g = TerminalGuard::enter(&mut buf);
        drop(g);
    }
    let s = String::from_utf8_lossy(&buf);
    let enter = s.find("\x1b[?1049h").expect("alternate screen");
    let hide = s.find("\x1b[?25l").expect("cursor hidden");
    let show = s.rfind("\x1b[?25h").expect("cursor shown");
    let leave = s.rfind("\x1b[?1049l").expect("main screen back");
    assert!(enter < leave && hide < show);
}

#[test]
fn ui_008_guard_restores_on_panic() {
    let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    struct W(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for W {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let b2 = buf.clone();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _g = TerminalGuard::enter(W(b2));
        panic!("boom");
    }));
    assert!(r.is_err());
    let s = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
    assert!(
        s.ends_with("\x1b[?1049l") || s.contains("\x1b[?1049l"),
        "{s:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// DASH-NAME-002 and CLI-CMD-001: parsing

fn a(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

// @spec CLI-CMD-001
#[test]
fn cmd_001_dash_is_a_command() {
    assert_eq!(args::parse(&a(&["dash"])).unwrap(), Cmd::Dash);
    assert!(args::COMMANDS.contains(&"dash"));
    assert_eq!(args::COMMANDS.len(), 16);
    let e = args::parse(&a(&["dash", "extra"])).expect_err("no arguments");
    assert!(e.message.to_lowercase().contains("usage"), "{}", e.message);
    assert!(args::parse(&a(&["das"])).is_err(), "no abbreviations");
}

// @spec DASH-NAME-002
#[test]
fn name_002_run_takes_name_and_desc() {
    let run = |v: &[&str]| match args::parse(&a(v)).unwrap() {
        Cmd::Run(r) => r,
        o => panic!("{o:?}"),
    };
    let r = run(&[
        "run",
        "--name",
        "api",
        "--desc",
        "fixes the api",
        "--",
        "claude",
    ]);
    assert_eq!(r.name.as_deref(), Some("api"));
    assert_eq!(r.desc.as_deref(), Some("fixes the api"));
    assert_eq!(r.command, a(&["claude"]));
    let r = run(&["run", "--name=api", "--desc=", "claude"]);
    assert_eq!(r.name.as_deref(), Some("api"));
    assert_eq!(r.desc.as_deref(), Some(""));
    let r = run(&["run", "claude", "--name", "x"]);
    assert_eq!(r.name, None, "after the command they belong to it");
    assert_eq!(r.command, a(&["claude", "--name", "x"]));
    let r = run(&["run", "claude"]);
    assert_eq!((r.name, r.desc), (None, None));
}

#[test]
fn name_002_out_of_range_values_are_usage_errors() {
    for v in [
        vec!["run", "--name", "", "claude"],
        vec!["run", "--name=", "claude"],
        vec!["run", "--name", &"n".repeat(41), "claude"],
        vec!["run", "--desc", &"d".repeat(121), "claude"],
        vec!["run", "--name"],
        vec!["run", "--desc"],
    ] {
        let v: Vec<&str> = v.iter().map(|s| s.as_ref()).collect();
        let e = args::parse(&a(&v)).expect_err(&format!("{v:?}"));
        assert!(
            e.message.to_lowercase().contains("usage"),
            "{v:?}: {}",
            e.message
        );
    }
    let forty = "n".repeat(40);
    let hundred_twenty = "d".repeat(120);
    assert!(
        args::parse(&a(&[
            "run",
            "--name",
            &forty,
            "--desc",
            &hundred_twenty,
            "claude"
        ]))
        .is_ok()
    );
}

#[test]
fn name_002_a_name_that_starts_with_a_dash_is_a_value() {
    let Cmd::Run(r) = args::parse(&a(&["run", "--name", "-x", "claude"])).unwrap() else {
        panic!()
    };
    assert_eq!(r.name.as_deref(), Some("-x"));
}

#[test]
fn name_002_usage_line_names_the_options() {
    let u = args::usage_line("run");
    assert!(
        u.contains("--name <text>") && u.contains("--desc <text>"),
        "{u}"
    );
}

// @spec DASH-NAME-003
#[test]
fn name_003_run_stores_names_escaped() {
    let Cmd::Run(r) = args::parse(&a(&[
        "run",
        "--name",
        "a\u{7}b",
        "--desc",
        "x\u{202e}y",
        "claude",
    ]))
    .unwrap() else {
        panic!()
    };
    assert_eq!(r.name.as_deref(), Some("a\\u{7}b"));
    assert_eq!(r.desc.as_deref(), Some("x\\u{202e}y"));
}

#[test]
fn ui_005_title_and_empty_state() {
    let b = Instant::now();
    let m = Model::new();
    let l = lines(&m, 80, 24, b);
    assert!(l[0].contains("muzzle dash"), "{:?}", l[0]);
    assert!(l.join("\n").contains("no sessions"), "{l:?}");
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-010: a new prompt takes the selection only when the selected session has none

/// `A` (no prompts) selected, `B` connected with none.
fn two_quiet(b: Instant) -> Model {
    let mut m = Model::new();
    for (id, n) in [("A", "alpha"), ("B", "beta")] {
        m.message(
            id,
            welcome(facts(id, n), Section::Working, "", vec![], vec![]),
            b,
        );
    }
    assert_eq!(m.selected().as_deref(), Some("A"));
    m
}

// @spec DASH-UI-010
#[test]
fn ui_010_a_prompt_in_another_session_takes_an_empty_selection() {
    let b = Instant::now();
    let mut m = two_quiet(b);
    m.message(
        "B",
        ServerMsg::PromptOpen(net_prompt(4, "b.example")),
        ms(b, 5_000),
    );
    assert_eq!(m.selected().as_deref(), Some("B"));
    assert_eq!(m.selected_prompt(), Some(4));
    // The guard runs from the move: a key 100 ms later answers nothing, anywhere.
    assert_eq!(sends(&m.input(Input::Char('o'), ms(b, 5_100))), vec![]);
    assert_eq!(
        sends(&m.input(Input::Char('o'), ms(b, 5_400))),
        vec![(
            "B".to_string(),
            ClientMsg::Answer {
                prompt: 4,
                choice: Choice::ApproveOnce
            }
        )]
    );
}

#[test]
fn ui_010_the_selection_stays_on_a_session_with_its_own_prompt() {
    let b = Instant::now();
    let mut m = one_prompt(b);
    m.message(
        "B",
        welcome(facts("B", "beta"), Section::Working, "", vec![], vec![]),
        b,
    );
    m.message(
        "B",
        ServerMsg::PromptOpen(net_prompt(4, "b.example")),
        ms(b, 450),
    );
    assert_eq!(m.selected().as_deref(), Some("A"));
    assert_eq!(m.selected_prompt(), Some(7));
    assert_eq!(
        sends(&m.input(Input::Char('o'), ms(b, 460))),
        vec![(
            "A".to_string(),
            ClientMsg::Answer {
                prompt: 7,
                choice: Choice::ApproveOnce
            }
        )]
    );
}

#[test]
fn ui_010_the_first_asker_keeps_the_selection_when_a_second_asks() {
    let b = Instant::now();
    let mut m = two_quiet(b);
    m.message(
        "C",
        welcome(facts("C", "gamma"), Section::Working, "", vec![], vec![]),
        b,
    );
    m.message(
        "B",
        ServerMsg::PromptOpen(net_prompt(4, "b.example")),
        ms(b, 1_000),
    );
    m.message(
        "C",
        ServerMsg::PromptOpen(net_prompt(5, "c.example")),
        ms(b, 1_200),
    );
    assert_eq!(m.selected().as_deref(), Some("B"));
    assert_eq!(m.selected_prompt(), Some(4));
}

#[test]
fn ui_010_no_move_while_typing_a_name_or_description_or_confirming() {
    let b = Instant::now();
    for (keys, want) in [
        (vec![Input::Char('r')], Mode::Rename("alpha".into())),
        (vec![Input::Char('e')], Mode::Describe("alpha desc".into())),
        (vec![Input::Char('?')], Mode::Help),
    ] {
        let mut m = two_quiet(b);
        for k in keys {
            m.input(k, ms(b, 1_000));
        }
        assert_eq!(m.mode(), want);
        m.message(
            "B",
            ServerMsg::PromptOpen(net_prompt(4, "b.example")),
            ms(b, 2_000),
        );
        assert_eq!(m.selected().as_deref(), Some("A"), "{want:?}");
        assert_eq!(m.mode(), want, "the mode is untouched");
    }
    // A confirmation (quit with prompts open) also holds it.
    let mut m = one_prompt(b);
    m.message(
        "B",
        welcome(facts("B", "beta"), Section::Working, "", vec![], vec![]),
        b,
    );
    m.input(Input::Char('q'), ms(b, 1_000));
    assert_eq!(m.mode(), Mode::ConfirmQuit);
    m.message(
        "B",
        ServerMsg::PromptOpen(net_prompt(4, "b.example")),
        ms(b, 2_000),
    );
    assert_eq!(m.selected().as_deref(), Some("A"));
}

#[test]
fn ui_010_an_ended_selected_session_gives_way() {
    let b = Instant::now();
    let mut m = two_quiet(b);
    m.message(
        "A",
        ServerMsg::Ended {
            exit: 0,
            summary: Summary {
                allowed: 0,
                denied: 0,
                prompts: 0,
                guard: None,
            },
        },
        b,
    );
    m.message(
        "B",
        ServerMsg::PromptOpen(net_prompt(4, "b.example")),
        ms(b, 1_000),
    );
    assert_eq!(m.selected().as_deref(), Some("B"));
}

#[test]
fn ui_010_a_session_connecting_with_prompts_takes_an_empty_selection() {
    let b = Instant::now();
    let mut m = two_quiet(b);
    m.message(
        "C",
        welcome(
            facts("C", "gamma"),
            Section::Attention,
            "",
            vec![net_prompt(9, "c.example")],
            vec![item("prompt:9")],
        ),
        ms(b, 1_000),
    );
    assert_eq!(m.selected().as_deref(), Some("C"));
    assert_eq!(m.selected_prompt(), Some(9));
    assert_eq!(sends(&m.input(Input::Char('d'), ms(b, 1_200))), vec![]);
    assert_eq!(sends(&m.input(Input::Char('d'), ms(b, 1_400))).len(), 1);
}

#[test]
fn ui_010_the_selected_session_answering_its_last_prompt_does_not_jump_back() {
    // Once moved, the selection stays put when the prompt closes.
    let b = Instant::now();
    let mut m = two_quiet(b);
    m.message(
        "B",
        ServerMsg::PromptOpen(net_prompt(4, "b.example")),
        ms(b, 1_000),
    );
    m.message(
        "B",
        ServerMsg::PromptClose {
            id: 4,
            outcome: "approve_once".into(),
            via: Via::Dash,
        },
        ms(b, 2_000),
    );
    assert_eq!(m.selected().as_deref(), Some("B"));
    assert_eq!(m.selected_prompt(), None);
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-005 / UI-004 amendments: Idle rows show no detail; counts are singular for one

// @spec DASH-UI-005
#[test]
fn ui_005_idle_rows_show_no_status_detail() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "alpha"),
            Section::Idle,
            "running: sleep (4s)",
            vec![],
            vec![],
        ),
        b,
    );
    assert_eq!(m.rows(b)[0].detail, "");
    let text = lines(&m, 120, 30, b).join("\n");
    assert!(!text.contains("running: sleep"), "{text}");
    // Back to Working, the detail shows again.
    m.message(
        "A",
        ServerMsg::Status {
            section: Section::Working,
            detail: "running: sleep (5s)".into(),
            activity: None,
            attention: vec![],
        },
        ms(b, 1_000),
    );
    assert_eq!(m.rows(b)[0].detail, "running: sleep (5s)");
}

// @spec DASH-UI-004
#[test]
fn ui_004_summary_counts_are_singular_for_one() {
    let s = |prompts| Summary {
        allowed: 5,
        denied: 0,
        prompts,
        guard: None,
    };
    assert_eq!(
        summary_text(0, &s(1)),
        "exit 0 · 5 allowed, 0 denied, 1 prompt"
    );
    assert_eq!(
        summary_text(0, &s(2)),
        "exit 0 · 5 allowed, 0 denied, 2 prompts"
    );
    assert_eq!(
        summary_text(3, &s(0)),
        "exit 3 · 5 allowed, 0 denied, 0 prompts"
    );
}

// ---------------------------------------------------------------------------------------------
// DASH-STAT-001's CPU rule: a process tree's CPU includes children that already exited

// @spec DASH-STAT-001
#[test]
fn stat_001_cpu_counts_children_that_ran_and_were_reaped() {
    use std::io::BufRead;
    // The outer shell runs a CPU-bound child to completion, says so, then sleeps.
    let mut c = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            "/bin/sh -c 'i=0; while [ $i -lt 400000 ]; do i=$((i+1)); done'; echo done; sleep 20",
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(c.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "done");
    let p = muzzle_cli::proctree::read(&[c.id() as i32]);
    let _ = c.kill();
    let _ = c.wait();
    assert_eq!(p.len(), 1);
    assert!(
        p[0].cpu >= Duration::from_millis(100),
        "the reaped child's CPU is counted: {:?}",
        p[0].cpu
    );
}

// =============================================================================================
// Detached sessions, attach and stop, on the dash's side (DASH-DET-004..006, DASH-ATT-010..016,
// DASH-STOP-002, DASH-UI-005, DASH-UI-007), and `run --detach` / `attach` parsing (CLI-CMD-001,
// CLI-CMD-008).

use muzzle_cli::dash::attach::{
    DetachKey, KeyFilter, Target, View, WordsError, resolve, split_words, status_line,
};

fn detached(id: &str, name: &str) -> Facts {
    let mut f = facts(id, name);
    f.detached = true;
    f
}

fn ended(m: &mut Model, id: &str, at: Instant) {
    m.message(
        id,
        ServerMsg::Ended {
            exit: 0,
            summary: Summary {
                allowed: 0,
                denied: 0,
                prompts: 0,
                guard: None,
            },
        },
        at,
    );
}

fn select(m: &mut Model, id: &str, b: Instant) {
    for _ in 0..20 {
        if m.selected().as_deref() == Some(id) {
            return;
        }
        m.input(Input::Down, b);
    }
    panic!("never selected {id}");
}

fn type_str(m: &mut Model, s: &str, b: Instant) -> Vec<Out> {
    let mut out = vec![];
    for c in s.chars() {
        out.extend(m.input(Input::Char(c), b));
    }
    out
}

fn form(m: &Model) -> Form {
    match m.mode() {
        Mode::NewSession(f) => f,
        o => panic!("not in the form: {o:?}"),
    }
}

/// Clear the form's current field.
fn clear_field(m: &mut Model, b: Instant) {
    for _ in 0..200 {
        m.input(Input::Backspace, b);
    }
}

fn tmpdir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-005: the detached marker

// @spec DASH-UI-005
#[test]
fn ui_005_rows_say_whether_a_session_is_detached() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(detached("A", "alpha"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "B",
        welcome(facts("B", "beta"), Section::Idle, "", vec![], vec![]),
        ms(b, 1),
    );
    let rows = m.rows(b);
    let a = rows.iter().find(|r| r.id == "A").unwrap();
    let bb = rows.iter().find(|r| r.id == "B").unwrap();
    assert!(a.detached);
    assert!(!bb.detached);
}

#[test]
fn ui_005_the_detached_marker_is_drawn_on_its_row_only() {
    let b = Instant::now();
    let draw = |det: bool| {
        let mut m = Model::new();
        let f = if det {
            detached("A", "alpha")
        } else {
            facts("A", "alpha")
        };
        m.message("A", welcome(f, Section::Idle, "", vec![], vec![]), b);
        lines(&m, 120, 20, b)
    };
    let (d, n) = (draw(true), draw(false));
    let row = |ls: &Vec<String>| ls.iter().find(|l| l.contains("alpha")).unwrap().clone();
    assert_ne!(
        strip_sgr(&row(&d)),
        strip_sgr(&row(&n)),
        "a detached row looks different"
    );
    // Only the row differs: the title and the rest are unchanged.
    assert_eq!(d.len(), n.len());
    let differing = d.iter().zip(&n).filter(|(x, y)| x != y).count();
    assert_eq!(differing, 1, "{d:#?}\n{n:#?}");
}

// ---------------------------------------------------------------------------------------------
// DASH-UI-007 / DASH-DET-004: the `n` form

// @spec DASH-DET-004, DASH-UI-007
#[test]
fn det_004_n_opens_the_form_with_its_defaults() {
    let b = Instant::now();
    let d = tmpdir();
    let mut m = Model::new();
    m.cwd = d.path().to_path_buf();
    assert_eq!(m.input(Input::Char('n'), b), vec![]);
    assert_eq!(
        form(&m),
        Form {
            dir: d.path().display().to_string(),
            command: "claude".into(),
            name: String::new(),
            desc: String::new(),
            field: 0,
            error: None,
        }
    );
}

#[test]
fn det_004_n_works_with_no_sessions_and_with_sessions() {
    let b = Instant::now();
    let mut m = Model::new();
    m.cwd = tmpdir().path().to_path_buf();
    m.input(Input::Char('n'), b);
    assert!(matches!(m.mode(), Mode::NewSession(_)));
    let mut m = one_prompt(b);
    m.input(Input::Char('n'), b);
    assert!(matches!(m.mode(), Mode::NewSession(_)));
}

#[test]
fn det_004_esc_cancels_without_starting_anything() {
    let b = Instant::now();
    let mut m = Model::new();
    m.cwd = tmpdir().path().to_path_buf();
    m.input(Input::Char('n'), b);
    type_str(&mut m, "xyz", b);
    assert_eq!(m.input(Input::Esc, b), vec![]);
    assert_eq!(m.mode(), Mode::Normal);
    assert_eq!(m.last_command, None, "nothing was started");
    // The next form starts from the defaults again, not from the cancelled text.
    m.input(Input::Char('n'), b);
    assert_eq!(form(&m).command, "claude");
}

#[test]
fn det_004_down_moves_through_the_fields_and_typing_edits_the_current_one() {
    let b = Instant::now();
    let d = tmpdir();
    let mut m = Model::new();
    m.cwd = d.path().to_path_buf();
    m.input(Input::Char('n'), b);
    m.input(Input::Down, b);
    assert_eq!(form(&m).field, 1);
    clear_field(&mut m, b);
    type_str(&mut m, "codex --full-auto", b);
    m.input(Input::Down, b);
    type_str(&mut m, "api", b);
    m.input(Input::Down, b);
    type_str(&mut m, "fixes it", b);
    let f = form(&m);
    assert_eq!(
        (
            f.command.as_str(),
            f.name.as_str(),
            f.desc.as_str(),
            f.field
        ),
        ("codex --full-auto", "api", "fixes it", 3)
    );
    assert_eq!(
        f.dir,
        d.path().display().to_string(),
        "the directory is untouched"
    );
    // Tab in the last field (the description) wraps to the first.
    m.input(Input::Tab, b);
    assert_eq!(form(&m).field, 0);
}

#[test]
fn det_004_keys_in_the_form_are_text_not_commands() {
    let b = Instant::now();
    let mut m = one_prompt(ms(b, 0));
    m.cwd = tmpdir().path().to_path_buf();
    m.input(Input::Char('n'), b);
    m.input(Input::Down, b);
    clear_field(&mut m, b);
    // Answer, quit, stop, help and new-session keys, long after the prompt's guard.
    let late = ms(b, 5_000);
    let out = type_str(&mut m, "osadqXnrex?F", late);
    assert_eq!(out, vec![], "no answer, quit, stop or start");
    assert_eq!(form(&m).command, "osadqXnrex?F");
    assert!(matches!(m.mode(), Mode::NewSession(_)));
}

#[test]
fn det_004_a_prompt_arriving_while_the_form_is_open_moves_nothing() {
    let b = Instant::now();
    let mut m = two_quiet(b);
    m.cwd = tmpdir().path().to_path_buf();
    let before = m.selected();
    m.input(Input::Char('n'), b);
    m.message(
        "B",
        ServerMsg::PromptOpen(net_prompt(3, "late.example")),
        ms(b, 10),
    );
    assert_eq!(m.selected(), before, "DASH-UI-010: no move while typing");
    assert!(matches!(m.mode(), Mode::NewSession(_)));
}

// @spec DASH-DET-004, DASH-DET-005
#[test]
fn det_004_enter_submits_the_split_command() {
    let b = Instant::now();
    let d = tmpdir();
    let mut m = Model::new();
    m.cwd = d.path().to_path_buf();
    m.input(Input::Char('n'), b);
    m.input(Input::Down, b);
    clear_field(&mut m, b);
    type_str(&mut m, r#"codex 'two words' "a \"q\"" x\ y"#, b);
    m.input(Input::Down, b);
    type_str(&mut m, "api", b);
    m.input(Input::Down, b);
    type_str(&mut m, "does things", b);
    let out = m.input(Input::Enter, b);
    assert_eq!(
        out,
        vec![Out::Start(StartReq {
            dir: d.path().to_path_buf(),
            words: vec![
                "codex".into(),
                "two words".into(),
                "a \"q\"".into(),
                "x y".into()
            ],
            name: Some("api".into()),
            desc: Some("does things".into()),
        })]
    );
    assert_eq!(m.mode(), Mode::Normal);
}

#[test]
fn det_004_empty_name_and_description_mean_the_defaults() {
    let b = Instant::now();
    let d = tmpdir();
    let mut m = Model::new();
    m.cwd = d.path().to_path_buf();
    m.input(Input::Char('n'), b);
    let out = m.input(Input::Enter, b);
    assert_eq!(
        out,
        vec![Out::Start(StartReq {
            dir: d.path().to_path_buf(),
            words: vec!["claude".into()],
            name: None,
            desc: None,
        })]
    );
}

#[test]
fn det_004_a_relative_directory_is_taken_from_the_dash_s_directory() {
    let b = Instant::now();
    let d = tmpdir();
    std::fs::create_dir(d.path().join("sub")).unwrap();
    let mut m = Model::new();
    m.cwd = d.path().to_path_buf();
    m.input(Input::Char('n'), b);
    clear_field(&mut m, b);
    type_str(&mut m, "sub", b);
    let out = m.input(Input::Enter, b);
    let Out::Start(r) = &out[0] else {
        panic!("{out:?}")
    };
    assert_eq!(r.dir, d.path().join("sub"));
}

#[test]
fn det_004_an_unbalanced_quote_keeps_the_form_open_and_says_so() {
    let b = Instant::now();
    for bad in ["claude 'oops", "claude \"oops", "a \"b' c"] {
        let mut m = Model::new();
        m.cwd = tmpdir().path().to_path_buf();
        m.input(Input::Char('n'), b);
        m.input(Input::Down, b);
        clear_field(&mut m, b);
        type_str(&mut m, bad, b);
        assert_eq!(m.input(Input::Enter, b), vec![], "{bad}");
        let f = form(&m);
        assert_eq!(f.command, bad, "the text is kept for fixing");
        let e = f.error.expect("names the problem");
        assert!(e.to_lowercase().contains("quote"), "{e}");
        let text = lines(&m, 120, 30, b).join("\n");
        assert!(text.contains(&e), "the problem is drawn:\n{text}");
    }
}

#[test]
fn det_004_an_empty_command_keeps_the_form_open() {
    let b = Instant::now();
    for blank in ["", "   ", "\t"] {
        let mut m = Model::new();
        m.cwd = tmpdir().path().to_path_buf();
        m.input(Input::Char('n'), b);
        m.input(Input::Down, b);
        clear_field(&mut m, b);
        type_str(&mut m, blank, b);
        assert_eq!(m.input(Input::Enter, b), vec![]);
        let e = form(&m).error.expect("names the problem");
        assert!(e.to_lowercase().contains("command"), "{e}");
    }
}

#[test]
fn det_004_a_missing_directory_or_a_file_keeps_the_form_open() {
    let b = Instant::now();
    let d = tmpdir();
    std::fs::write(d.path().join("file"), "x").unwrap();
    for bad in [
        d.path().join("nope").display().to_string(),
        d.path().join("file").display().to_string(),
        String::new(),
    ] {
        let mut m = Model::new();
        m.cwd = d.path().to_path_buf();
        m.input(Input::Char('n'), b);
        clear_field(&mut m, b);
        type_str(&mut m, &bad, b);
        assert_eq!(m.input(Input::Enter, b), vec![], "{bad:?}");
        let e = form(&m).error.expect("names the problem");
        assert!(e.to_lowercase().contains("director"), "{bad:?}: {e}");
    }
}

#[test]
fn det_004_fixing_the_problem_then_submits() {
    let b = Instant::now();
    let d = tmpdir();
    let mut m = Model::new();
    m.cwd = d.path().to_path_buf();
    m.input(Input::Char('n'), b);
    m.input(Input::Down, b);
    clear_field(&mut m, b);
    type_str(&mut m, "claude 'x", b);
    m.input(Input::Enter, b);
    assert!(form(&m).error.is_some());
    type_str(&mut m, "'", b);
    let out = m.input(Input::Enter, b);
    assert!(
        matches!(&out[..], [Out::Start(r)] if r.words == vec!["claude".to_string(), "x".into()]),
        "{out:?}"
    );
}

// @spec DASH-DET-006
#[test]
fn det_006_the_next_form_defaults_to_the_last_command_started() {
    let b = Instant::now();
    let d = tmpdir();
    let mut m = Model::new();
    m.cwd = d.path().to_path_buf();
    m.input(Input::Char('n'), b);
    m.input(Input::Down, b);
    clear_field(&mut m, b);
    type_str(&mut m, "codex  'a b'", b);
    m.input(Input::Enter, b);
    assert_eq!(m.last_command.as_deref(), Some("codex  'a b'"), "as typed");
    m.input(Input::Char('n'), b);
    let f = form(&m);
    assert_eq!(f.command, "codex  'a b'");
    assert_eq!(
        (f.name.as_str(), f.desc.as_str()),
        ("", ""),
        "only the command is kept"
    );
    // A fresh dash remembers nothing.
    assert_eq!(Model::new().last_command, None);
}

// ---------------------------------------------------------------------------------------------
// DASH-DET-005: what follows the start

// @spec DASH-DET-005
#[test]
fn det_005_a_successful_start_attaches_to_the_reported_session() {
    let mut m = Model::new();
    assert_eq!(
        m.start_finished(Ok("01NEW".into())),
        vec![Out::Attach("01NEW".into())]
    );
}

#[test]
fn det_005_a_failed_start_shows_its_exit_code_and_stays_on_the_list() {
    for code in [125, 126, 127, 2, 1] {
        let mut m = Model::new();
        assert_eq!(m.start_finished(Err(code)), vec![], "{code}");
        assert_eq!(m.mode(), Mode::Normal);
        let n = m.notice.clone().expect("a notice");
        assert!(n.contains(&code.to_string()), "{code}: {n}");
    }
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-016: Enter attaches

// @spec DASH-ATT-016, DASH-UI-007
#[test]
fn att_016_enter_on_a_detached_row_attaches() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(detached("A", "alpha"), Section::Idle, "", vec![], vec![]),
        b,
    );
    m.message(
        "B",
        welcome(detached("B", "beta"), Section::Idle, "", vec![], vec![]),
        ms(b, 1),
    );
    select(&mut m, "B", b);
    assert_eq!(m.input(Input::Enter, b), vec![Out::Attach("B".into())]);
}

#[test]
fn att_016_enter_on_a_terminal_session_says_where_to_attach() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "alpha"), Section::Idle, "", vec![], vec![]),
        b,
    );
    assert_eq!(m.input(Input::Enter, b), vec![]);
    assert_eq!(
        m.notice.as_deref(),
        Some("started in a terminal: attach from there")
    );
    assert_eq!(m.mode(), Mode::Normal);
}

#[test]
fn att_016_enter_on_an_ended_row_or_no_row_does_nothing() {
    let b = Instant::now();
    let mut m = Model::new();
    assert_eq!(m.input(Input::Enter, b), vec![]);
    m.message(
        "A",
        welcome(detached("A", "alpha"), Section::Idle, "", vec![], vec![]),
        b,
    );
    ended(&mut m, "A", ms(b, 1));
    select(&mut m, "A", b);
    assert_eq!(m.input(Input::Enter, ms(b, 2)), vec![]);
}

#[test]
fn att_016_enter_after_a_then_still_allowlists_not_attaches() {
    // `a` then `Enter` is DASH-UI-006's confirm; the new Enter binding must not steal it.
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            detached("A", "alpha"),
            Section::Attention,
            "",
            vec![net_prompt(7, "x.example")],
            vec![],
        ),
        b,
    );
    let late = ms(b, 1_000);
    m.input(Input::Char('a'), late);
    let out = m.input(Input::Enter, late);
    assert_eq!(
        sends(&out),
        vec![(
            "A".to_string(),
            ClientMsg::Answer {
                prompt: 7,
                choice: Choice::Allowlist
            }
        )]
    );
    assert!(!out.contains(&Out::Attach("A".into())));
}

#[test]
fn att_016_after_an_attach_the_list_comes_back_with_that_session_selected() {
    let b = Instant::now();
    let mut m = Model::new();
    for (i, id) in ["A", "B", "C"].iter().enumerate() {
        m.message(
            id,
            welcome(
                detached(id, &id.to_lowercase()),
                Section::Idle,
                "",
                vec![],
                vec![],
            ),
            ms(b, i as u64),
        );
    }
    select(&mut m, "A", b);
    m.attach_ended("C");
    assert_eq!(m.selected().as_deref(), Some("C"));
    assert_eq!(m.mode(), Mode::Normal);
    // A session that ended while attached is still selected, on its ended row.
    ended(&mut m, "B", ms(b, 5));
    m.attach_ended("B");
    assert_eq!(m.selected().as_deref(), Some("B"));
}

#[test]
fn att_016_help_names_the_new_keys() {
    let b = Instant::now();
    let mut m = Model::new();
    m.input(Input::Char('?'), b);
    let text = lines(&m, 100, 40, b).join("\n").to_lowercase();
    for want in ["new session", "attach", "stop"] {
        assert!(text.contains(want), "help names {want}:\n{text}");
    }
    assert!(text.contains("enter"), "{text}");
}

// ---------------------------------------------------------------------------------------------
// DASH-STOP-002: X asks, then stops

// @spec DASH-STOP-002, DASH-UI-007
#[test]
fn stop_002_x_asks_and_y_sends_stop() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(facts("A", "alpha"), Section::Idle, "", vec![], vec![]),
        b,
    );
    assert_eq!(m.input(Input::Char('X'), b), vec![]);
    assert_eq!(m.mode(), Mode::ConfirmStop("A".into()));
    let text = strip_sgr(&lines(&m, 120, 30, b).join("\n"));
    assert!(text.contains("Stop alpha? Y/n"), "{text}");
    assert_eq!(
        sends(&m.input(Input::Char('y'), b)),
        vec![("A".to_string(), ClientMsg::Stop)]
    );
    assert_eq!(m.mode(), Mode::Normal);
}

#[test]
fn stop_002_any_other_key_cancels() {
    let b = Instant::now();
    for k in [
        Input::Char('n'),
        Input::Char('N'),
        Input::Char('X'),
        Input::Char('q'),
        Input::Char(' '),
        Input::Esc,
        Input::Tab,
        Input::Up,
        Input::Backspace,
        Input::Left,
        Input::Right,
        Input::BackTab,
        Input::Char('h'),
        Input::Char('l'),
    ] {
        let mut m = Model::new();
        m.message(
            "A",
            welcome(detached("A", "alpha"), Section::Idle, "", vec![], vec![]),
            b,
        );
        m.input(Input::Char('X'), b);
        assert_eq!(m.input(k.clone(), b), vec![], "{k:?}");
        assert_eq!(m.mode(), Mode::Normal, "{k:?}");
    }
}

// `Y` and `Enter` confirm like `y` (the default is yes).
// @spec DASH-STOP-002
#[test]
fn stop_002_capital_y_and_enter_confirm() {
    let b = Instant::now();
    for k in [Input::Char('y'), Input::Char('Y'), Input::Enter] {
        let mut m = Model::new();
        m.message(
            "A",
            welcome(facts("A", "alpha"), Section::Idle, "", vec![], vec![]),
            b,
        );
        m.input(Input::Char('X'), b);
        assert_eq!(
            sends(&m.input(k.clone(), b)),
            vec![("A".to_string(), ClientMsg::Stop)],
            "{k:?}"
        );
        assert_eq!(m.mode(), Mode::Normal, "{k:?}");
    }
}

/// A session with 50 feed entries: details far longer than any screen.
fn long_feed_session(m: &mut Model, id: &str, name: &str, b: Instant) {
    let feed: Vec<FeedEntry> = (0..50)
        .map(|n| FeedEntry {
            time_ns: n,
            kind: FeedKind::Denial {
                host: format!("h{n:02}.example"),
                rule: None,
                reason: "not_allowlisted".into(),
                plain: "the host isn't allowed in this session".into(),
            },
        })
        .collect();
    m.message(
        id,
        ServerMsg::Welcome {
            version: VERSION,
            facts: facts(id, name),
            section: Section::Idle,
            detail: "".into(),
            activity: None,
            prompts: vec![],
            attention: vec![],
            feed,
        },
        b,
    );
}

// The confirmation sits right under the header, before the list: the selected session's long
// details (here 50 feed entries on a 20-row screen) can't push it off.
// @spec DASH-UI-014, DASH-STOP-002
#[test]
fn ui_014_the_stop_confirmation_stays_on_screen_under_the_header() {
    let b = Instant::now();
    let mut m = Model::new();
    for i in 0..12 {
        let id = format!("S{i:02}");
        long_feed_session(&mut m, &id, &format!("sess{i:02}"), b);
    }
    select(&mut m, "S11", b);
    m.input(Input::Char('X'), b);
    for (w, h) in [(120u16, 20u16), (80, 12), (160, 50)] {
        let rows: Vec<String> = lines(&m, w, h, b).iter().map(|l| strip_sgr(l)).collect();
        assert!(rows.len() <= h as usize, "{w}x{h}: {} rows", rows.len());
        let at = rows.iter().position(|r| r.contains("Stop sess11? Y/n"));
        // Row 0 is the header; the confirmation comes next, before any session row.
        assert_eq!(at, Some(1), "{w}x{h}: {rows:#?}");
    }
}

// The quit confirmation is placed the same way.
// @spec DASH-UI-014
#[test]
fn ui_014_the_quit_confirmation_stays_on_screen_under_the_header() {
    let b = Instant::now();
    let mut m = Model::new();
    for i in 0..12 {
        let id = format!("S{i:02}");
        long_feed_session(&mut m, &id, &format!("sess{i:02}"), b);
    }
    m.message("S03", ServerMsg::PromptOpen(net_prompt(1, "p.example")), b);
    m.input(Input::Char('q'), ms(b, 500));
    assert_eq!(m.mode(), Mode::ConfirmQuit);
    let rows: Vec<String> = lines(&m, 120, 20, b).iter().map(|l| strip_sgr(l)).collect();
    let at = rows
        .iter()
        .position(|r| r.contains("press y to quit anyway"));
    assert_eq!(at, Some(1), "{rows:#?}");
}

// With no confirmation pending, nothing is drawn there: the list follows the header as before.
// @spec DASH-UI-014
#[test]
fn ui_014_no_confirmation_no_line() {
    let b = Instant::now();
    let mut m = Model::new();
    long_feed_session(&mut m, "A", "alpha", b);
    let rows: Vec<String> = lines(&m, 120, 20, b).iter().map(|l| strip_sgr(l)).collect();
    assert!(
        !rows
            .iter()
            .any(|r| r.contains("Y/n") || r.contains("quit anyway")),
        "{rows:#?}"
    );
}

// When the selected session ends, the selection stays at its place in the list: the row that
// moved up into it, not the ended session down in Ended.
// @spec DASH-UI-015
#[test]
fn ui_015_after_the_selected_session_ends_the_selection_stays_in_place() {
    let b = Instant::now();
    let mut m = Model::new();
    for (id, n) in [("A", "alpha"), ("B", "beta"), ("C", "gamma")] {
        m.message(
            id,
            welcome(facts(id, n), Section::Idle, "", vec![], vec![]),
            b,
        );
    }
    select(&mut m, "B", b);
    m.input(Input::Char('X'), b);
    m.input(Input::Char('y'), b);
    ended(&mut m, "B", ms(b, 10));
    assert_eq!(
        m.selected().as_deref(),
        Some("C"),
        "the row now in B's place"
    );
    // The last live row ending: the row then at that position (B's ended row above it moved
    // up), here the ended session itself, the list being A, B(ended), C(ended).
    ended(&mut m, "C", ms(b, 20));
    assert_eq!(m.selected().as_deref(), Some("B"));
    // Another session ending doesn't move the selection (A is the top row).
    for _ in 0..5 {
        m.input(Input::Up, b);
    }
    assert_eq!(m.selected().as_deref(), Some("A"));
    m.message(
        "D",
        welcome(facts("D", "delta"), Section::Idle, "", vec![], vec![]),
        ms(b, 30),
    );
    let before = m.selected();
    ended(&mut m, "D", ms(b, 40));
    assert_eq!(m.selected(), before);
}

#[test]
fn stop_002_works_on_detached_and_terminal_sessions_alike() {
    let b = Instant::now();
    for f in [facts("A", "alpha"), detached("A", "alpha")] {
        let mut m = Model::new();
        m.message("A", welcome(f, Section::Working, "busy", vec![], vec![]), b);
        m.input(Input::Char('X'), b);
        assert_eq!(
            sends(&m.input(Input::Char('y'), b)),
            vec![("A".to_string(), ClientMsg::Stop)]
        );
    }
}

#[test]
fn stop_002_x_on_an_ended_row_or_no_row_does_nothing() {
    let b = Instant::now();
    let mut m = Model::new();
    assert_eq!(m.input(Input::Char('X'), b), vec![]);
    assert_eq!(m.mode(), Mode::Normal);
    m.message(
        "A",
        welcome(facts("A", "alpha"), Section::Idle, "", vec![], vec![]),
        b,
    );
    ended(&mut m, "A", ms(b, 1));
    select(&mut m, "A", b);
    assert_eq!(m.input(Input::Char('X'), b), vec![]);
    assert_eq!(m.mode(), Mode::Normal);
    assert_eq!(
        m.input(Input::Char('y'), b),
        vec![],
        "no confirmation was pending"
    );
}

#[test]
fn stop_002_the_confirmation_names_and_stops_the_session_it_was_asked_for() {
    // A prompt elsewhere must not retarget the confirmation (DASH-UI-010).
    let b = Instant::now();
    let mut m = two_quiet(b);
    let first = m.selected().unwrap();
    m.input(Input::Char('X'), b);
    let other = if first == "A" { "B" } else { "A" };
    m.message(
        other,
        ServerMsg::PromptOpen(net_prompt(9, "p.example")),
        ms(b, 5),
    );
    assert_eq!(m.mode(), Mode::ConfirmStop(first.clone()));
    assert_eq!(
        sends(&m.input(Input::Char('y'), ms(b, 10))),
        vec![(first, ClientMsg::Stop)]
    );
}

#[test]
fn stop_002_lowercase_x_still_acknowledges_and_never_stops() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            facts("A", "alpha"),
            Section::Idle,
            "",
            vec![],
            vec![item("burst")],
        ),
        b,
    );
    let out = m.input(Input::Char('x'), b);
    assert!(!sends(&out).iter().any(|(_, msg)| *msg == ClientMsg::Stop));
    assert_eq!(m.mode(), Mode::Normal);
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-011: the status line's content

#[test]
fn att_011_waiting_elsewhere_counts_other_live_sessions_prompts() {
    let b = Instant::now();
    let mut m = Model::new();
    m.message(
        "A",
        welcome(
            detached("A", "shop"),
            Section::Attention,
            "",
            vec![net_prompt(1, "a.example")],
            vec![],
        ),
        b,
    );
    m.message(
        "B",
        welcome(
            facts("B", "api"),
            Section::Attention,
            "",
            vec![net_prompt(2, "b.example"), action_prompt(3)],
            vec![],
        ),
        ms(b, 1),
    );
    m.message(
        "C",
        welcome(facts("C", "quiet"), Section::Idle, "", vec![], vec![]),
        ms(b, 2),
    );
    m.message(
        "D",
        welcome(
            facts("D", "gone"),
            Section::Attention,
            "",
            vec![net_prompt(4, "d.example")],
            vec![],
        ),
        ms(b, 3),
    );
    ended(&mut m, "D", ms(b, 4));
    // The attached session's own prompts are not "elsewhere"; quiet and ended ones don't count.
    assert_eq!(m.waiting_elsewhere("A"), vec![("api".to_string(), 2)]);
    assert_eq!(m.waiting_elsewhere("B"), vec![("shop".to_string(), 1)]);
    // It follows prompts closing.
    m.message(
        "B",
        ServerMsg::PromptClose {
            id: 2,
            outcome: "allowed_once".into(),
            via: Via::Dash,
        },
        ms(b, 5),
    );
    assert_eq!(m.waiting_elsewhere("A"), vec![("api".to_string(), 1)]);
}

// @spec DASH-ATT-011
#[test]
fn att_011_status_line_text() {
    let k = DetachKey::default();
    assert_eq!(
        status_line("shop", "K7QF", &[], k, 200),
        "shop·K7QF · Ctrl-] detach"
    );
    assert_eq!(
        status_line("shop", "K7QF", &[("api".into(), 1)], k, 200),
        "shop·K7QF · 1 prompt waiting in api · Ctrl-] detach"
    );
    assert_eq!(
        status_line("shop", "K7QF", &[("api".into(), 4)], k, 200),
        "shop·K7QF · 4 prompts waiting in api · Ctrl-] detach"
    );
    assert_eq!(
        status_line(
            "shop",
            "K7QF",
            &[("api".into(), 2), ("web".into(), 1)],
            k,
            200
        ),
        "shop·K7QF · 3 prompts waiting in 2 sessions · Ctrl-] detach"
    );
}

#[test]
fn att_011_status_line_names_the_configured_key() {
    let k = DetachKey::parse("ctrl-b").unwrap();
    assert_eq!(
        status_line("s", "AB12", &[], k, 200),
        "s·AB12 · Ctrl-B detach"
    );
    let k = DetachKey::parse("ctrl-\\").unwrap();
    assert!(status_line("s", "AB12", &[], k, 200).ends_with("Ctrl-\\ detach"));
}

#[test]
fn att_011_status_line_is_truncated_to_the_width_in_characters() {
    let k = DetachKey::default();
    let full = status_line("shop", "K7QF", &[("api".into(), 1)], k, 200);
    for w in [
        0usize,
        1,
        5,
        10,
        20,
        full.chars().count() - 1,
        full.chars().count(),
    ] {
        let s = status_line("shop", "K7QF", &[("api".into(), 1)], k, w);
        assert_eq!(s.chars().count(), w.min(full.chars().count()), "width {w}");
        assert!(full.starts_with(&s), "a prefix of the full line: {s:?}");
    }
    // Wide characters count as two columns and are never cut in half.
    let s = status_line("日本語の名前", "K7QF", &[], k, 7);
    assert_eq!(s, "日本語");
}

#[test]
fn att_011_status_line_escapes_session_strings() {
    let k = DetachKey::default();
    let evil = "a\u{1b}[2Jb\u{202e}c\u{200b}d\u{7}";
    let s = status_line(evil, evil, &[(evil.into(), 1)], k, 1000);
    for bad in ['\u{1b}', '\u{202e}', '\u{200b}', '\u{7}'] {
        assert!(!s.contains(bad), "raw {bad:?} in {s:?}");
    }
    assert!(s.contains("\\u{1b}") && s.contains("\\u{202e}"), "{s}");
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-013: the detach key

// @spec DASH-ATT-013
#[test]
fn att_013_default_is_ctrl_right_bracket() {
    assert_eq!(DetachKey::default().byte(), 0x1d);
    assert_eq!(DetachKey::default().label(), "Ctrl-]");
    assert_eq!(DetachKey::from_config(None), (DetachKey::default(), None));
}

#[test]
fn att_013_allowed_keys_and_their_bytes() {
    for (s, byte, label) in [
        ("ctrl-]", 0x1d, "Ctrl-]"),
        ("ctrl-\\", 0x1c, "Ctrl-\\"),
        ("ctrl-^", 0x1e, "Ctrl-^"),
        ("ctrl-_", 0x1f, "Ctrl-_"),
        ("ctrl-a", 0x01, "Ctrl-A"),
        ("ctrl-b", 0x02, "Ctrl-B"),
        ("ctrl-e", 0x05, "Ctrl-E"),
        ("ctrl-g", 0x07, "Ctrl-G"),
        ("ctrl-k", 0x0b, "Ctrl-K"),
        ("ctrl-l", 0x0c, "Ctrl-L"),
        ("ctrl-p", 0x10, "Ctrl-P"),
        ("ctrl-r", 0x12, "Ctrl-R"),
        ("ctrl-t", 0x14, "Ctrl-T"),
        ("ctrl-y", 0x19, "Ctrl-Y"),
    ] {
        let k = DetachKey::parse(s).unwrap_or_else(|_| panic!("{s} is allowed"));
        assert_eq!((k.byte(), k.label().as_str()), (byte, label), "{s}");
        assert_eq!(DetachKey::from_config(Some(s)), (k, None), "{s}");
    }
    // Every letter but the reserved ones.
    let ok: Vec<char> = ('a'..='z')
        .filter(|c| DetachKey::parse(&format!("ctrl-{c}")).is_ok())
        .collect();
    assert_eq!(ok.iter().collect::<String>(), "abefgklnoprtuvwxy");
}

#[test]
fn att_013_refused_keys() {
    for s in [
        "ctrl-c", "ctrl-d", "ctrl-h", "ctrl-i", "ctrl-j", "ctrl-m", "ctrl-q", "ctrl-s", "ctrl-z",
        // ESC would swallow every escape sequence the terminal sends.
        "ctrl-[", "ctrl-@", "ctrl-?", "ctrl-1", "ctrl-", "ctrl-ab", "ctrl--", "ctrl- ]", "ctrl]",
        "]", "^]", "alt-a", "meta-]", "shift-a", "", " ", " ctrl-]", "ctrl-] ", "ctrl-é",
    ] {
        assert!(DetachKey::parse(s).is_err(), "{s:?} refused");
    }
}

#[test]
fn att_013_a_bad_setting_uses_the_default_with_one_notice_naming_it() {
    for bad in ["ctrl-c", "nonsense", ""] {
        let (k, notice) = DetachKey::from_config(Some(bad));
        assert_eq!(k, DetachKey::default(), "{bad:?}");
        let n = notice.expect("one notice");
        assert!(n.contains("detach_key"), "names the setting: {n}");
        assert!(n.contains("Ctrl-]"), "says what's used instead: {n}");
        assert!(!n.contains('\n'), "one line: {n:?}");
    }
}

#[test]
fn att_013_filter_never_forwards_the_key_and_drops_what_follows() {
    let mut f = KeyFilter::new(DetachKey::default());
    assert_eq!(f.feed(b"abc"), (b"abc".to_vec(), false));
    assert_eq!(f.feed(b""), (vec![], false));
    assert_eq!(f.feed(b"ab\x1dcd"), (b"ab".to_vec(), true));
    assert_eq!(f.feed(b"\x1d"), (vec![], true));
    assert_eq!(f.feed(b"\x1d\x1d"), (vec![], true));
    // Other control bytes, Ctrl-C included, go to the agent.
    let all_but: Vec<u8> = (0u8..=255).filter(|b| *b != 0x1d).collect();
    assert_eq!(f.feed(&all_but), (all_but.clone(), false));
    // Escape sequences (arrows, a paste) pass untouched.
    let seq = b"\x1b[A\x1b[200~pasted\x1b[201~\x1bOP";
    assert_eq!(f.feed(seq), (seq.to_vec(), false));
}

#[test]
fn att_013_filter_uses_the_configured_key_only() {
    let mut f = KeyFilter::new(DetachKey::parse("ctrl-b").unwrap());
    assert_eq!(
        f.feed(b"x\x1dy"),
        (b"x\x1dy".to_vec(), false),
        "Ctrl-] is just a key now"
    );
    assert_eq!(f.feed(b"x\x02y"), (b"x".to_vec(), true));
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-010 / -011 / -012: the client's view, drawn into a stand-in terminal

#[derive(Default)]
struct TitleCb {
    title: Option<Vec<u8>>,
    bells: usize,
    clipboard: usize,
}

impl vt100::Callbacks for TitleCb {
    fn set_window_title(&mut self, _: &mut vt100::Screen, t: &[u8]) {
        self.title = Some(t.to_vec());
    }
    fn audible_bell(&mut self, _: &mut vt100::Screen) {
        self.bells += 1;
    }
    fn copy_to_clipboard(&mut self, _: &mut vt100::Screen, _: &[u8], _: &[u8]) {
        self.clipboard += 1;
    }
}

/// The developer's terminal.
fn real(cols: u16, rows: u16) -> vt100::Parser<TitleCb> {
    vt100::Parser::new_with_callbacks(
        std::num::NonZeroU16::new(rows).unwrap(),
        std::num::NonZeroU16::new(cols).unwrap(),
        0,
        TitleCb::default(),
    )
}

fn real_rows(p: &vt100::Parser<TitleCb>) -> Vec<String> {
    let (_, cols) = p.screen().size();
    p.screen()
        .rows(0, cols.get())
        .map(|r| r.trim_end().to_string())
        .collect()
}

// @spec DASH-ATT-010
#[test]
fn att_010_the_pty_is_one_row_shorter_than_the_terminal() {
    assert_eq!(View::new(80, 24).pty_size(), (80, 23));
    assert_eq!(View::new(200, 51).pty_size(), (200, 50));
    // Clamped as the session would (DASH-ATT-001), never 0 rows.
    assert_eq!(View::new(80, 1).pty_size(), (80, 1));
    assert_eq!(View::new(80, 2).pty_size(), (80, 1));
    assert_eq!(View::new(1, 24).pty_size(), (2, 23));
    assert_eq!(View::new(900, 400).pty_size(), (500, 200));
}

#[test]
fn att_010_resize_returns_the_new_pty_size() {
    let mut v = View::new(80, 24);
    assert_eq!(v.resize(100, 31), (100, 30));
    assert_eq!(v.pty_size(), (100, 30));
    assert_eq!(v.resize(40, 10), (40, 9));
}

#[test]
fn att_010_first_frame_draws_the_agent_screen_and_the_status_line() {
    let mut v = View::new(20, 5);
    v.out(b"hello\r\nworld");
    let mut t = real(20, 5);
    t.process(&v.frame("st"));
    assert_eq!(real_rows(&t), vec!["hello", "world", "", "", "st"]);
    assert_eq!(t.screen().cursor_position(), (1, 5), "the agent's cursor");
}

#[test]
fn att_010_the_first_frame_clears_what_was_on_the_terminal() {
    let mut v = View::new(20, 4);
    v.out(b"agent");
    let mut t = real(20, 4);
    t.process(b"old dash screen\r\nmore junk\r\n\r\nbottom junk");
    t.process(&v.frame("st"));
    assert_eq!(real_rows(&t), vec!["agent", "", "", "st"]);
}

// @spec DASH-ATT-011
#[test]
fn att_011_agent_output_never_reaches_the_bottom_row() {
    let mut v = View::new(20, 4);
    let mut t = real(20, 4);
    t.process(&v.frame("status"));
    // Scrolling far past the bottom, clearing, and drawing at the very last row.
    for i in 0..100 {
        v.out(format!("line {i}\r\n").as_bytes());
    }
    t.process(&v.frame("status"));
    assert_eq!(real_rows(&t)[3], "status");
    assert_eq!(real_rows(&t)[..3], ["line 98", "line 99", ""]);
    v.out(b"\x1b[2J\x1b[99;1Hbottom\x1b[J");
    t.process(&v.frame("status"));
    assert_eq!(real_rows(&t)[3], "status");
    assert_eq!(
        real_rows(&t)[2],
        "bottom",
        "the pty's last row is the terminal's second last"
    );
    // Scroll regions and reverse index stay inside the agent's rows too.
    v.out(b"\x1b[1;99r\x1b[99;1H\n\n\n\x1bM\x1b[r\x1b[S\x1b[3T");
    t.process(&v.frame("status"));
    assert_eq!(real_rows(&t)[3], "status");
}

#[test]
fn att_011_a_changed_status_redraws_only_the_bottom_row() {
    let mut v = View::new(30, 4);
    v.out(b"agent text");
    let mut t = real(30, 4);
    t.process(&v.frame("one"));
    let f = v.frame("two waiting");
    t.process(&f);
    assert_eq!(real_rows(&t), vec!["agent text", "", "", "two waiting"]);
    assert_eq!(
        t.screen().cursor_position(),
        (0, 10),
        "the cursor goes back to the agent's"
    );
    // An unchanged status and no output draw nothing.
    assert_eq!(v.frame("two waiting"), Vec::<u8>::new());
}

#[test]
fn att_011_a_status_longer_than_the_width_never_wraps() {
    let mut v = View::new(10, 3);
    let mut t = real(10, 3);
    t.process(&v.frame(&"s".repeat(10)));
    assert_eq!(real_rows(&t), vec!["", "", "ssssssssss"]);
    assert_eq!(t.screen().cursor_position(), (0, 0));
}

// @spec DASH-ATT-010
#[test]
fn att_010_redraws_are_differences() {
    let mut v = View::new(120, 40);
    for i in 0..39 {
        v.out(format!("{:>119}\r\n", i).as_bytes());
    }
    let first = v.frame("st");
    assert!(first.len() > 4000, "the first frame is the whole screen");
    // One echoed character is one small write.
    v.out(b"x");
    let f = v.frame("st");
    assert!(!f.is_empty());
    assert!(
        f.len() <= 32,
        "{} bytes: {:?}",
        f.len(),
        String::from_utf8_lossy(&f)
    );
}

#[test]
fn att_010_after_a_resize_the_next_frame_redraws_at_the_new_size() {
    let mut v = View::new(20, 5);
    v.out(b"abc");
    let mut t = real(20, 5);
    t.process(&v.frame("st"));
    v.resize(10, 3);
    let mut t2 = real(10, 3);
    t2.process(b"junk junk\r\njunk");
    t2.process(&v.frame("st"));
    assert_eq!(real_rows(&t2), vec!["abc", "", "st"]);
}

#[test]
fn att_010_split_output_across_out_messages_draws_as_one_stream() {
    let stream = "a\x1b[1;31mé日\x1b[2;3Hz🙂".as_bytes();
    let mut whole = View::new(12, 4);
    whole.out(stream);
    let mut tw = real(12, 4);
    tw.process(&whole.frame("s"));
    for cut in 0..=stream.len() {
        let mut v = View::new(12, 4);
        v.out(&stream[..cut]);
        v.out(&stream[cut..]);
        let mut t = real(12, 4);
        t.process(&v.frame("s"));
        assert_eq!(real_rows(&t), real_rows(&tw), "cut {cut}");
    }
}

// @spec DASH-ATT-012
#[test]
fn att_012_input_modes_and_cursor_visibility_pass_through() {
    let mut v = View::new(20, 5);
    let mut t = real(20, 5);
    v.out(b"\x1b[?2004h\x1b[?1h\x1b[?1000h\x1b[?1006h\x1b[?25l");
    t.process(&v.frame("st"));
    let s = t.screen();
    assert!(s.bracketed_paste());
    assert!(s.application_cursor());
    assert_eq!(
        s.mouse_protocol_mode(),
        vt100::MouseProtocolMode::PressRelease
    );
    assert_eq!(
        s.mouse_protocol_encoding(),
        vt100::MouseProtocolEncoding::Sgr
    );
    assert!(s.hide_cursor());
    v.out(b"\x1b[?2004l\x1b[?1l\x1b[?1000l\x1b[?25h");
    t.process(&v.frame("st"));
    let s = t.screen();
    assert!(!s.bracketed_paste());
    assert!(!s.application_cursor());
    assert_eq!(s.mouse_protocol_mode(), vt100::MouseProtocolMode::None);
    assert!(!s.hide_cursor());
}

#[test]
fn att_012_bell_passes_through_once_per_bell() {
    let mut v = View::new(20, 5);
    let mut t = real(20, 5);
    t.process(&v.frame("st"));
    v.out(b"a\x07b\x07");
    t.process(&v.frame("st"));
    assert_eq!(t.callbacks().bells, 2);
    // Not again on the next frame.
    v.out(b"c");
    t.process(&v.frame("st"));
    assert_eq!(t.callbacks().bells, 2);
}

#[test]
fn att_012_title_passes_through_sanitized() {
    let mut v = View::new(20, 5);
    let mut t = real(20, 5);
    v.out(b"\x1b]0;my agent\x07");
    t.process(&v.frame("st"));
    assert_eq!(t.callbacks().title.as_deref(), Some(&b"my agent"[..]));
    v.out("\x1b]2;a\u{202e}b\u{200b}c\x1b\\".as_bytes());
    let f = v.frame("st");
    t.process(&f);
    let title = String::from_utf8(t.callbacks().title.clone().unwrap()).unwrap();
    for bad in ['\u{202e}', '\u{200b}'] {
        assert!(!title.contains(bad), "{title:?}");
    }
    assert!(title.contains("\\u{202e}"), "{title:?}");
}

#[test]
fn att_012_no_other_agent_sequence_reaches_the_terminal() {
    // Clipboard writes, terminal queries (whose answers would be typed into the agent),
    // hyperlinks, DCS strings, keyboard-protocol switches (which would break the detach key),
    // window manipulation and resets take effect on the model only.
    let evil: &[&[u8]] = &[
        b"\x1b]52;c;c2VjcmV0\x07",
        b"\x1b[6n",
        b"\x1b[c",
        b"\x1b[>c",
        b"\x1b[5n",
        b"\x1b]8;;https://e.example\x07link\x1b]8;;\x07",
        b"\x1bP+q544e\x1b\\",
        b"\x1b[>1u",
        b"\x1b[=1u",
        b"\x1b[>4;2m",
        b"\x1b[8;100;300t",
        b"\x1b[21t",
        b"\x1bc",
        b"\x1b]10;?\x07",
        b"\x1b]4;1;rgb:ff/00/00\x07",
        b"\x1b[?1049h",
        b"\x1b[?1004h",
    ];
    let mut v = View::new(40, 6);
    let mut t = real(40, 6);
    t.process(&v.frame("st"));
    for e in evil {
        v.out(e);
        let f = v.frame("st");
        let needle = &e[..e.len().min(6)];
        assert!(
            !f.windows(needle.len()).any(|w| w == needle),
            "{:?} reached the terminal: {:?}",
            String::from_utf8_lossy(e),
            String::from_utf8_lossy(&f)
        );
        t.process(&f);
    }
    assert_eq!(t.callbacks().clipboard, 0);
    assert_eq!(real_rows(&t)[5], "st", "the status line survived");
}

// ---------------------------------------------------------------------------------------------
// DASH-DET-004: word splitting

// @spec DASH-DET-004
#[test]
fn det_004_split_words_like_a_shell_with_quotes_and_backslashes_only() {
    let ok = |s: &str| split_words(s).unwrap_or_else(|e| panic!("{s:?}: {e:?}"));
    let w = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    for (line, want) in [
        ("claude", w(&["claude"])),
        ("  codex   --full-auto  ", w(&["codex", "--full-auto"])),
        ("a\tb", w(&["a", "b"])),
        ("a 'b c' d", w(&["a", "b c", "d"])),
        ("a \"b c\" d", w(&["a", "b c", "d"])),
        ("a\\ b", w(&["a b"])),
        ("\"it's\"", w(&["it's"])),
        ("'say \"hi\"'", w(&["say \"hi\""])),
        ("\"a\\\"b\"", w(&["a\"b"])),
        ("\"a\\\\b\"", w(&["a\\b"])),
        // Inside double quotes a backslash only escapes $ ` " \ ; otherwise it is kept.
        ("\"a\\nb\"", w(&["a\\nb"])),
        ("\"\\$x\"", w(&["$x"])),
        ("'a\\b'", w(&["a\\b"])),
        ("\\'", w(&["'"])),
        ("\\\"", w(&["\""])),
        ("\\\\", w(&["\\"])),
        ("''", w(&[""])),
        ("a '' b", w(&["a", "", "b"])),
        ("\"\"", w(&[""])),
        ("ab\"cd\"'ef'gh", w(&["abcdefgh"])),
        ("claude --name 日本", w(&["claude", "--name", "日本"])),
    ] {
        assert_eq!(ok(line), want, "{line:?}");
    }
}

#[test]
fn det_004_split_words_expands_nothing() {
    let got = split_words("$HOME ~ ~/x *.rs $(rm -rf /) `id` a;b a|b a&&b > f ${X} !! #c").unwrap();
    assert_eq!(
        got,
        vec![
            "$HOME", "~", "~/x", "*.rs", "$(rm", "-rf", "/)", "`id`", "a;b", "a|b", "a&&b", ">",
            "f", "${X}", "!!", "#c"
        ]
    );
}

#[test]
fn det_004_split_words_refuses_unbalanced_quotes_and_empty_lines() {
    for bad in [
        "'", "\"", "a 'b", "a \"b", "a \"b' c", "'a\"", "\"a\\\"", "it's",
    ] {
        assert_eq!(
            split_words(bad),
            Err(WordsError::UnbalancedQuote),
            "{bad:?}"
        );
    }
    for empty in ["", " ", "\t \t"] {
        assert_eq!(split_words(empty), Err(WordsError::Empty), "{empty:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-014: matching `muzzle attach`'s target

fn live(id: &str, name: &str, sigil: &str) -> Facts {
    let mut f = detached(id, name);
    f.sigil = sigil.into();
    f
}

// @spec DASH-ATT-014
#[test]
fn att_014_name_then_sigil_then_id_prefix() {
    let a = live("01AAAA", "api", "K7QF");
    let b = live("01BBBB", "web", "ZZ99");
    let all = vec![a.clone(), b.clone()];
    assert_eq!(resolve("api", &all), Target::One(a.clone()));
    assert_eq!(resolve("K7QF", &all), Target::One(a.clone()));
    assert_eq!(
        resolve("k7qf", &all),
        Target::One(a.clone()),
        "sigil ignores case"
    );
    assert_eq!(resolve("01B", &all), Target::One(b.clone()));
    assert_eq!(resolve("01BBBB", &all), Target::One(b.clone()));
    assert_eq!(resolve("nope", &all), Target::None);
    assert_eq!(resolve("API", &all), Target::None, "names are exact");
    assert_eq!(resolve("x", &[]), Target::None);
}

#[test]
fn att_014_the_first_step_that_matches_decides() {
    // A session named like another's sigil or ID prefix: the name wins.
    let a = live("01AAAA", "ZZ99", "K7QF");
    let b = live("01BBBB", "web", "ZZ99");
    let c = live("01CCCC", "01", "QQ11");
    let all = vec![a.clone(), b.clone(), c.clone()];
    assert_eq!(resolve("ZZ99", &all), Target::One(a));
    assert_eq!(
        resolve("zz99", &all),
        Target::One(b),
        "lowercase isn't the name; it's b's sigil"
    );
    assert_eq!(
        resolve("01", &all),
        Target::One(c),
        "the name, not three ID prefixes"
    );
}

#[test]
fn att_014_several_matches_at_one_step_are_ambiguous() {
    let a = live("01AAAA", "api", "K7QF");
    let b = live("01AABB", "api", "ZZ99");
    let c = live("01CCCC", "web", "QQ11");
    let all = vec![a.clone(), b.clone(), c.clone()];
    assert_eq!(
        resolve("api", &all),
        Target::Many(vec![a.clone(), b.clone()])
    );
    assert_eq!(
        resolve("01AA", &all),
        Target::Many(vec![a.clone(), b.clone()])
    );
    assert_eq!(resolve("01", &all), Target::Many(vec![a, b, c]));
}

// ---------------------------------------------------------------------------------------------
// CLI-CMD-001 / -008: argument parsing

// @spec CLI-CMD-001, DASH-ATT-014
#[test]
fn cmd_001_attach_is_a_command_with_one_target() {
    assert_eq!(
        args::parse(&a(&["attach", "api"])).unwrap(),
        Cmd::Attach {
            target: "api".into()
        }
    );
    assert_eq!(
        args::parse(&a(&["attach", "-x"])).unwrap(),
        Cmd::Attach {
            target: "-x".into()
        },
        "a target that starts with a dash is a target"
    );
    assert!(args::COMMANDS.contains(&"attach"));
    for bad in [vec!["attach"], vec!["attach", "a", "b"]] {
        let e = args::parse(&a(&bad)).expect_err(&format!("{bad:?}"));
        assert!(e.message.to_lowercase().contains("usage"), "{}", e.message);
    }
    assert!(
        args::usage_line("attach").contains("<name|sigil|id>"),
        "{}",
        args::usage_line("attach")
    );
}

// @spec CLI-CMD-008
#[test]
fn cmd_008_run_takes_detach_and_report_fd() {
    let run = |v: &[&str]| match args::parse(&a(v)).unwrap() {
        Cmd::Run(r) => r,
        o => panic!("{o:?}"),
    };
    let r = run(&["run", "claude"]);
    assert_eq!((r.detach, r.report_fd), (false, None));
    let r = run(&["run", "--detach", "--", "claude", "-p"]);
    assert!(r.detach);
    assert_eq!(r.command, a(&["claude", "-p"]));
    let r = run(&[
        "run",
        "--detach",
        "--report-fd",
        "7",
        "--name",
        "x",
        "claude",
    ]);
    assert_eq!(
        (r.detach, r.report_fd, r.name.as_deref()),
        (true, Some(7), Some("x"))
    );
    let r = run(&["run", "--report-fd=9", "--detach", "claude"]);
    assert_eq!(r.report_fd, Some(9));
    let r = run(&["run", "claude", "--detach"]);
    assert!(!r.detach, "after the command it belongs to the command");
    assert_eq!(r.command, a(&["claude", "--detach"]));
}

#[test]
fn cmd_008_bad_report_fd_values_are_usage_errors() {
    for bad in [
        vec!["run", "--report-fd"],
        vec!["run", "--report-fd", "x", "claude"],
        vec!["run", "--report-fd", "-1", "claude"],
        vec!["run", "--report-fd", "", "claude"],
        vec!["run", "--report-fd=", "claude"],
        vec!["run", "--report-fd", "99999999999", "claude"],
        vec!["run", "--report-fd", "3.5", "claude"],
    ] {
        let e = args::parse(&a(&bad)).expect_err(&format!("{bad:?}"));
        assert!(
            e.message.to_lowercase().contains("usage"),
            "{bad:?}: {}",
            e.message
        );
    }
}

#[test]
fn cmd_008_usage_line_names_detach() {
    let u = args::usage_line("run");
    assert!(u.contains("--detach"), "{u}");
}

// =============================================================================================
// The form's keys and path completion (DASH-DET-004, DASH-DET-007), prompt cycling with
// ←/→ and h/l (DASH-UI-007), their key decoding, and completion's bound (DASH-PERF-009).

mod form_keys {
    use super::*;
    use muzzle_cli::dash::attach::{CompleteIn, complete, split_words};
    use muzzle_cli::dash::keys;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    /// A directory holding `entries`: a trailing `/` makes a directory, anything else an
    /// empty file. Parents are made as needed.
    fn tree(entries: &[&str]) -> tempfile::TempDir {
        let d = tmpdir();
        for e in entries {
            let p = d.path().join(e.trim_end_matches('/'));
            if e.ends_with('/') {
                std::fs::create_dir_all(&p).unwrap();
            } else {
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, b"").unwrap();
            }
        }
        d
    }

    fn dir_c(base: &Path, text: &str) -> String {
        complete(base, text, CompleteIn::Directory)
    }

    fn cmd_c(base: &Path, text: &str) -> String {
        complete(base, text, CompleteIn::Command)
    }

    /// A model with the form open, the dash's working directory `cwd`.
    fn open_form(cwd: &Path, b: Instant) -> Model {
        let mut m = Model::new();
        m.cwd = cwd.to_path_buf();
        m.input(Input::Char('n'), b);
        m
    }

    fn field(m: &Model) -> usize {
        form(m).field
    }

    // -----------------------------------------------------------------------------------------
    // DASH-DET-004: moving between fields

    // @spec DASH-DET-004
    #[test]
    fn det_004_down_moves_to_the_next_field_and_wraps_from_the_last_to_the_first() {
        let b = Instant::now();
        let mut m = open_form(tmpdir().path(), b);
        let mut seen = vec![field(&m)];
        for _ in 0..4 {
            assert_eq!(m.input(Input::Down, b), vec![]);
            seen.push(field(&m));
        }
        assert_eq!(seen, vec![0, 1, 2, 3, 0]);
    }

    #[test]
    fn det_004_up_moves_to_the_previous_field_and_wraps_from_the_first_to_the_last() {
        let b = Instant::now();
        let mut m = open_form(tmpdir().path(), b);
        let mut seen = vec![field(&m)];
        for _ in 0..4 {
            assert_eq!(m.input(Input::Up, b), vec![]);
            seen.push(field(&m));
        }
        assert_eq!(seen, vec![0, 3, 2, 1, 0]);
    }

    #[test]
    fn det_004_shift_tab_moves_to_the_previous_field_from_every_field() {
        let b = Instant::now();
        let mut m = open_form(tmpdir().path(), b);
        let mut seen = vec![field(&m)];
        for _ in 0..4 {
            assert_eq!(m.input(Input::BackTab, b), vec![]);
            seen.push(field(&m));
        }
        assert_eq!(
            seen,
            vec![0, 3, 2, 1, 0],
            "the same as ↑, wrapping at the first"
        );
    }

    #[test]
    fn det_004_tab_moves_to_the_next_field_in_the_name_and_description_fields_and_wraps() {
        let b = Instant::now();
        let mut m = open_form(tmpdir().path(), b);
        m.input(Input::Down, b);
        m.input(Input::Down, b);
        assert_eq!(field(&m), 2);
        m.input(Input::Tab, b);
        assert_eq!(field(&m), 3, "name → description");
        m.input(Input::Tab, b);
        assert_eq!(field(&m), 0, "description → directory, wrapping");
    }

    #[test]
    fn det_004_tab_in_the_name_field_moves_even_when_the_name_matches_a_file() {
        let b = Instant::now();
        let d = tree(&["apifile"]);
        let mut m = open_form(d.path(), b);
        m.input(Input::Down, b);
        m.input(Input::Down, b);
        type_str(&mut m, "api", b);
        m.input(Input::Tab, b);
        let f = form(&m);
        assert_eq!(
            (f.name.as_str(), f.field),
            ("api", 3),
            "no completion in the name"
        );
        type_str(&mut m, "desc", b);
        m.input(Input::Tab, b);
        let f = form(&m);
        assert_eq!(
            (f.desc.as_str(), f.field),
            ("desc", 0),
            "none in the description"
        );
    }

    #[test]
    fn det_004_tab_never_moves_out_of_the_directory_or_command_field() {
        let b = Instant::now();
        let d = tmpdir();
        let mut m = open_form(d.path(), b);
        // Nothing to complete: an empty directory, and a command with no match.
        for _ in 0..3 {
            m.input(Input::Tab, b);
            assert_eq!(field(&m), 0);
        }
        m.input(Input::Down, b);
        for _ in 0..3 {
            m.input(Input::Tab, b);
            assert_eq!(field(&m), 1);
        }
        assert_eq!(form(&m).command, "claude", "and the text is untouched");
    }

    #[test]
    fn det_004_left_and_right_do_nothing_in_any_field() {
        let b = Instant::now();
        let d = tmpdir();
        let mut m = open_form(d.path(), b);
        for f in 0..4 {
            type_str(&mut m, "ab", b);
            let before = form(&m);
            for k in [Input::Left, Input::Right, Input::Left, Input::Left] {
                assert_eq!(m.input(k, b), vec![], "field {f}");
            }
            assert_eq!(
                form(&m),
                before,
                "field {f}: text, field and error unchanged"
            );
            // Typing still appends at the end: there is no cursor to have moved.
            type_str(&mut m, "c", b);
            assert!(form(&m).field == f);
            m.input(Input::Down, b);
        }
        let f = form(&m);
        assert!(f.dir.ends_with("abc"), "{:?}", f.dir);
        assert_eq!(f.command, "claudeabc");
        assert_eq!(f.name, "abc");
        assert_eq!(f.desc, "abc");
    }

    #[test]
    fn det_004_vim_and_list_keys_are_text_in_every_field() {
        let b = Instant::now();
        let late = ms(b, 5_000);
        let mut m = one_prompt(b);
        m.cwd = tmpdir().path().to_path_buf();
        m.input(Input::Char('n'), b);
        for _ in 0..4 {
            m.input(Input::Down, b);
            if field(&m) == 0 {
                break;
            }
        }
        for f in 0..4 {
            clear_field(&mut m, b);
            let out = type_str(&mut m, "hjklosdnXq", late);
            assert_eq!(out, vec![], "field {f}: no answer, stop, start or quit");
            m.input(Input::Down, b);
        }
        let f = form(&m);
        assert_eq!(
            (
                f.dir.as_str(),
                f.command.as_str(),
                f.name.as_str(),
                f.desc.as_str()
            ),
            ("hjklosdnXq", "hjklosdnXq", "hjklosdnXq", "hjklosdnXq")
        );
        assert_eq!(m.selected_prompt(), Some(7), "the prompt didn't move");
    }

    #[test]
    fn det_004_each_fields_text_survives_moving_around() {
        let b = Instant::now();
        let d = tmpdir();
        let mut m = open_form(d.path(), b);
        m.input(Input::Down, b);
        clear_field(&mut m, b);
        type_str(&mut m, "codex", b);
        m.input(Input::Down, b);
        type_str(&mut m, "n1", b);
        m.input(Input::Down, b);
        type_str(&mut m, "d1", b);
        for k in [Input::Up, Input::BackTab, Input::Down, Input::Up, Input::Up] {
            m.input(k, b);
        }
        let f = form(&m);
        assert_eq!(
            (f.command.as_str(), f.name.as_str(), f.desc.as_str()),
            ("codex", "n1", "d1")
        );
        assert_eq!(f.dir, d.path().display().to_string());
    }

    #[test]
    fn det_004_enter_submits_from_any_field() {
        let b = Instant::now();
        for f in 0..4 {
            let d = tmpdir();
            let mut m = open_form(d.path(), b);
            for _ in 0..f {
                m.input(Input::Down, b);
            }
            let out = m.input(Input::Enter, b);
            assert_eq!(
                out,
                vec![Out::Start(StartReq {
                    dir: d.path().to_path_buf(),
                    words: vec!["claude".into()],
                    name: None,
                    desc: None,
                })],
                "from field {f}"
            );
        }
    }

    #[test]
    fn det_004_esc_cancels_from_any_field() {
        let b = Instant::now();
        for f in 0..4 {
            let mut m = open_form(tmpdir().path(), b);
            for _ in 0..f {
                m.input(Input::Up, b);
            }
            assert_eq!(m.input(Input::Esc, b), vec![], "field {f}");
            assert_eq!(m.mode(), Mode::Normal);
        }
    }

    #[test]
    fn det_004_the_form_header_names_the_field_and_completion_keys() {
        let b = Instant::now();
        let m = open_form(tmpdir().path(), b);
        let text = lines(&m, 120, 40, b).join("\n");
        for want in ["↑/↓", "Tab", "complete", "Enter", "Esc"] {
            assert!(text.contains(want), "names {want:?}:\n{text}");
        }
        assert!(
            !text.contains("Tab next field"),
            "Tab no longer always moves:\n{text}"
        );
    }

    // -----------------------------------------------------------------------------------------
    // DASH-UI-007: ←/→ and h/l cycle the selected session's prompts

    fn three_prompts(b: Instant) -> Model {
        let mut m = Model::new();
        m.message(
            "A",
            welcome(
                facts("A", "a"),
                Section::Attention,
                "",
                vec![net_prompt(1, "1"), net_prompt(2, "2"), net_prompt(3, "3")],
                vec![],
            ),
            b,
        );
        m
    }

    fn cycle(m: &mut Model, k: Input, n: usize, b: Instant) -> Vec<u64> {
        let mut seen = vec![m.selected_prompt().unwrap()];
        for _ in 0..n {
            assert_eq!(m.input(k.clone(), b), vec![], "{k:?} sends nothing");
            seen.push(m.selected_prompt().unwrap());
        }
        seen
    }

    // @spec DASH-UI-007
    #[test]
    fn ui_007_right_and_l_cycle_the_prompts_forward_like_tab() {
        let b = Instant::now();
        for k in [Input::Right, Input::Char('l'), Input::Tab] {
            let mut m = three_prompts(b);
            assert_eq!(cycle(&mut m, k.clone(), 3, b), vec![1, 2, 3, 1], "{k:?}");
        }
    }

    #[test]
    fn ui_007_left_and_h_cycle_the_prompts_backward_and_wrap_at_the_first() {
        let b = Instant::now();
        for k in [Input::Left, Input::Char('h')] {
            let mut m = three_prompts(b);
            assert_eq!(cycle(&mut m, k.clone(), 3, b), vec![1, 3, 2, 1], "{k:?}");
        }
    }

    #[test]
    fn ui_007_forward_then_back_returns_to_the_same_prompt() {
        let b = Instant::now();
        let mut m = three_prompts(b);
        m.input(Input::Char('l'), b);
        m.input(Input::Right, b);
        assert_eq!(m.selected_prompt(), Some(3));
        m.input(Input::Char('h'), b);
        assert_eq!(m.selected_prompt(), Some(2));
        m.input(Input::Left, b);
        assert_eq!(m.selected_prompt(), Some(1));
    }

    #[test]
    fn ui_007_cycling_prompts_leaves_the_selected_session_alone() {
        let b = Instant::now();
        let mut m = three_prompts(b);
        m.message(
            "B",
            welcome(
                facts("B", "b"),
                Section::Attention,
                "",
                vec![net_prompt(9, "9")],
                vec![],
            ),
            b,
        );
        let sel = m.selected();
        for k in [
            Input::Left,
            Input::Right,
            Input::Char('h'),
            Input::Char('l'),
        ] {
            m.input(k, b);
            assert_eq!(m.selected(), sel);
        }
    }

    #[test]
    fn ui_007_moving_to_another_prompt_restarts_the_answer_guard() {
        let b = Instant::now();
        for k in [
            Input::Right,
            Input::Left,
            Input::Char('l'),
            Input::Char('h'),
        ] {
            let mut m = three_prompts(b);
            let t = ms(b, 5_000);
            m.input(k.clone(), t);
            assert_eq!(
                sends(&m.input(Input::Char('o'), ms(b, 5_100))),
                vec![],
                "{k:?}: 100 ms after the move is inside the guard"
            );
            assert_eq!(
                sends(&m.input(Input::Char('o'), ms(b, 5_450))).len(),
                1,
                "{k:?}: after 400 ms the answer goes"
            );
        }
    }

    #[test]
    fn ui_007_with_one_prompt_the_keys_keep_it_and_dont_restart_the_guard() {
        let b = Instant::now();
        for k in [
            Input::Right,
            Input::Left,
            Input::Char('l'),
            Input::Char('h'),
        ] {
            let mut m = one_prompt(b);
            m.input(k.clone(), ms(b, 5_000));
            assert_eq!(m.selected_prompt(), Some(7), "{k:?}");
            assert_eq!(
                sends(&m.input(Input::Char('o'), ms(b, 5_010))).len(),
                1,
                "{k:?}: nothing moved, so nothing restarted"
            );
        }
    }

    #[test]
    fn ui_007_the_keys_do_nothing_without_prompts_or_sessions() {
        let b = Instant::now();
        let mut empty = Model::new();
        let mut quiet = two_quiet(b);
        let sel = quiet.selected();
        for k in [
            Input::Left,
            Input::Right,
            Input::Char('h'),
            Input::Char('l'),
        ] {
            assert_eq!(empty.input(k.clone(), b), vec![]);
            assert_eq!(empty.mode(), Mode::Normal);
            assert_eq!(quiet.input(k.clone(), b), vec![]);
            assert_eq!(quiet.selected(), sel);
            assert_eq!(quiet.selected_prompt(), None);
        }
    }

    #[test]
    fn ui_007_h_and_l_are_text_when_renaming_or_describing_and_arrows_do_nothing() {
        let b = Instant::now();
        let mut m = three_prompts(b);
        m.input(Input::Char('r'), b);
        clear_field(&mut m, b);
        for k in [
            Input::Char('h'),
            Input::Left,
            Input::Char('l'),
            Input::Right,
        ] {
            assert_eq!(m.input(k, b), vec![]);
        }
        assert_eq!(m.mode(), Mode::Rename("hl".into()));
        assert_eq!(m.selected_prompt(), Some(1), "no prompt moved");
        m.input(Input::Esc, b);
        m.input(Input::Char('e'), b);
        clear_field(&mut m, b);
        for k in [Input::Char('l'), Input::Right, Input::Char('h')] {
            m.input(k, b);
        }
        assert_eq!(m.mode(), Mode::Describe("lh".into()));
    }

    #[test]
    fn ui_007_l_or_an_arrow_at_the_quit_question_doesnt_quit() {
        let b = Instant::now();
        for k in [
            Input::Char('l'),
            Input::Char('h'),
            Input::Right,
            Input::Left,
        ] {
            let mut m = one_prompt(b);
            m.input(Input::Char('q'), b);
            assert_eq!(m.mode(), Mode::ConfirmQuit);
            assert_eq!(m.input(k.clone(), b), vec![], "{k:?}");
            assert_eq!(m.mode(), Mode::Normal, "{k:?} answers no");
        }
    }

    #[test]
    fn ui_007_help_names_the_prompt_keys() {
        let b = Instant::now();
        let mut m = Model::new();
        m.input(Input::Char('?'), b);
        let text = lines(&m, 100, 40, b).join("\n");
        for want in ["←/→", "h/l"] {
            assert!(text.contains(want), "help names {want}:\n{text}");
        }
    }

    // -----------------------------------------------------------------------------------------
    // Key decoding for the new keys (DASH-DET-004, DASH-UI-007)

    // @spec DASH-DET-004, DASH-UI-007
    #[test]
    fn keys_decode_left_right_and_shift_tab() {
        let cases: &[(&[u8], Vec<Input>)] = &[
            (b"\x1b[C", vec![Input::Right]),
            (b"\x1b[D", vec![Input::Left]),
            (b"\x1b[Z", vec![Input::BackTab]),
            // Application cursor mode (SS3).
            (b"\x1bOC", vec![Input::Right]),
            (b"\x1bOD", vec![Input::Left]),
            // With a modifier (Ctrl-→ in xterm): still the arrow.
            (b"\x1b[1;5C", vec![Input::Right]),
            (b"\x1b[1;2D", vec![Input::Left]),
            // The old ones unchanged.
            (b"\x1b[A", vec![Input::Up]),
            (b"\x1b[B", vec![Input::Down]),
            (b"\x1bOA", vec![Input::Up]),
            (b"\t", vec![Input::Tab]),
            (b"\x1b", vec![Input::Esc]),
            // Mixed with text in one read.
            (
                b"a\x1b[Cb\x1b[Dc\x1b[Z",
                vec![
                    Input::Char('a'),
                    Input::Right,
                    Input::Char('b'),
                    Input::Left,
                    Input::Char('c'),
                    Input::BackTab,
                ],
            ),
            // Keys with no binding decode to nothing, and don't eat the next key.
            (b"\x1b[3~x", vec![Input::Char('x')]),
            (b"\x1b[Hy", vec![Input::Char('y')]),
            (b"\x1b[Fz", vec![Input::Char('z')]),
        ];
        for (bytes, want) in cases {
            assert_eq!(&keys(bytes), want, "{:?}", String::from_utf8_lossy(bytes));
        }
    }

    // -----------------------------------------------------------------------------------------
    // DASH-DET-007: completion in the directory field

    // @spec DASH-DET-007
    #[test]
    fn det_007_dir_one_directory_match_fills_in_with_a_slash() {
        let d = tree(&["project/", "notes.txt"]);
        assert_eq!(dir_c(d.path(), "pro"), "project/");
        assert_eq!(dir_c(d.path(), "p"), "project/");
    }

    #[test]
    fn det_007_dir_one_file_match_fills_in_without_a_slash() {
        let d = tree(&["project/", "notes.txt"]);
        assert_eq!(dir_c(d.path(), "no"), "notes.txt");
    }

    #[test]
    fn det_007_dir_an_exact_directory_name_gets_its_slash() {
        let d = tree(&["src/"]);
        assert_eq!(dir_c(d.path(), "src"), "src/");
    }

    #[test]
    fn det_007_dir_several_matches_extend_to_their_longest_common_prefix() {
        let d = tree(&["alpha1/", "alpha22/", "beta/"]);
        assert_eq!(dir_c(d.path(), "a"), "alpha");
        assert_eq!(
            dir_c(d.path(), "alpha"),
            "alpha",
            "already the common prefix"
        );
        assert_eq!(dir_c(d.path(), "alpha2"), "alpha22/", "now one match");
    }

    #[test]
    fn det_007_dir_an_exact_file_that_prefixes_another_stays_as_it_is() {
        let d = tree(&["notes.txt", "notes.txt.bak"]);
        assert_eq!(dir_c(d.path(), "notes"), "notes.txt");
        assert_eq!(dir_c(d.path(), "notes.txt"), "notes.txt");
    }

    #[test]
    fn det_007_dir_no_match_leaves_the_field_unchanged() {
        let d = tree(&["project/"]);
        assert_eq!(dir_c(d.path(), "zzz"), "zzz");
        assert_eq!(dir_c(d.path(), "nope/pro"), "nope/pro", "missing parent");
    }

    #[test]
    fn det_007_dir_completes_below_nested_directories() {
        let d = tree(&["a/b/cfile", "a/b/other/"]);
        assert_eq!(dir_c(d.path(), "a/b/c"), "a/b/cfile");
        assert_eq!(dir_c(d.path(), "a/b/o"), "a/b/other/");
        assert_eq!(dir_c(d.path(), "a/"), "a/b/", "one entry under a/");
    }

    #[test]
    fn det_007_dir_an_empty_word_or_trailing_slash_lists_the_directory() {
        let one = tree(&["only/"]);
        assert_eq!(dir_c(one.path(), ""), "only/");
        let many = tree(&["sub/xa", "sub/xb"]);
        assert_eq!(dir_c(many.path(), "sub/"), "sub/x");
        let mixed = tree(&["p/", "q/"]);
        assert_eq!(dir_c(mixed.path(), ""), "", "no common prefix");
    }

    #[test]
    fn det_007_dir_absolute_paths_complete_from_the_root_not_the_base() {
        let d = tree(&["project/"]);
        let other = tmpdir();
        let abs = format!("{}/pro", d.path().display());
        assert_eq!(
            dir_c(other.path(), &abs),
            format!("{}/project/", d.path().display())
        );
    }

    #[test]
    fn det_007_dir_names_with_spaces_and_quotes_go_in_as_they_are() {
        let d = tree(&["my dir/", "it's/"]);
        assert_eq!(dir_c(d.path(), "my"), "my dir/", "not escaped");
        assert_eq!(
            dir_c(d.path(), "my d"),
            "my dir/",
            "the whole field is the word"
        );
        assert_eq!(
            dir_c(d.path(), "it"),
            "it's/",
            "a quote in the name is inserted raw"
        );
    }

    #[test]
    fn det_007_dir_a_quote_in_the_typed_word_leaves_it_alone() {
        let d = tree(&["it's/"]);
        assert_eq!(dir_c(d.path(), "it'"), "it'");
    }

    #[test]
    fn det_007_dir_tilde_is_not_expanded() {
        let d = tree(&["x/"]);
        assert_eq!(dir_c(d.path(), "~/"), "~/", "no ~ directory under the base");
    }

    // -----------------------------------------------------------------------------------------
    // DASH-DET-007: completion in the command field

    #[test]
    fn det_007_cmd_completes_the_last_word_only() {
        let d = tree(&["bench/dash/claude", "bench/prompts/x.md"]);
        assert_eq!(cmd_c(d.path(), "bench/da"), "bench/dash/");
        assert_eq!(cmd_c(d.path(), "bench/dash/cl"), "bench/dash/claude");
        assert_eq!(
            cmd_c(d.path(), "sh -c x bench/pr"),
            "sh -c x bench/prompts/",
            "earlier words untouched"
        );
    }

    #[test]
    fn det_007_cmd_an_empty_last_word_completes_from_the_directory() {
        let d = tree(&["only.txt"]);
        assert_eq!(cmd_c(d.path(), "cat "), "cat only.txt");
        assert_eq!(
            cmd_c(d.path(), "cat   "),
            "cat   only.txt",
            "runs of spaces kept"
        );
        let two = tree(&["a1", "b1"]);
        assert_eq!(cmd_c(two.path(), "cat "), "cat ", "no common prefix");
    }

    #[test]
    fn det_007_cmd_inserted_names_escape_space_quotes_and_backslash() {
        let d = tree(&["my file.txt"]);
        assert_eq!(cmd_c(d.path(), "cat my"), "cat my\\ file.txt");
        for (name, typed, want) in [
            ("it's", "it", "it\\'s"),
            ("say\"hi\"", "say", "say\\\"hi\\\""),
            ("a\\b", "a", "a\\\\b"),
            ("x y z", "x", "x\\ y\\ z"),
        ] {
            let d = tree(&[name]);
            let got = cmd_c(d.path(), &format!("cat {typed}"));
            assert_eq!(got, format!("cat {want}"), "{name:?}");
            // The completed command splits back into the exact name.
            assert_eq!(
                split_words(&got).unwrap(),
                vec!["cat".to_string(), name.into()]
            );
        }
    }

    #[test]
    fn det_007_cmd_a_typed_escaped_space_is_part_of_the_word() {
        let d = tree(&["my file.txt", "myother"]);
        assert_eq!(cmd_c(d.path(), "cat my\\ f"), "cat my\\ file.txt");
        assert_eq!(
            cmd_c(d.path(), "my\\ f"),
            "my\\ file.txt",
            "as the first word too"
        );
    }

    #[test]
    fn det_007_cmd_a_typed_escaped_backslash_matches_a_backslash() {
        let d = tree(&["a\\b"]);
        assert_eq!(cmd_c(d.path(), "cat a\\\\"), "cat a\\\\b");
    }

    #[test]
    fn det_007_cmd_the_common_prefix_is_escaped_too() {
        let d = tree(&["my file1", "my file2"]);
        assert_eq!(cmd_c(d.path(), "cat my"), "cat my\\ file");
        assert_eq!(
            split_words(&cmd_c(d.path(), "cat my")).unwrap()[1],
            "my file"
        );
    }

    #[test]
    fn det_007_cmd_a_quote_in_the_last_word_leaves_the_field_alone() {
        let d = tree(&["yfile", "it's"]);
        for text in ["cat 'yf", "cat \"yf", "cat 'y'f", "cat y\"f\"", "cat it'"] {
            assert_eq!(cmd_c(d.path(), text), text, "{text:?}");
        }
    }

    #[test]
    fn det_007_cmd_an_escaped_quote_is_part_of_the_name_so_a_second_tab_works() {
        let d = tree(&["it's/x.txt", "it's/y.txt", "itsnot"]);
        // The first Tab inserts `it\'s/`; the next must complete inside it.
        assert_eq!(cmd_c(d.path(), "cat it\\'"), "cat it\\'s/");
        assert_eq!(cmd_c(d.path(), "cat it\\'s/x"), "cat it\\'s/x.txt");
    }

    #[test]
    fn det_007_cmd_an_unbalanced_quote_anywhere_leaves_the_field_alone() {
        let d = tree(&["yfile"]);
        // The last word, `yf`, would match, but it sits inside an open quote.
        assert_eq!(cmd_c(d.path(), "sh -c 'x yf"), "sh -c 'x yf");
        assert_eq!(cmd_c(d.path(), "sh -c \"x yf"), "sh -c \"x yf");
    }

    #[test]
    fn det_007_cmd_a_balanced_quote_in_an_earlier_word_doesnt_stop_completion() {
        let d = tree(&["yfile"]);
        assert_eq!(cmd_c(d.path(), "sh -c 'x y' yf"), "sh -c 'x y' yfile");
    }

    #[test]
    fn det_007_cmd_absolute_words_complete_from_the_root() {
        let d = tree(&["target/"]);
        let other = tmpdir();
        let t = format!("ls {}/tar", d.path().display());
        assert_eq!(
            cmd_c(other.path(), &t),
            format!("ls {}/target/", d.path().display())
        );
    }

    #[test]
    fn det_007_cmd_an_absolute_path_with_a_space_gets_its_inserted_part_escaped_only() {
        let d = tree(&["my dir/"]);
        // The typed part (the temp dir's path) has no spaces; only the inserted name is escaped.
        let t = format!("ls {}/my", d.path().display());
        assert_eq!(
            cmd_c(tmpdir().path(), &t),
            format!("ls {}/my\\ dir/", d.path().display())
        );
    }

    #[test]
    fn det_007_cmd_a_trailing_lone_backslash_is_a_literal_backslash() {
        let d = tree(&["a\\b"]);
        assert_eq!(cmd_c(d.path(), "cat a\\"), "cat a\\\\b");
    }

    // -----------------------------------------------------------------------------------------
    // DASH-DET-007: rules for both fields

    #[test]
    fn det_007_matching_is_case_sensitive() {
        let d = tree(&["project/"]);
        assert_eq!(dir_c(d.path(), "Pro"), "Pro");
        assert_eq!(cmd_c(d.path(), "ls Pro"), "ls Pro");
    }

    #[test]
    fn det_007_hidden_entries_match_only_a_dot_component() {
        let d = tree(&[".hidden/", "visible/"]);
        assert_eq!(
            dir_c(d.path(), ""),
            "visible/",
            "the dot entry isn't offered"
        );
        assert_eq!(dir_c(d.path(), "."), ".hidden/");
        assert_eq!(cmd_c(d.path(), "ls ."), "ls .hidden/");
        let dots = tree(&[".git/", ".github/"]);
        assert_eq!(
            dir_c(dots.path(), "."),
            ".git",
            "common prefix of the dot entries"
        );
        let only_dot = tree(&[".env"]);
        assert_eq!(dir_c(only_dot.path(), ""), "", "nothing visible to offer");
    }

    #[test]
    fn det_007_symlinks_to_directories_get_a_slash_and_others_dont() {
        let d = tree(&["realdir/", "realfile"]);
        symlink(d.path().join("realdir"), d.path().join("linkdir")).unwrap();
        symlink(d.path().join("realfile"), d.path().join("linkfile")).unwrap();
        symlink(d.path().join("missing"), d.path().join("dangling")).unwrap();
        symlink(d.path().join("loop"), d.path().join("loop")).unwrap();
        assert_eq!(dir_c(d.path(), "linkd"), "linkdir/");
        assert_eq!(dir_c(d.path(), "linkf"), "linkfile");
        assert_eq!(
            dir_c(d.path(), "dang"),
            "dangling",
            "a dangling link is a name"
        );
        assert_eq!(dir_c(d.path(), "loo"), "loop", "a link loop is a name");
    }

    #[test]
    fn det_007_unicode_names_and_prefixes_split_on_characters_not_bytes() {
        let d = tree(&["café/", "cafè/"]);
        // é (U+00E9) and è (U+00E8) share their first UTF-8 byte: a byte-wise common prefix
        // would cut a character in half.
        assert_eq!(dir_c(d.path(), "caf"), "caf");
        let j = tree(&["日本語/"]);
        assert_eq!(dir_c(j.path(), "日"), "日本語/");
        assert_eq!(cmd_c(j.path(), "cd 日本"), "cd 日本語/");
    }

    // @spec DASH-DET-007
    #[test]
    fn det_007_security_names_with_control_characters_are_never_offered() {
        // A name that would draw escape sequences on the dash's screen, or a newline that would
        // split the command, must not reach the field, even as part of a common prefix.
        for evil in [
            "ev\x1b]0;pwned\x07il",
            "ev\nil",
            "ev\til",
            "ev\x7fil",
            "ev\x01il",
        ] {
            let d = tmpdir();
            std::fs::write(d.path().join(evil), b"").unwrap();
            assert_eq!(dir_c(d.path(), "ev"), "ev", "{evil:?} alone");
            assert_eq!(cmd_c(d.path(), "cat ev"), "cat ev", "{evil:?} alone");
            std::fs::write(d.path().join("evsafe"), b"").unwrap();
            assert_eq!(
                dir_c(d.path(), "ev"),
                "evsafe",
                "{evil:?} ignored, not prefixed"
            );
            assert_eq!(cmd_c(d.path(), "cat e"), "cat evsafe");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn det_007_security_names_that_arent_utf8_are_never_offered() {
        use std::os::unix::ffi::OsStrExt;
        let d = tmpdir();
        let bad = std::ffi::OsStr::from_bytes(b"ev\xff\xfeil");
        std::fs::write(d.path().join(bad), b"").unwrap();
        assert_eq!(dir_c(d.path(), "ev"), "ev");
        std::fs::write(d.path().join("evok"), b"").unwrap();
        assert_eq!(dir_c(d.path(), "e"), "evok");
    }

    #[test]
    fn det_007_security_completion_reads_no_file_contents() {
        // A FIFO blocks whoever opens it; a 000 file refuses reads. Completion must only list
        // and stat, so both complete at once.
        let d = tmpdir();
        let fifo = d.path().join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let locked = d.path().join("locked");
        std::fs::write(&locked, b"secret").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let base = d.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let a = complete(&base, "fi", CompleteIn::Directory);
            let b = complete(&base, "cat lo", CompleteIn::Command);
            tx.send((a, b)).unwrap();
        });
        let got = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("completion blocked: it opened the FIFO");
        assert_eq!(got, ("fifo".to_string(), "cat locked".to_string()));
    }

    #[test]
    fn det_007_an_unreadable_directory_leaves_the_field_unchanged() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads anything
        }
        let d = tree(&["shut/inside"]);
        let shut = d.path().join("shut");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        let got = dir_c(d.path(), "shut/in");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(got, "shut/in");
    }

    #[test]
    fn det_007_a_file_where_a_directory_is_expected_leaves_the_field_unchanged() {
        let d = tree(&["notes.txt"]);
        assert_eq!(dir_c(d.path(), "notes.txt/x"), "notes.txt/x");
        assert_eq!(cmd_c(d.path(), "cat notes.txt/"), "cat notes.txt/");
    }

    #[test]
    fn det_007_a_missing_base_leaves_the_field_unchanged() {
        let d = tmpdir();
        let gone = d.path().join("gone");
        assert_eq!(dir_c(&gone, "x"), "x");
        assert_eq!(cmd_c(&gone, "cat x"), "cat x");
    }

    #[test]
    fn det_007_completion_writes_nothing_to_the_directory() {
        let d = tree(&["project/", "a.txt"]);
        let before: Vec<_> = walk(d.path());
        dir_c(d.path(), "pro");
        cmd_c(d.path(), "cat a");
        assert_eq!(walk(d.path()), before);
    }

    fn walk(p: &Path) -> Vec<(std::path::PathBuf, u64)> {
        let mut out = vec![];
        let mut stack = vec![p.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let m = e.metadata().unwrap();
                out.push((e.path(), m.len()));
                if m.is_dir() {
                    stack.push(e.path());
                }
            }
        }
        out.sort();
        out
    }

    // -----------------------------------------------------------------------------------------
    // DASH-DET-007 through the model: which directory each field completes against

    // @spec DASH-DET-007, DASH-DET-004
    #[test]
    fn det_007_model_tab_in_the_directory_field_completes_against_the_dash_cwd() {
        let b = Instant::now();
        let cwd = tree(&["projects/"]);
        let mut m = open_form(cwd.path(), b);
        clear_field(&mut m, b);
        type_str(&mut m, "proj", b);
        assert_eq!(m.input(Input::Tab, b), vec![]);
        let f = form(&m);
        assert_eq!((f.dir.as_str(), f.field), ("projects/", 0));
    }

    #[test]
    fn det_007_model_tab_in_the_command_field_completes_against_the_forms_directory() {
        let b = Instant::now();
        let cwd = tree(&["cwdonly"]);
        let target = tree(&["bench/dash/claude"]);
        let mut m = open_form(cwd.path(), b);
        clear_field(&mut m, b);
        type_str(&mut m, &target.path().display().to_string(), b);
        m.input(Input::Down, b);
        clear_field(&mut m, b);
        type_str(&mut m, "bench/da", b);
        m.input(Input::Tab, b);
        type_str(&mut m, "c", b);
        m.input(Input::Tab, b);
        let f = form(&m);
        assert_eq!((f.command.as_str(), f.field), ("bench/dash/claude", 1));
        clear_field(&mut m, b);
        type_str(&mut m, "cwdo", b);
        m.input(Input::Tab, b);
        assert_eq!(form(&m).command, "cwdo", "the dash's cwd isn't searched");
    }

    #[test]
    fn det_007_model_a_relative_form_directory_is_resolved_against_the_dash_cwd() {
        let b = Instant::now();
        let cwd = tree(&["sub/tools/run.sh"]);
        let mut m = open_form(cwd.path(), b);
        clear_field(&mut m, b);
        type_str(&mut m, "sub", b);
        m.input(Input::Down, b);
        clear_field(&mut m, b);
        type_str(&mut m, "tools/r", b);
        m.input(Input::Tab, b);
        assert_eq!(form(&m).command, "tools/run.sh");
    }

    #[test]
    fn det_007_model_a_form_directory_that_doesnt_exist_completes_nothing() {
        let b = Instant::now();
        let cwd = tree(&["x/"]);
        let mut m = open_form(cwd.path(), b);
        clear_field(&mut m, b);
        type_str(&mut m, "missing", b);
        m.input(Input::Down, b);
        clear_field(&mut m, b);
        type_str(&mut m, "x", b);
        m.input(Input::Tab, b);
        assert_eq!(form(&m).command, "x");
    }

    #[test]
    fn det_007_model_an_empty_form_directory_completes_nothing() {
        // Not the dash's cwd: the command completes against the form's directory only.
        let b = Instant::now();
        let cwd = tree(&["script.sh"]);
        let mut m = open_form(cwd.path(), b);
        clear_field(&mut m, b);
        type_str(&mut m, "  ", b);
        m.input(Input::Down, b);
        clear_field(&mut m, b);
        type_str(&mut m, "scr", b);
        m.input(Input::Tab, b);
        assert_eq!(form(&m).command, "scr");
    }

    #[test]
    fn det_007_model_a_completed_command_submits_as_the_files_path() {
        let b = Instant::now();
        let cwd = tree(&["my tools/go.sh"]);
        let mut m = open_form(cwd.path(), b);
        m.input(Input::Down, b);
        clear_field(&mut m, b);
        type_str(&mut m, "my", b);
        m.input(Input::Tab, b);
        type_str(&mut m, "g", b);
        m.input(Input::Tab, b);
        type_str(&mut m, " --flag", b);
        assert_eq!(
            m.input(Input::Enter, b),
            vec![Out::Start(StartReq {
                dir: cwd.path().to_path_buf(),
                words: vec!["my tools/go.sh".into(), "--flag".into()],
                name: None,
                desc: None,
            })]
        );
    }

    #[test]
    fn det_007_model_completion_keeps_a_refusal_message_and_sends_nothing() {
        let b = Instant::now();
        let cwd = tree(&["script.sh"]);
        let mut m = open_form(cwd.path(), b);
        m.input(Input::Down, b);
        clear_field(&mut m, b);
        type_str(&mut m, "'", b);
        m.input(Input::Enter, b);
        let err = form(&m).error;
        assert!(err.is_some(), "the unbalanced quote is refused");
        clear_field(&mut m, b);
        type_str(&mut m, "scr", b);
        assert_eq!(m.input(Input::Tab, b), vec![]);
        assert_eq!(form(&m).command, "script.sh");
        assert_eq!(
            form(&m).error,
            err,
            "the message stays until the next submit"
        );
    }

    #[test]
    fn det_007_model_control_character_names_never_reach_the_screen() {
        let b = Instant::now();
        let cwd = tmpdir();
        std::fs::write(cwd.path().join("x\x1b[2Jy"), b"").unwrap();
        let mut m = open_form(cwd.path(), b);
        m.input(Input::Down, b);
        clear_field(&mut m, b);
        type_str(&mut m, "x", b);
        m.input(Input::Tab, b);
        assert_eq!(form(&m).command, "x");
        let text = lines(&m, 120, 40, b).join("\n");
        assert!(!text.contains("\x1b[2J"), "{text:?}");
    }

    // -----------------------------------------------------------------------------------------
    // DASH-PERF-009

    fn big_dir(n: usize) -> tempfile::TempDir {
        let d = tmpdir();
        for i in 0..n {
            std::fs::write(d.path().join(format!("file{i:05}")), b"").unwrap();
        }
        d
    }

    fn median_ms(base: &Path, text: &str, runs: usize) -> f64 {
        let mut t: Vec<f64> = (0..runs)
            .map(|_| {
                let s = Instant::now();
                let _ = complete(base, text, CompleteIn::Command);
                s.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        t.sort_by(|a, b| a.partial_cmp(b).unwrap());
        t[runs / 2]
    }

    // @spec DASH-PERF-009
    #[test]
    #[ignore = "reference hardware, release build: make bench"]
    fn perf_009_completion_in_10000_entries_within_50ms() {
        let d = big_dir(10_000);
        // Every entry (file00000..file09999) matches: the common-prefix path, the most work.
        assert_eq!(complete(d.path(), "x f", CompleteIn::Command), "x file0");
        let m = median_ms(d.path(), "x f", 20);
        eprintln!("perf_009: common prefix median {m:.2} ms");
        assert!(m <= 50.0, "median {m:.1} ms");
        // One match among 10 000.
        let one = median_ms(d.path(), "x file09999", 20);
        eprintln!("perf_009: one match median {one:.2} ms");
        assert!(one <= 50.0, "median {one:.1} ms");
    }

    #[test]
    fn perf_009_completion_scales_linearly_in_a_debug_build() {
        // Not the bar (see perf_009 above); this catches a quadratic slip in any build.
        let d = big_dir(10_000);
        let m = median_ms(d.path(), "x f", 5);
        let relax: f64 = std::env::var("MUZZLE_PERF_RELAX")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1.0);
        assert!(m <= 1_000.0 * relax, "median {m:.1} ms");
    }
}

// ---------------------------------------------------------------------------------------------
// Attention reasons: DASH-UI-011 (the row), DASH-UI-012 (the detail pane), DASH-UI-007 (`x`),
// DASH-UI-013 (hidden items and the section)

mod attention_reasons {
    use super::*;

    pub fn it(id: &str, text: &str) -> AttentionItem {
        AttentionItem {
            id: id.into(),
            text: text.into(),
        }
    }

    pub const BURST: &str = "52 denials of example.org";
    pub const HOOK: &str = "quarantined: .git/hooks/pre-commit";
    pub const CFG: &str = "git config reverted: core.hookspath in .git/config";
    pub const FLOOD: &str = "flood guard denying prompts";
    pub const DEGR: &str = "audit log failing";
    pub const GUARD_HINT: &str = " — blocked; muzzle guard review after the session · x hides";

    pub fn status(
        section: Section,
        detail: &str,
        activity: Option<Section>,
        items: Vec<AttentionItem>,
    ) -> ServerMsg {
        ServerMsg::Status {
            section,
            detail: detail.into(),
            activity,
            attention: items,
        }
    }

    pub fn wel(
        id: &str,
        detail: &str,
        activity: Option<Section>,
        prompts: Vec<PromptInfo>,
        items: Vec<AttentionItem>,
    ) -> ServerMsg {
        let section = if items.is_empty() {
            activity.unwrap_or(Section::Idle)
        } else {
            Section::Attention
        };
        ServerMsg::Welcome {
            version: VERSION,
            facts: facts(id, &format!("s{}", id.to_lowercase())),
            section,
            detail: detail.into(),
            activity,
            prompts,
            attention: items,
            feed: vec![],
        }
    }

    /// A model holding one session `A` with these items, welcomed at `b`.
    pub fn one(b: Instant, detail: &str, act: Option<Section>, items: Vec<AttentionItem>) -> Model {
        let mut m = Model::new();
        m.message("A", wel("A", detail, act, vec![], items), b);
        m
    }

    pub fn row(m: &Model, id: &str, now: Instant) -> Row {
        m.rows(now)
            .into_iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("no row {id}"))
    }

    pub fn screen(m: &Model, w: u16, h: u16, now: Instant) -> Vec<String> {
        lines(m, w, h, now).iter().map(|l| strip_sgr(l)).collect()
    }

    /// The `!` lines of the detail pane, in order.
    pub fn bangs(m: &Model, now: Instant) -> Vec<String> {
        screen(m, 400, 80, now)
            .into_iter()
            .filter(|l| l.starts_with("    ! "))
            .map(|l| l.trim_end().to_string())
            .collect()
    }

    // --- DASH-UI-011: the row --------------------------------------------------------------

    // @spec DASH-UI-011
    #[test]
    fn ui_011_the_row_shows_the_reason() {
        let b = Instant::now();
        let m = one(
            b,
            "",
            Some(Section::Idle),
            vec![it("burst:host:example.org", BURST)],
        );
        let r = row(&m, "A", b);
        assert_eq!(r.section, RowSection::Attention);
        assert_eq!(r.detail, BURST);
    }

    // @spec DASH-UI-011
    #[test]
    fn ui_011_the_reason_then_the_activity() {
        // longrun: busy and holding a burst. It reads as both, not as just "running".
        let b = Instant::now();
        let m = one(
            b,
            "running: cargo test (2m10s)",
            Some(Section::Working),
            vec![it("burst:host:example.org", BURST)],
        );
        assert_eq!(
            row(&m, "A", b).detail,
            "52 denials of example.org · running: cargo test (2m10s)"
        );
        let m = one(
            b,
            "thinking",
            Some(Section::Working),
            vec![it("degraded", DEGR)],
        );
        assert_eq!(row(&m, "A", b).detail, "audit log failing · thinking");
    }

    // @spec DASH-UI-011
    #[test]
    fn ui_011_more_items_are_counted() {
        let b = Instant::now();
        let m = one(
            b,
            "thinking",
            Some(Section::Working),
            vec![
                it("burst:host:example.org", BURST),
                it("guard:1", HOOK),
                it("guard:2", CFG),
            ],
        );
        assert_eq!(
            row(&m, "A", b).detail,
            "52 denials of example.org (+2) · thinking"
        );
        let m = one(
            b,
            "",
            Some(Section::Idle),
            vec![it("burst:host:example.org", BURST), it("guard:1", HOOK)],
        );
        assert_eq!(row(&m, "A", b).detail, "52 denials of example.org (+1)");
    }

    // @spec DASH-UI-011, DASH-UI-012
    #[test]
    fn ui_011_a_new_prompt_leads_over_an_older_burst() {
        let b = Instant::now();
        let mut m = Model::new();
        m.message(
            "A",
            wel(
                "A",
                "",
                Some(Section::Idle),
                vec![net_prompt(7, "x.example")],
                vec![
                    it("burst:host:example.org", BURST),
                    it("prompt:7", "prompt waiting"),
                ],
            ),
            b,
        );
        assert_eq!(row(&m, "A", b).detail, "prompt waiting (+1)");
    }

    // @spec DASH-UI-011, DASH-UI-012
    #[test]
    fn ui_011_the_lead_follows_the_kind_order() {
        let b = Instant::now();
        // Arrival: guard, burst, flood → the flood leads.
        let m = one(
            b,
            "",
            Some(Section::Idle),
            vec![
                it("guard:1", HOOK),
                it("burst:host:example.org", BURST),
                it("flood", FLOOD),
            ],
        );
        assert_eq!(row(&m, "A", b).detail, "flood guard denying prompts (+2)");
        // Flood then degraded → degraded leads.
        let m = one(
            b,
            "",
            Some(Section::Idle),
            vec![it("flood", FLOOD), it("degraded", DEGR)],
        );
        assert_eq!(row(&m, "A", b).detail, "audit log failing (+1)");
        // Guard then burst → the burst leads.
        let m = one(
            b,
            "",
            Some(Section::Idle),
            vec![it("guard:1", HOOK), it("burst:host:example.org", BURST)],
        );
        assert_eq!(row(&m, "A", b).detail, "52 denials of example.org (+1)");
        // Two bursts: the first to arrive leads.
        let m = one(
            b,
            "",
            Some(Section::Idle),
            vec![
                it("burst:host:b.example", "3 denials of b.example"),
                it("burst:host:a.example", "9 denials of a.example"),
            ],
        );
        assert_eq!(row(&m, "A", b).detail, "3 denials of b.example (+1)");
    }

    // @spec DASH-UI-011
    #[test]
    fn ui_011_a_new_count_updates_the_row() {
        let b = Instant::now();
        let mut m = one(
            b,
            "",
            Some(Section::Idle),
            vec![it("burst:host:example.org", "3 denials of example.org")],
        );
        m.message(
            "A",
            status(
                Section::Attention,
                "",
                Some(Section::Idle),
                vec![it("burst:host:example.org", "4 denials of example.org")],
            ),
            ms(b, 1),
        );
        assert_eq!(row(&m, "A", ms(b, 1)).detail, "4 denials of example.org");
    }

    // @spec DASH-UI-011, DASH-UI-005
    #[test]
    fn ui_011_working_and_idle_rows_are_unchanged() {
        let b = Instant::now();
        let mut m = Model::new();
        m.message(
            "W",
            wel("W", "thinking", Some(Section::Working), vec![], vec![]),
            b,
        );
        m.message(
            "I",
            wel("I", "running: x (1s)", Some(Section::Idle), vec![], vec![]),
            b,
        );
        assert_eq!(row(&m, "W", b).detail, "thinking");
        assert_eq!(row(&m, "I", b).detail, "", "idle rows show no detail");
    }

    // @spec DASH-UI-011
    #[test]
    fn ui_011_an_ended_row_shows_no_reason() {
        let b = Instant::now();
        let mut m = one(b, "", Some(Section::Idle), vec![it("guard:1", HOOK)]);
        m.message(
            "A",
            ServerMsg::Ended {
                exit: 0,
                summary: Summary {
                    allowed: 0,
                    denied: 0,
                    prompts: 0,
                    guard: None,
                },
            },
            ms(b, 1),
        );
        let r = row(&m, "A", ms(b, 1));
        assert_eq!(r.section, RowSection::Ended);
        assert_eq!(r.detail, "");
    }

    // @spec DASH-UI-011
    #[test]
    fn ui_011_the_row_is_cut_at_its_end_reason_first() {
        let b = Instant::now();
        let m = one(
            b,
            "running: an-extremely-long-command-name-here (2m10s)",
            Some(Section::Working),
            vec![it("burst:host:example.org", BURST), it("guard:1", HOOK)],
        );
        for w in [60u16, 80, 100] {
            let s = screen(&m, w, 24, b);
            let line = s.iter().find(|l| l.contains("sa ")).expect("the row");
            assert!(line.chars().count() <= w as usize, "{w}: {line:?}");
            if w >= 100 {
                assert!(
                    line.contains("52 denials of example.org (+1) · running"),
                    "{w}: {line}"
                );
            }
        }
        // At 80 columns the reason survives and the activity is what gets cut.
        let s = screen(&m, 80, 24, b);
        let line = s.iter().find(|l| l.contains("sa ")).unwrap();
        let tail = &line[line.find("52 denials").expect(line)..];
        assert!(!tail.contains("(2m10s)"), "{line}");
    }

    // @spec DASH-UI-011, DASH-UI-009
    #[test]
    fn ui_011_security_a_hostile_reason_cant_draw_or_add_lines() {
        let b = Instant::now();
        let evil = "x\x1b[2J\x1b]0;pwned\x07\nfake row\u{202e}\u{200b}";
        let m = one(b, "", Some(Section::Idle), vec![it("guard:1", evil)]);
        let raw = lines(&m, 200, 40, b);
        assert_eq!(raw.len(), 40);
        let joined = raw.join("\n");
        for bad in ["\x1b[2J", "\x1b]0;", "\x07", "\u{202e}", "\u{200b}"] {
            assert!(!joined.contains(bad), "{bad:?}");
        }
        assert!(
            !screen(&m, 200, 40, b)
                .iter()
                .any(|l| l.starts_with("fake row")),
            "a newline in a reason never starts a line"
        );
    }

    // --- DASH-UI-012: the detail pane ------------------------------------------------------

    // @spec DASH-UI-012
    #[test]
    fn ui_012_each_kind_with_what_clears_it() {
        let b = Instant::now();
        let m = one(
            b,
            "",
            Some(Section::Idle),
            vec![
                it("burst:host:example.org", BURST),
                it("guard:1", HOOK),
                it("guard:2", CFG),
                it("flood", FLOOD),
                it("degraded", DEGR),
            ],
        );
        assert_eq!(
            bangs(&m, b),
            vec![
                "    ! audit log failing".to_string(),
                "    ! flood guard denying prompts — F ends it".to_string(),
                "    ! 52 denials of example.org — x clears".to_string(),
                format!("    ! {HOOK}{GUARD_HINT}"),
                format!("    ! {CFG}{GUARD_HINT}"),
            ]
        );
    }

    // @spec DASH-UI-012
    #[test]
    fn ui_012_kind_order_then_arrival_within_a_kind() {
        let b = Instant::now();
        let mut m = Model::new();
        m.message(
            "A",
            wel(
                "A",
                "",
                Some(Section::Idle),
                vec![net_prompt(3, "p.example")],
                vec![
                    it("guard:2", "quarantined: two"),
                    it("burst:host:b.example", "3 denials of b.example"),
                    it("guard:1", "quarantined: one"),
                    it("flood", FLOOD),
                    it(
                        "burst:rule:git-push-force",
                        "3 denials by rule git-push-force",
                    ),
                    it("degraded", DEGR),
                    it("prompt:3", "prompt waiting"),
                ],
            ),
            b,
        );
        let got: Vec<String> = bangs(&m, b)
            .into_iter()
            .map(|l| l.split(" — ").next().unwrap().to_string())
            .collect();
        assert_eq!(
            got,
            vec![
                "    ! audit log failing",
                "    ! flood guard denying prompts",
                "    ! 3 denials of b.example",
                "    ! 3 denials by rule git-push-force",
                "    ! quarantined: two",
                "    ! quarantined: one",
            ]
        );
    }

    // @spec DASH-UI-012
    #[test]
    fn ui_012_items_sit_under_the_row_above_the_prompts() {
        let b = Instant::now();
        let mut m = Model::new();
        m.message(
            "A",
            wel(
                "A",
                "",
                Some(Section::Idle),
                vec![net_prompt(3, "p.example")],
                vec![it("prompt:3", "prompt waiting"), it("guard:1", HOOK)],
            ),
            b,
        );
        let s = screen(&m, 200, 60, b);
        let pos = |f: &dyn Fn(&str) -> bool| {
            s.iter()
                .position(|l| f(l))
                .unwrap_or_else(|| panic!("{s:#?}"))
        };
        // Under the selected row, before the prompts; the description is in the closed
        // dropdown, not shown (DASH-UI-005).
        let row = pos(&|l| l.starts_with('>'));
        let bang = pos(&|l| l.starts_with("    ! quarantined"));
        let prompt = pos(&|l| l.contains("prompt 3: reach p.example"));
        assert!(row < bang && bang < prompt, "{row} {bang} {prompt}: {s:#?}");
        assert!(!s.iter().any(|l| l.trim() == "sa desc"), "{s:#?}");
        // The prompt itself isn't repeated as an item.
        assert!(!s.iter().any(|l| l.starts_with("    ! prompt")), "{s:#?}");
    }

    // @spec DASH-UI-012
    #[test]
    fn ui_012_items_follow_the_selected_row() {
        let b = Instant::now();
        let mut m = Model::new();
        let mut f = facts("A", "sa");
        f.desc = String::new();
        m.message(
            "A",
            ServerMsg::Welcome {
                version: VERSION,
                facts: f,
                section: Section::Attention,
                detail: String::new(),
                activity: Some(Section::Idle),
                prompts: vec![],
                attention: vec![it("guard:1", HOOK)],
                feed: vec![],
            },
            b,
        );
        let s = screen(&m, 200, 60, b);
        let row = s.iter().position(|l| l.starts_with('>')).expect("row");
        assert_eq!(
            s[row + 1].trim_end(),
            format!("    ! {HOOK}{GUARD_HINT}"),
            "{s:#?}"
        );
    }

    // @spec DASH-UI-012
    #[test]
    fn ui_012_only_the_selected_sessions_items_are_listed() {
        let b = Instant::now();
        let mut m = Model::new();
        m.message(
            "A",
            wel(
                "A",
                "",
                Some(Section::Idle),
                vec![],
                vec![it("guard:1", "quarantined: mine")],
            ),
            b,
        );
        m.message(
            "B",
            wel(
                "B",
                "",
                Some(Section::Idle),
                vec![],
                vec![it("guard:1", "quarantined: theirs")],
            ),
            b,
        );
        assert_eq!(m.selected().as_deref(), Some("A"));
        assert_eq!(
            bangs(&m, b),
            vec![format!("    ! quarantined: mine{GUARD_HINT}")]
        );
        // Hidden items are per session: hiding A's guard:1 leaves B's.
        m.input(Input::Char('x'), ms(b, 1));
        assert_eq!(row(&m, "A", ms(b, 1)).section, RowSection::Idle);
        assert_eq!(row(&m, "B", ms(b, 1)).section, RowSection::Attention);
        for _ in 0..3 {
            if m.selected().as_deref() == Some("B") {
                break;
            }
            m.input(Input::Up, ms(b, 2));
        }
        assert_eq!(m.selected().as_deref(), Some("B"));
        assert_eq!(
            bangs(&m, ms(b, 2)),
            vec![format!("    ! quarantined: theirs{GUARD_HINT}")]
        );
    }

    // @spec DASH-UI-012, DASH-UI-007
    #[test]
    fn ui_012_a_hidden_item_isnt_listed() {
        let b = Instant::now();
        let mut m = one(
            b,
            "",
            None,
            vec![
                it("guard:1", "quarantined: one"),
                it("guard:2", "quarantined: two"),
            ],
        );
        assert_eq!(sends(&m.input(Input::Char('x'), ms(b, 1))), vec![]);
        let got = bangs(&m, ms(b, 1));
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].starts_with("    ! quarantined: two"), "{got:?}");
        assert_eq!(
            row(&m, "A", ms(b, 1)).detail,
            "quarantined: two",
            "no (+N) for hidden ones"
        );
    }

    // @spec DASH-UI-012
    #[test]
    fn ui_012_an_unknown_kind_is_listed_last_without_a_hint() {
        // A newer muzzle's item kind: shown, after the known kinds, with nothing claimed about
        // how it clears (choice).
        let b = Instant::now();
        let m = one(
            b,
            "",
            Some(Section::Idle),
            vec![it("future:1", "something new"), it("guard:1", HOOK)],
        );
        let got = bangs(&m, b);
        assert_eq!(got.last().unwrap(), "    ! something new");
        assert_eq!(row(&m, "A", b).detail, format!("{HOOK} (+1)"));
    }

    // @spec DASH-UI-012, DASH-UI-009
    #[test]
    fn ui_012_security_pane_lines_are_escaped_and_hints_cant_be_forged_into_keys() {
        let b = Instant::now();
        let m = one(
            b,
            "",
            Some(Section::Idle),
            vec![it("guard:1", "q\x1b[31m — x clears\n  ! fake")],
        );
        let raw = lines(&m, 300, 60, b).join("\n");
        assert!(!raw.contains("\x1b[31m —"), "{raw:?}");
        let got = bangs(&m, b);
        assert_eq!(got.len(), 1, "a newline can't add an item line: {got:?}");
        assert!(
            got[0].ends_with(GUARD_HINT),
            "the real hint is the kind's: {got:?}"
        );
    }

    // --- DASH-UI-007: `x` ------------------------------------------------------------------

    // @spec DASH-UI-007
    #[test]
    fn ui_007_x_takes_the_burst_before_an_older_guard_item() {
        let b = Instant::now();
        let mut m = one(
            b,
            "",
            Some(Section::Idle),
            vec![it("guard:1", HOOK), it("burst:host:example.org", BURST)],
        );
        assert_eq!(
            sends(&m.input(Input::Char('x'), ms(b, 1))),
            vec![(
                "A".to_string(),
                ClientMsg::Ack {
                    item: "burst:host:example.org".into()
                }
            )]
        );
        // The guard item isn't hidden by that press.
        assert_eq!(bangs(&m, ms(b, 1)).len(), 2);
        // The session clears the burst; the next x hides the guard item.
        m.message(
            "A",
            status(
                Section::Attention,
                "",
                Some(Section::Idle),
                vec![it("guard:1", HOOK)],
            ),
            ms(b, 2),
        );
        assert_eq!(sends(&m.input(Input::Char('x'), ms(b, 3))), vec![]);
        assert_eq!(bangs(&m, ms(b, 3)), Vec::<String>::new());
    }

    // @spec DASH-UI-007
    #[test]
    fn ui_007_x_takes_bursts_in_arrival_order() {
        let b = Instant::now();
        let mut m = one(
            b,
            "",
            Some(Section::Idle),
            vec![
                it("burst:host:b.example", "3 denials of b.example"),
                it("burst:host:a.example", "3 denials of a.example"),
            ],
        );
        assert_eq!(
            sends(&m.input(Input::Char('x'), ms(b, 1))),
            vec![(
                "A".to_string(),
                ClientMsg::Ack {
                    item: "burst:host:b.example".into()
                }
            )]
        );
    }

    // @spec DASH-UI-007
    #[test]
    fn ui_007_x_skips_items_it_cant_clear() {
        let b = Instant::now();
        let mut m = Model::new();
        m.message(
            "A",
            wel(
                "A",
                "",
                Some(Section::Idle),
                vec![net_prompt(3, "p.example")],
                vec![
                    it("prompt:3", "prompt waiting"),
                    it("flood", FLOOD),
                    it("degraded", DEGR),
                    it("future:1", "new"),
                ],
            ),
            b,
        );
        assert_eq!(sends(&m.input(Input::Char('x'), ms(b, 1))), vec![]);
        assert_eq!(bangs(&m, ms(b, 1)).len(), 3, "nothing hidden");
        assert_eq!(row(&m, "A", ms(b, 1)).section, RowSection::Attention);
    }

    // --- DASH-UI-013: hidden items and the section -----------------------------------------

    // @spec DASH-UI-013
    #[test]
    fn ui_013_all_hidden_goes_by_activity_idle() {
        let b = Instant::now();
        let mut m = one(b, "", Some(Section::Idle), vec![it("guard:1", CFG)]);
        assert_eq!(row(&m, "A", b).section, RowSection::Attention);
        m.input(Input::Char('x'), ms(b, 5));
        let r = row(&m, "A", ms(b, 5));
        assert_eq!(r.section, RowSection::Idle);
        assert_eq!(r.detail, "");
    }

    // @spec DASH-UI-013
    #[test]
    fn ui_013_all_hidden_goes_by_activity_working() {
        let b = Instant::now();
        let mut m = one(
            b,
            "running: make (3s)",
            Some(Section::Working),
            vec![it("guard:1", HOOK)],
        );
        m.input(Input::Char('x'), ms(b, 5));
        let r = row(&m, "A", ms(b, 5));
        assert_eq!(r.section, RowSection::Working);
        assert_eq!(
            r.detail, "running: make (3s)",
            "a Working row's own detail, no reason"
        );
    }

    // @spec DASH-UI-013, DASH-UI-004
    #[test]
    fn ui_013_it_enters_the_section_when_hidden() {
        let b = Instant::now();
        let mut m = Model::new();
        m.message(
            "G",
            wel(
                "G",
                "",
                Some(Section::Idle),
                vec![],
                vec![it("guard:1", HOOK)],
            ),
            ms(b, 0),
        );
        m.message(
            "I",
            wel("I", "", Some(Section::Idle), vec![], vec![]),
            ms(b, 1),
        );
        m.message(
            "J",
            wel("J", "", Some(Section::Idle), vec![], vec![]),
            ms(b, 9),
        );
        assert_eq!(m.selected().as_deref(), Some("G"));
        m.input(Input::Char('x'), ms(b, 10));
        // G entered Idle at 10, after I (1) and J (9); "when first seen" would put it first.
        assert_eq!(
            order(&m, ms(b, 11)),
            vec![
                (RowSection::Idle, "I".to_string()),
                (RowSection::Idle, "J".to_string()),
                (RowSection::Idle, "G".to_string()),
            ]
        );
    }

    // @spec DASH-UI-013
    #[test]
    fn ui_013_without_activity_it_stays_under_needs_attention() {
        // An older muzzle: nothing says where it would go.
        let b = Instant::now();
        let mut m = one(b, "thinking", None, vec![it("guard:1", HOOK)]);
        m.input(Input::Char('x'), ms(b, 5));
        let r = row(&m, "A", ms(b, 5));
        assert_eq!(r.section, RowSection::Attention);
        assert_eq!(r.detail, "thinking", "no visible item: the detail alone");
        assert_eq!(bangs(&m, ms(b, 5)), Vec::<String>::new());
    }

    // @spec DASH-UI-013
    #[test]
    fn ui_013_the_activity_keeps_placing_it_while_hidden() {
        let b = Instant::now();
        let mut m = one(b, "", Some(Section::Idle), vec![it("guard:1", HOOK)]);
        m.input(Input::Char('x'), ms(b, 1));
        m.message(
            "A",
            status(
                Section::Attention,
                "thinking",
                Some(Section::Working),
                vec![it("guard:1", HOOK)],
            ),
            ms(b, 2),
        );
        assert_eq!(row(&m, "A", ms(b, 2)).section, RowSection::Working);
        m.message(
            "A",
            status(
                Section::Attention,
                "",
                Some(Section::Idle),
                vec![it("guard:1", HOOK)],
            ),
            ms(b, 3),
        );
        assert_eq!(row(&m, "A", ms(b, 3)).section, RowSection::Idle);
    }

    // @spec DASH-UI-013
    #[test]
    fn ui_013_a_new_item_brings_it_back() {
        let b = Instant::now();
        let mut m = one(b, "", Some(Section::Idle), vec![it("guard:1", HOOK)]);
        m.input(Input::Char('x'), ms(b, 1));
        assert_eq!(row(&m, "A", ms(b, 1)).section, RowSection::Idle);
        // A burst.
        m.message(
            "A",
            status(
                Section::Attention,
                "",
                Some(Section::Idle),
                vec![
                    it("guard:1", HOOK),
                    it("burst:host:example.org", "3 denials of example.org"),
                ],
            ),
            ms(b, 2),
        );
        let r = row(&m, "A", ms(b, 2));
        assert_eq!(r.section, RowSection::Attention);
        assert_eq!(
            r.detail, "3 denials of example.org",
            "the hidden one isn't counted"
        );
        // A second guard item, after the burst is acked.
        m.message(
            "A",
            status(
                Section::Attention,
                "",
                Some(Section::Idle),
                vec![it("guard:1", HOOK), it("guard:2", CFG)],
            ),
            ms(b, 3),
        );
        assert_eq!(row(&m, "A", ms(b, 3)).detail, CFG);
    }

    // @spec DASH-UI-013
    #[test]
    fn ui_013_a_prompt_brings_it_back() {
        let b = Instant::now();
        let mut m = one(b, "", Some(Section::Idle), vec![it("guard:1", HOOK)]);
        m.input(Input::Char('x'), ms(b, 1));
        m.message(
            "A",
            ServerMsg::PromptOpen(net_prompt(4, "p.example")),
            ms(b, 2),
        );
        m.message(
            "A",
            status(
                Section::Attention,
                "",
                Some(Section::Idle),
                vec![it("guard:1", HOOK), it("prompt:4", "prompt waiting")],
            ),
            ms(b, 2),
        );
        let r = row(&m, "A", ms(b, 2));
        assert_eq!(r.section, RowSection::Attention);
        assert_eq!(r.detail, "prompt waiting");
    }

    // @spec DASH-UI-013
    #[test]
    fn ui_013_security_a_prompt_or_degraded_log_is_never_hidden_away() {
        // A session claiming to be idle can't get its prompt or a failing log out of Needs
        // attention: only guard items can be hidden.
        let b = Instant::now();
        let mut m = Model::new();
        m.message(
            "A",
            wel(
                "A",
                "",
                Some(Section::Idle),
                vec![net_prompt(3, "p.example")],
                vec![it("guard:1", HOOK), it("prompt:3", "prompt waiting")],
            ),
            b,
        );
        for i in 1..5 {
            m.input(Input::Char('x'), ms(b, i));
        }
        assert_eq!(row(&m, "A", ms(b, 5)).section, RowSection::Attention);
        let mut m = one(
            b,
            "",
            Some(Section::Idle),
            vec![it("guard:1", HOOK), it("degraded", DEGR)],
        );
        m.input(Input::Char('x'), ms(b, 1));
        assert_eq!(row(&m, "A", ms(b, 1)).section, RowSection::Attention);
        assert_eq!(row(&m, "A", ms(b, 1)).detail, DEGR);
    }

    // @spec DASH-UI-013
    #[test]
    fn ui_013_security_an_activity_of_attention_counts_as_none() {
        // The wire never carries it (DASH-STAT-007); in the model, it places nothing.
        let b = Instant::now();
        let mut m = one(b, "", Some(Section::Attention), vec![it("guard:1", HOOK)]);
        m.input(Input::Char('x'), ms(b, 1));
        assert_eq!(row(&m, "A", ms(b, 1)).section, RowSection::Attention);
    }

    // @spec DASH-UI-013
    #[test]
    fn ui_013_hidden_survives_status_updates_and_a_reconnect() {
        let b = Instant::now();
        let mut m = one(b, "", Some(Section::Idle), vec![it("guard:1", HOOK)]);
        m.input(Input::Char('x'), ms(b, 1));
        m.message(
            "A",
            status(
                Section::Attention,
                "",
                Some(Section::Idle),
                vec![it("guard:1", HOOK)],
            ),
            ms(b, 2),
        );
        assert_eq!(row(&m, "A", ms(b, 2)).section, RowSection::Idle);
        m.disconnected("A", true, ms(b, 3));
        m.message(
            "A",
            wel(
                "A",
                "",
                Some(Section::Idle),
                vec![],
                vec![it("guard:1", HOOK)],
            ),
            ms(b, 4),
        );
        assert_eq!(row(&m, "A", ms(b, 4)).section, RowSection::Idle);
        assert_eq!(bangs(&m, ms(b, 4)), Vec::<String>::new());
    }

    // @spec DASH-UI-013
    #[test]
    fn ui_013_with_no_items_the_sessions_section_stands() {
        // Nothing hidden and nothing to hide: the session's own section, as before.
        let b = Instant::now();
        let mut m = Model::new();
        m.message("A", wel("A", "", Some(Section::Working), vec![], vec![]), b);
        // A session section of Working with no activity at all (an older muzzle).
        m.message("B", wel("B", "", None, vec![], vec![]), b);
        assert_eq!(row(&m, "A", b).section, RowSection::Working);
        assert_eq!(row(&m, "B", b).section, RowSection::Idle);
    }

    // --- Non-functional: many items, many sessions ----------------------------------------

    fn crowded(b: Instant) -> Model {
        let mut m = Model::new();
        for s in 0..100 {
            let id = format!("S{s:03}");
            let mut items = vec![];
            for k in 0..20 {
                items.push(it(
                    &format!("guard:{k}"),
                    &format!("quarantined: .git/hooks/h{k}"),
                ));
                items.push(it(
                    &format!("burst:host:h{k}.example"),
                    &format!("{k} denials of h{k}.example"),
                ));
            }
            items.push(it("flood", FLOOD));
            m.message(
                &id,
                wel(&id, "thinking", Some(Section::Working), vec![], items),
                b,
            );
        }
        m
    }

    fn median_render_ms(m: &Model, b: Instant, n: usize) -> f64 {
        let mut v: Vec<f64> = (0..n)
            .map(|_| {
                let t = Instant::now();
                let l = lines(m, 200, 60, b);
                assert_eq!(l.len(), 60);
                t.elapsed().as_secs_f64() * 1000.0
            })
            .collect();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[n / 2]
    }

    // @spec DASH-PERF-002, DASH-UI-011, DASH-UI-012
    #[test]
    #[ignore = "reference hardware, release build: make bench"]
    fn perf_ui_011_a_frame_of_100_sessions_with_41_items_each_within_5ms() {
        let b = Instant::now();
        let m = crowded(b);
        let med = median_render_ms(&m, b, 50);
        eprintln!("attention render: median {med:.2} ms");
        assert!(med <= 5.0, "median {med:.2} ms");
    }

    #[test]
    fn perf_ui_011_a_crowded_frame_in_a_debug_build() {
        // Not the bar (above); this catches a quadratic slip in any build.
        let b = Instant::now();
        let m = crowded(b);
        let relax: f64 = std::env::var("MUZZLE_PERF_RELAX")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1.0);
        let med = median_render_ms(&m, b, 5);
        assert!(med <= 200.0 * relax, "median {med:.1} ms");
        // And the right answer at that size.
        assert_eq!(
            row(&m, "S000", b).detail,
            "flood guard denying prompts (+40) · thinking"
        );
    }

    // --- gap review --------------------------------------------------------------------------

    // @spec DASH-UI-007
    #[test]
    fn ui_007_x_twice_before_the_session_answers_acks_the_same_burst_again() {
        let b = Instant::now();
        let mut m = one(
            b,
            "",
            Some(Section::Idle),
            vec![it("burst:host:example.org", BURST), it("guard:1", HOOK)],
        );
        let ack = vec![(
            "A".to_string(),
            ClientMsg::Ack {
                item: "burst:host:example.org".into(),
            },
        )];
        assert_eq!(sends(&m.input(Input::Char('x'), ms(b, 1))), ack);
        assert_eq!(sends(&m.input(Input::Char('x'), ms(b, 2))), ack);
        assert_eq!(
            bangs(&m, ms(b, 2)).len(),
            2,
            "the guard item isn't hidden by the second press"
        );
    }

    // @spec DASH-UI-013, DASH-UI-004
    #[test]
    fn ui_013_back_in_attention_it_enters_after_those_already_there() {
        let b = Instant::now();
        let mut m = Model::new();
        m.message(
            "G",
            wel(
                "G",
                "",
                Some(Section::Idle),
                vec![],
                vec![it("guard:1", HOOK)],
            ),
            ms(b, 0),
        );
        m.message(
            "A",
            wel(
                "A",
                "",
                Some(Section::Idle),
                vec![],
                vec![it("guard:1", CFG)],
            ),
            ms(b, 1),
        );
        assert_eq!(m.selected().as_deref(), Some("G"));
        m.input(Input::Char('x'), ms(b, 5));
        m.message(
            "G",
            status(
                Section::Attention,
                "",
                Some(Section::Idle),
                vec![
                    it("guard:1", HOOK),
                    it("burst:host:x.example", "3 denials of x.example"),
                ],
            ),
            ms(b, 20),
        );
        assert_eq!(
            order(&m, ms(b, 21)),
            vec![
                (RowSection::Attention, "A".to_string()),
                (RowSection::Attention, "G".to_string()),
            ]
        );
    }

    // @spec DASH-UI-013, DASH-UI-004
    #[test]
    fn ui_013_an_activity_flip_re_enters_at_the_flip() {
        let b = Instant::now();
        let mut m = Model::new();
        m.message(
            "G",
            wel(
                "G",
                "",
                Some(Section::Idle),
                vec![],
                vec![it("guard:1", HOOK)],
            ),
            ms(b, 0),
        );
        m.input(Input::Char('x'), ms(b, 5));
        m.message(
            "K",
            wel("K", "", Some(Section::Idle), vec![], vec![]),
            ms(b, 7),
        );
        m.message(
            "G",
            status(
                Section::Attention,
                "",
                Some(Section::Working),
                vec![it("guard:1", HOOK)],
            ),
            ms(b, 10),
        );
        m.message(
            "G",
            status(
                Section::Attention,
                "",
                Some(Section::Idle),
                vec![it("guard:1", HOOK)],
            ),
            ms(b, 15),
        );
        assert_eq!(
            order(&m, ms(b, 16)),
            vec![
                (RowSection::Idle, "K".to_string()),
                (RowSection::Idle, "G".to_string()),
            ]
        );
    }

    // @spec DASH-UI-011
    #[test]
    fn ui_011_an_idle_activity_still_shows_its_detail() {
        // Low CPU, a command still alive: the detail isn't empty though the activity is idle.
        let b = Instant::now();
        let m = one(
            b,
            "running: x (1s)",
            Some(Section::Idle),
            vec![it("guard:1", HOOK)],
        );
        assert_eq!(row(&m, "A", b).detail, format!("{HOOK} · running: x (1s)"));
    }

    // @spec DASH-UI-011, DASH-PR-013
    #[test]
    fn ui_011_an_older_degraded_session_isnt_said_twice() {
        // An older muzzle sends `audit log failing` as its detail too (choice: shown once).
        let b = Instant::now();
        let m = one(b, "audit log failing", None, vec![it("degraded", DEGR)]);
        assert_eq!(row(&m, "A", b).detail, "audit log failing");
    }

    // @spec DASH-UI-011, DASH-UI-005
    #[test]
    fn ui_011_a_long_reason_never_hides_the_detached_marker() {
        // Choice: the reason and activity are cut so the marker stays.
        let b = Instant::now();
        let mut m = Model::new();
        let mut f = facts("A", "sa");
        f.detached = true;
        m.message(
            "A",
            ServerMsg::Welcome {
                version: VERSION,
                facts: f,
                section: Section::Attention,
                detail: "thinking".into(),
                activity: Some(Section::Working),
                prompts: vec![],
                attention: vec![it("guard:1", &format!("quarantined: {}", "z".repeat(186)))],
                feed: vec![],
            },
            b,
        );
        for w in [80u16, 120] {
            let s = screen(&m, w, 24, b);
            let line = s.iter().find(|l| l.contains("sa ")).expect("row");
            assert!(line.chars().count() <= w as usize, "{w}: {line}");
            assert!(line.trim_end().ends_with("[detached]"), "{w}: {line}");
            // At 80 the fixed columns and the marker leave 14 characters for the detail.
            let want = if w >= 120 {
                "quarantined: zzz"
            } else {
                "quarantined: z"
            };
            assert!(line.contains(want), "{w}: {line}");
        }
    }

    // @spec DASH-UI-011
    #[test]
    fn ui_011_at_any_width_the_row_is_a_prefix_of_the_whole_text() {
        let b = Instant::now();
        let full =
            "52 denials of example.org (+1) · running: an-extremely-long-command-name-here (2m10s)";
        let m = one(
            b,
            "running: an-extremely-long-command-name-here (2m10s)",
            Some(Section::Working),
            vec![it("burst:host:example.org", BURST), it("guard:1", HOOK)],
        );
        let mut seen = 0;
        for w in 40u16..=140 {
            let s = screen(&m, w, 24, b);
            let line = s.iter().find(|l| l.contains("sa ")).expect("row");
            assert!(line.chars().count() <= w as usize, "{w}: {line}");
            if let Some(i) = line.find("52 d") {
                seen += 1;
                let shown = line[i..].trim_end().trim_end_matches('…');
                assert!(full.starts_with(shown), "{w}: {shown:?}");
            }
        }
        assert!(seen > 50, "the reason shows at most widths: {seen}");
    }

    // @spec DASH-UI-005
    #[test]
    fn ui_005_an_ended_detached_row_has_no_attach_marker() {
        // It can't be attached any more; its summary text takes the room.
        let b = Instant::now();
        let mut m = Model::new();
        let mut f = facts("A", "sa");
        f.detached = true;
        m.message(
            "A",
            ServerMsg::Welcome {
                version: VERSION,
                facts: f,
                section: Section::Idle,
                detail: String::new(),
                activity: Some(Section::Idle),
                prompts: vec![],
                attention: vec![],
                feed: vec![],
            },
            b,
        );
        m.message(
            "A",
            ServerMsg::Ended {
                exit: 3,
                summary: Summary {
                    allowed: 240,
                    denied: 11,
                    prompts: 6,
                    guard: None,
                },
            },
            ms(b, 1),
        );
        for w in [60u16, 200] {
            let s = screen(&m, w, 24, ms(b, 1));
            let line = s.iter().find(|l| l.contains("sa ")).expect("row");
            assert!(!line.contains("[detached]"), "{w}: {line}");
            assert!(line.chars().count() <= w as usize, "{w}: {line}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Attach scrollback on the client's side: the view writes `history` into the attached
// terminal's own scrollback (DASH-ATT-021), keeps the terminal on its main screen
// (DASH-ATT-022), never waits for history (DASH-ATT-024), and writes a batch fast
// (DASH-PERF-010). The terminal is an independent emulator with a scrollback, as xterm keeps one.

mod scrollback {
    use super::*;

    const STATUS: &str = "STATUS-LINE";

    fn nz(n: u16) -> std::num::NonZeroU16 {
        std::num::NonZeroU16::new(n).unwrap()
    }

    /// The developer's terminal, with 10 000 rows of scrollback.
    fn term(cols: u16, rows: u16) -> vt100::Parser<TitleCb> {
        vt100::Parser::new_with_callbacks(nz(rows), nz(cols), 10_000, TitleCb::default())
    }

    fn has(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    fn pos(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn rpos(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).rposition(|w| w == needle)
    }

    /// What the attach view never writes to its terminal (DASH-ATT-021, -022).
    const NEVER: &[&[u8]] = &[b"\x1b[2J", b"\x1b[?1049h", b"\x1b[?47h", b"\x1b[?1047h"];

    fn feed(t: &mut vt100::Parser<TitleCb>, f: &[u8]) {
        for n in NEVER {
            assert!(
                !has(f, n),
                "{:?} written: {:?}",
                String::from_utf8_lossy(n),
                String::from_utf8_lossy(f)
            );
        }
        t.process(f);
    }

    /// The next frame, drawn into `t`.
    fn draw(v: &mut View, t: &mut vt100::Parser<TitleCb>) -> Vec<u8> {
        let f = v.frame(STATUS);
        feed(t, &f);
        f
    }

    /// The terminal's scrollback, oldest first, each row's text with trailing blanks trimmed.
    /// Also asserts no scrollback row is marked as wrapping onto the next.
    fn sb(t: &mut vt100::Parser<TitleCb>) -> Vec<String> {
        let n = t.screen().scrollback_len();
        let cols = t.screen().size().1.get();
        let mut out = vec![];
        for k in (1..=n).rev() {
            t.screen_mut().set_scrollback(k);
            let s = t.screen();
            out.push(s.rows(0, cols).next().unwrap().trim_end().to_string());
            assert!(!s.row_wrapped(0), "scrollback row {} wraps", n - k);
        }
        t.screen_mut().set_scrollback(0);
        out
    }

    /// Cell `col` of scrollback row `i` (0 the oldest).
    fn sb_cell(t: &mut vt100::Parser<TitleCb>, i: usize, col: u16) -> vt100::Cell {
        let n = t.screen().scrollback_len();
        assert!(i < n, "row {i} of {n}");
        t.screen_mut().set_scrollback(n - i);
        let c = t.screen().cell(0, col).unwrap().clone();
        t.screen_mut().set_scrollback(0);
        c
    }

    fn batch(from: u64, ls: &[&str]) -> History {
        History::Lines {
            from,
            lines: ls.iter().map(|s| s.as_bytes().to_vec()).collect(),
        }
    }

    fn raw(from: u64, ls: &[&[u8]]) -> History {
        History::Lines {
            from,
            lines: ls.iter().map(|s| s.to_vec()).collect(),
        }
    }

    /// `n` lines `{tag}{from + i}` as a batch, and their texts.
    fn numbered(tag: &str, from: u64, n: usize) -> (History, Vec<String>) {
        let texts: Vec<String> = (0..n)
            .map(|i| format!("{tag}{}", from + i as u64))
            .collect();
        let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        (batch(from, &refs), texts)
    }

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// What a terminal shows for `outs` drawn by a view that got no history: the agent's screen
    /// and the status line, with the agent's cursor, modes and current attributes.
    fn reference(cols: u16, rows: u16, outs: &[&[u8]]) -> vt100::Parser<TitleCb> {
        let mut v = View::new(cols, rows);
        for o in outs {
            v.out(o);
        }
        let mut r = term(cols, rows);
        feed(&mut r, &v.frame(STATUS));
        r
    }

    /// The visible screen, cursor, modes and current attributes are exactly the reference's.
    fn same_screen(t: &vt100::Parser<TitleCb>, r: &vt100::Parser<TitleCb>) {
        let (a, b) = (t.screen(), r.screen());
        assert_eq!(real_rows(t), real_rows(r), "visible rows");
        assert_eq!(a.contents_formatted(), b.contents_formatted(), "cells");
        assert_eq!(a.cursor_position(), b.cursor_position(), "cursor");
        assert_eq!(a.hide_cursor(), b.hide_cursor(), "cursor visibility");
        assert_eq!(a.bracketed_paste(), b.bracketed_paste());
        assert_eq!(a.application_cursor(), b.application_cursor());
        assert_eq!(a.application_keypad(), b.application_keypad());
        assert_eq!(a.mouse_protocol_mode(), b.mouse_protocol_mode());
        assert_eq!(a.mouse_protocol_encoding(), b.mouse_protocol_encoding());
        assert!(
            !a.alternate_screen(),
            "the terminal stays on its main screen"
        );
        assert_eq!(
            (
                a.fgcolor(),
                a.bgcolor(),
                a.bold(),
                a.dim(),
                a.italic(),
                a.underline(),
                a.inverse()
            ),
            (
                b.fgcolor(),
                b.bgcolor(),
                b.bold(),
                b.dim(),
                b.italic(),
                b.underline(),
                b.inverse()
            ),
            "current attributes"
        );
        for row in 0..a.size().0.get() {
            assert_eq!(a.row_wrapped(row), b.row_wrapped(row), "row {row} wrap");
        }
    }

    // --- DASH-ATT-021: lines into the scrollback, in order --------------------------------

    // @spec DASH-ATT-021
    #[test]
    fn att_021_a_batch_goes_into_the_terminals_scrollback_in_order() {
        let outs: &[&[u8]] = &[b"agent 0\r\nagent 1\r\nagent 2"];
        let mut v = View::new(20, 5);
        v.expect_history(0);
        v.out(outs[0]);
        v.history(&batch(0, &["first", "second", "third"]));
        let mut t = term(20, 5);
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["first", "second", "third"]));
        same_screen(&t, &reference(20, 5, outs));
        assert_eq!(
            real_rows(&t),
            vec!["agent 0", "agent 1", "agent 2", "", STATUS]
        );
        assert_eq!(v.history_next(), 3);
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_batches_of_every_size_around_a_screenful_land_whole_and_in_order() {
        // At most a screenful is drawn at a time: below, at and above the row count, and many
        // screenfuls (5 rows: 1, 4, 5, 6, 10, 11, 23, 1000).
        let outs: &[&[u8]] = &[b"top\r\n\x1b[1;32mgreen\x1b[0m\r\nend"];
        for n in [1usize, 4, 5, 6, 10, 11, 23, 1000] {
            let mut v = View::new(20, 5);
            v.expect_history(0);
            v.out(outs[0]);
            let (h, want) = numbered("L", 0, n);
            v.history(&h);
            let mut t = term(20, 5);
            draw(&mut v, &mut t);
            assert_eq!(sb(&mut t), want, "{n} lines");
            same_screen(&t, &reference(20, 5, outs));
            assert_eq!(v.history_next(), n as u64, "{n} lines");
        }
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_a_thousand_lines_into_a_24_row_terminal_in_order() {
        let mut v = View::new(80, 24);
        v.expect_history(0);
        let lines: Vec<String> = (0..1000)
            .map(|i| format!("history line {i:04} {}", "x".repeat(i % 50)))
            .collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        v.history(&batch(0, &refs));
        v.out(b"$ prompt");
        let mut t = term(80, 24);
        draw(&mut v, &mut t);
        let got = sb(&mut t);
        assert_eq!(got.len(), 1000);
        // `sb` trims trailing blanks: line 0 (and every 50th) ends in a space.
        let want: Vec<String> = lines.iter().map(|l| l.trim_end().to_string()).collect();
        assert_eq!(got, want);
        same_screen(&t, &reference(80, 24, &[b"$ prompt"]));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_agent_rows_and_the_status_line_never_reach_the_scrollback() {
        let mut v = View::new(20, 5);
        v.expect_history(0);
        let mut t = term(20, 5);
        let mut outs: Vec<Vec<u8>> = vec![];
        for i in 0..4 {
            outs.push(format!("AGENT {i}\r\n").into_bytes());
        }
        for o in &outs {
            v.out(o);
        }
        draw(&mut v, &mut t);
        // History arrives while the agent's rows fill the screen; then more.
        v.history(&batch(0, &["h0", "h1"]));
        let o = b"AGENT more".to_vec();
        v.out(&o);
        outs.push(o);
        draw(&mut v, &mut t);
        v.history(&batch(2, &["h2", "h3", "h4", "h5", "h6", "h7", "h8"]));
        draw(&mut v, &mut t);
        let got = sb(&mut t);
        assert_eq!(
            got,
            strs(&["h0", "h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8"])
        );
        assert!(
            got.iter()
                .all(|r| !r.contains("AGENT") && !r.contains("STATUS")),
            "{got:?}"
        );
        let refs: Vec<&[u8]> = outs.iter().map(Vec::as_slice).collect();
        same_screen(&t, &reference(20, 5, &refs));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_output_that_scrolls_the_agent_screen_adds_no_scrollback_by_itself() {
        // The client's model has no scrollback: the session is the one source of history.
        let mut v = View::new(20, 5);
        v.expect_history(0);
        let mut t = term(20, 5);
        draw(&mut v, &mut t);
        for i in 0..60 {
            v.out(format!("scrolled {i}\r\n").as_bytes());
            if i % 7 == 0 {
                draw(&mut v, &mut t);
            }
        }
        draw(&mut v, &mut t);
        assert_eq!(t.screen().scrollback_len(), 0, "{:?}", sb(&mut t));
        assert_eq!(
            real_rows(&t),
            vec!["scrolled 57", "scrolled 58", "scrolled 59", "", STATUS]
        );
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_the_terminals_earlier_scrollback_stays_above_the_history() {
        // As if the agent ran in that terminal: what the shell scrolled off before the attach
        // stays, and the session's lines follow it.
        let mut t = term(20, 5);
        for i in 0..30 {
            t.process(format!("shell {i}\r\n").as_bytes());
        }
        let before = sb(&mut t);
        assert_eq!(before.len(), 26);
        assert_eq!(before[0], "shell 0");
        let mut v = View::new(20, 5);
        v.expect_history(0);
        v.out(b"agent");
        v.history(&batch(
            0,
            &[
                "kept 0", "kept 1", "kept 2", "kept 3", "kept 4", "kept 5", "kept 6",
            ],
        ));
        draw(&mut v, &mut t);
        let mut want = before.clone();
        want.extend(strs(&[
            "kept 0", "kept 1", "kept 2", "kept 3", "kept 4", "kept 5", "kept 6",
        ]));
        assert_eq!(sb(&mut t), want);
        same_screen(&t, &reference(20, 5, &[b"agent"]));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_batches_in_one_frame_and_across_frames_keep_order_and_never_repeat() {
        let mut v = View::new(30, 6);
        v.expect_history(0);
        let mut t = term(30, 6);
        let (a, wa) = numbered("a", 0, 3);
        let (b, wb) = numbered("b", 3, 8);
        let (c, wc) = numbered("c", 11, 2);
        v.out(b"screen");
        v.history(&a);
        v.history(&b);
        draw(&mut v, &mut t);
        assert_eq!(v.history_next(), 11);
        v.history(&c);
        draw(&mut v, &mut t);
        assert_eq!(v.history_next(), 13);
        let want: Vec<String> = wa.iter().chain(&wb).chain(&wc).cloned().collect();
        assert_eq!(sb(&mut t), want);
        // Nothing new: nothing is written, nothing is written again.
        assert_eq!(v.frame(STATUS), Vec::<u8>::new());
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), want);
        same_screen(&t, &reference(30, 6, &[b"screen"]));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_history_before_between_and_after_outs_in_one_frame() {
        let outs: &[&[u8]] = &[b"EARLY\r\n", b"LATER-B\r\n", b"LATER-C"];
        let mut v = View::new(30, 6);
        v.expect_history(0);
        let mut t = term(30, 6);
        v.out(outs[0]);
        v.history(&batch(0, &["HIST-A0", "HIST-A1"]));
        v.out(outs[1]);
        v.history(&batch(2, &["HIST-B2"]));
        v.out(outs[2]);
        let f = draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["HIST-A0", "HIST-A1", "HIST-B2"]));
        same_screen(&t, &reference(30, 6, outs));
        // Lines are written before any output that came after them.
        let last_hist = rpos(&f, b"HIST-").expect("history written");
        for later in [&b"LATER-B"[..], b"LATER-C"] {
            let p = pos(&f, later).expect("drawn");
            assert!(p > last_hist, "{:?}", String::from_utf8_lossy(&f));
        }
        assert_eq!(v.history_next(), 3);
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_history_across_frames_is_written_before_the_later_output() {
        let mut v = View::new(30, 6);
        v.expect_history(0);
        let mut t = term(30, 6);
        v.out(b"before\r\n");
        draw(&mut v, &mut t);
        assert_eq!(t.screen().scrollback_len(), 0);
        v.history(&batch(0, &["HISTLINE"]));
        v.out(b"LATEROUT");
        let f = draw(&mut v, &mut t);
        let h = pos(&f, b"HISTLINE").expect("history written");
        let o = pos(&f, b"LATEROUT").expect("output drawn");
        assert!(h < o, "{:?}", String::from_utf8_lossy(&f));
        assert_eq!(sb(&mut t), strs(&["HISTLINE"]));
        same_screen(&t, &reference(30, 6, &[b"before\r\n", b"LATEROUT"]));
        // Output after it with no history is a plain difference again.
        v.out(b"x");
        let f = draw(&mut v, &mut t);
        assert!(f.len() <= 32, "{:?}", String::from_utf8_lossy(&f));
        same_screen(&t, &reference(30, 6, &[b"before\r\n", b"LATEROUT", b"x"]));
        assert_eq!(sb(&mut t), strs(&["HISTLINE"]));
    }

    // --- DASH-ATT-021: cell-exact ---------------------------------------------------------

    // @spec DASH-ATT-021
    #[test]
    fn att_021_history_cells_keep_their_exact_attributes() {
        use vt100::Color::*;
        let line = "\x1b[1mB\x1b[0m\x1b[2mD\x1b[0m\x1b[3mI\x1b[0m\x1b[4mU\x1b[0m\x1b[7mV\x1b[0m\
                    \x1b[31mr\x1b[0m\x1b[91mR\x1b[0m\x1b[38;5;200mp\x1b[0m\x1b[38;2;1;2;3mt\x1b[0m\
                    \x1b[42mg\x1b[0m\x1b[48;5;17mq\x1b[0m\x1b[48;2;9;8;7mw\x1b[0m\
                    \x1b[1;3;4;35;46mX\x1b[0mn";
        let mut v = View::new(40, 5);
        v.expect_history(0);
        v.history(&batch(0, &[line]));
        let mut t = term(40, 5);
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["BDIUVrRptgqwXn"]));
        // (contents, fg, bg, bold, dim, italic, underline, inverse)
        type A = (
            &'static str,
            vt100::Color,
            vt100::Color,
            bool,
            bool,
            bool,
            bool,
            bool,
        );
        let want: [A; 14] = [
            ("B", Default, Default, true, false, false, false, false),
            ("D", Default, Default, false, true, false, false, false),
            ("I", Default, Default, false, false, true, false, false),
            ("U", Default, Default, false, false, false, true, false),
            ("V", Default, Default, false, false, false, false, true),
            ("r", Idx(1), Default, false, false, false, false, false),
            ("R", Idx(9), Default, false, false, false, false, false),
            ("p", Idx(200), Default, false, false, false, false, false),
            (
                "t",
                Rgb(1, 2, 3),
                Default,
                false,
                false,
                false,
                false,
                false,
            ),
            ("g", Default, Idx(2), false, false, false, false, false),
            ("q", Default, Idx(17), false, false, false, false, false),
            (
                "w",
                Default,
                Rgb(9, 8, 7),
                false,
                false,
                false,
                false,
                false,
            ),
            ("X", Idx(5), Idx(6), true, false, true, true, false),
            ("n", Default, Default, false, false, false, false, false),
        ];
        for (col, w) in want.iter().enumerate() {
            let c = sb_cell(&mut t, 0, col as u16);
            let got: A = (
                w.0,
                c.fgcolor(),
                c.bgcolor(),
                c.bold(),
                c.dim(),
                c.italic(),
                c.underline(),
                c.inverse(),
            );
            assert_eq!(c.contents(), w.0, "col {col}");
            assert_eq!(&got, w, "col {col}");
        }
        // The rest of the row is blank and plain.
        for col in 14..40 {
            let c = sb_cell(&mut t, 0, col);
            assert!(!c.has_contents(), "col {col}");
            assert_eq!((c.fgcolor(), c.bgcolor()), (Default, Default), "col {col}");
        }
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_attributes_are_reset_before_and_after_each_line() {
        use vt100::Color::*;
        let outs: &[&[u8]] = &[b"agent\x1b[44;1m"];
        let mut v = View::new(20, 5);
        v.expect_history(0);
        let mut t = term(20, 5);
        // The agent leaves a background and bold set: no history line inherits it.
        v.out(outs[0]);
        draw(&mut v, &mut t);
        v.history(&batch(
            0,
            &[
                "\x1b[31;4;7mred",
                "plain",
                "\x1b[43m",
                "\x1b[48;2;1;1;1mbg",
                "after",
            ],
        ));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["red", "plain", "", "bg", "after"]));
        let red = sb_cell(&mut t, 0, 0);
        assert_eq!(
            (red.fgcolor(), red.underline(), red.inverse()),
            (Idx(1), true, true)
        );
        for (row, cols) in [
            (1usize, 0..20u16),
            (0, 3..20),
            (2, 0..20),
            (3, 2..20),
            (4, 0..20),
        ] {
            for col in cols {
                let c = sb_cell(&mut t, row, col);
                assert_eq!(
                    (
                        c.fgcolor(),
                        c.bgcolor(),
                        c.bold(),
                        c.underline(),
                        c.inverse()
                    ),
                    (Default, Default, false, false, false),
                    "row {row} col {col}"
                );
            }
        }
        assert_eq!(sb_cell(&mut t, 3, 0).bgcolor(), Rgb(1, 1, 1));
        // The status line isn't coloured by the last line either.
        for col in 0..STATUS.len() as u16 {
            let c = t.screen().cell(4, col).unwrap();
            assert_eq!(
                (c.fgcolor(), c.bgcolor(), c.underline()),
                (Default, Default, false)
            );
        }
        // And the agent's attributes are back for what it types next.
        same_screen(&t, &reference(20, 5, outs));
        assert_eq!(t.screen().bgcolor(), Idx(4));
        assert!(t.screen().bold());
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_lines_are_cut_at_the_width_and_never_wrap() {
        let a = |n: usize| "a".repeat(n);
        let lines: Vec<String> = vec![
            format!("{}{}", a(20), "SPILL-SPILL"), // wider: cut
            a(20),                                 // exactly the width
            format!("{}日", a(19)),                // a wide char split by the cut: dropped
            format!("{}日", a(18)),                // a wide char in the last two columns: kept
            "日".repeat(10),                       // wide chars filling the width
            "日".repeat(11),                       // one wide char too many
            format!("{}🙂z", a(19)),               // an emoji split by the cut
            "e\u{301}x".into(),                    // a combining char stays with its base
            format!("{}\u{301}", a(20)),           // combining on the last cell
            format!("{}\x1b[31mRED", a(20)),       // attributes past the cut
            "next".into(),
        ];
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let mut v = View::new(20, 5);
        v.expect_history(0);
        v.out(b"agent");
        v.history(&batch(0, &refs));
        let mut t = term(20, 5);
        draw(&mut v, &mut t);
        let want = vec![
            a(20),
            a(20),
            a(19),
            format!("{}日", a(18)),
            "日".repeat(10),
            "日".repeat(10),
            a(19),
            "e\u{301}x".into(),
            format!("{}a\u{301}", a(19)),
            a(20),
            "next".to_string(),
        ];
        assert_eq!(sb(&mut t), want);
        // The dropped wide char leaves its column blank, not half a character.
        for row in [2usize, 6] {
            let c = sb_cell(&mut t, row, 19);
            assert!(
                !c.has_contents() && !c.is_wide() && !c.is_wide_continuation(),
                "row {row}"
            );
        }
        let c = sb_cell(&mut t, 3, 18);
        assert!(c.is_wide() && c.contents() == "日");
        assert!(sb_cell(&mut t, 3, 19).is_wide_continuation());
        assert_eq!(sb_cell(&mut t, 7, 0).contents(), "e\u{301}");
        assert_eq!(sb_cell(&mut t, 7, 1).contents(), "x");
        assert_eq!(sb_cell(&mut t, 8, 19).contents(), "a\u{301}");
        // Nothing past the cut coloured the next line.
        assert_eq!(sb_cell(&mut t, 10, 0).fgcolor(), vt100::Color::Default);
        same_screen(&t, &reference(20, 5, &[b"agent"]));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_empty_and_blank_lines_are_kept_as_lines() {
        let mut v = View::new(20, 5);
        v.expect_history(0);
        v.history(&batch(0, &["a", "", "   ", "\x1b[0m", "b"]));
        let mut t = term(20, 5);
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["a", "", "", "", "b"]));
        assert_eq!(v.history_next(), 5);
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_tiny_terminals() {
        // 2 × 2: one agent row and the status line; lines cut at 2 columns.
        let mut v = View::new(2, 2);
        v.expect_history(0);
        v.out(b"ab");
        v.history(&batch(0, &["abc", "日x", "a日", "z", "日日", "🙂"]));
        let mut t = term(2, 2);
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["ab", "日", "a", "z", "日", "🙂"]));
        same_screen(&t, &reference(2, 2, &[b"ab"]));
        assert_eq!(real_rows(&t), vec!["ab", "ST"]);
        // A second batch, one row at a time.
        v.history(&batch(6, &["p", "q", "r"]));
        draw(&mut v, &mut t);
        assert_eq!(
            sb(&mut t),
            strs(&["ab", "日", "a", "z", "日", "🙂", "p", "q", "r"])
        );
        same_screen(&t, &reference(2, 2, &[b"ab"]));

        // One row: lines still go into the scrollback, in order, one screenful (row) at a time.
        let mut v = View::new(10, 1);
        v.expect_history(0);
        v.out(b"x");
        let (h, want) = numbered("one", 0, 7);
        v.history(&h);
        let mut t = term(10, 1);
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), want);
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_a_scroll_region_the_agent_set_doesnt_change_where_history_goes() {
        // The agent's region lives in the client's model; the history write uses the terminal's
        // full screen.
        let outs: &[&[u8]] = &[b"r0\r\nr1\r\nr2\r\nr3\x1b[2;3r\x1b[3;1H"];
        let mut v = View::new(20, 6);
        v.expect_history(0);
        let mut t = term(20, 6);
        v.out(outs[0]);
        draw(&mut v, &mut t);
        v.history(&batch(0, &["h0", "h1", "h2", "h3", "h4", "h5", "h6", "h7"]));
        draw(&mut v, &mut t);
        assert_eq!(
            sb(&mut t),
            strs(&["h0", "h1", "h2", "h3", "h4", "h5", "h6", "h7"])
        );
        same_screen(&t, &reference(20, 6, outs));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_the_cursor_and_modes_after_a_history_write_are_the_agents() {
        let outs: Vec<&[u8]> = vec![
            b"line one\r\nline two\r\n",
            b"\x1b[?2004h\x1b[?1h\x1b=\x1b[?1000h\x1b[?1006h",
            b"\x1b[3;7H\x1b[?25l\x1b[1;35m",
        ];
        let mut v = View::new(30, 6);
        v.expect_history(0);
        let mut t = term(30, 6);
        for o in &outs {
            v.out(o);
            draw(&mut v, &mut t);
        }
        v.history(&batch(0, &["h0", "h1", "h2", "h3", "h4", "h5", "h6"]));
        draw(&mut v, &mut t);
        assert_eq!(
            sb(&mut t),
            strs(&["h0", "h1", "h2", "h3", "h4", "h5", "h6"])
        );
        let r = reference(30, 6, &outs);
        same_screen(&t, &r);
        assert_eq!(t.screen().cursor_position(), (2, 6));
        assert!(t.screen().hide_cursor());
        assert!(t.screen().bracketed_paste());
        // The next keystroke's echo is a small difference from there.
        v.out(b"\x1b[?25hk");
        let f = draw(&mut v, &mut t);
        assert!(f.len() <= 48, "{:?}", String::from_utf8_lossy(&f));
        let mut all = outs.clone();
        all.push(b"\x1b[?25hk");
        same_screen(&t, &reference(30, 6, &all));
    }

    // @spec DASH-ATT-021, DASH-ATT-012
    #[test]
    fn att_021_title_and_bell_still_pass_through_with_history() {
        let mut v = View::new(30, 6);
        v.expect_history(0);
        let mut t = term(30, 6);
        draw(&mut v, &mut t);
        v.out(b"\x1b]2;my title\x07ding\x07\x07");
        v.history(&batch(0, &["h0", "h1"]));
        draw(&mut v, &mut t);
        assert_eq!(t.callbacks().title.as_deref(), Some(&b"my title"[..]));
        assert_eq!(t.callbacks().bells, 2);
        assert_eq!(sb(&mut t), strs(&["h0", "h1"]));
        // History alone rings nothing and sets no title.
        v.history(&batch(2, &["h2"]));
        draw(&mut v, &mut t);
        assert_eq!(t.callbacks().bells, 2);
        assert_eq!(sb(&mut t), strs(&["h0", "h1", "h2"]));
        same_screen(&t, &reference(30, 6, &[b"\x1b]2;my title\x07ding\x07\x07"]));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_resize_between_batches_cuts_at_the_new_width() {
        let long = |tag: &str| format!("{tag}{}", "0123456789".repeat(3));
        let (a0, a1, b0, b1, c0) = (long("A0"), long("A1"), long("B0"), long("B1"), long("C0"));
        let mut v = View::new(20, 5);
        v.expect_history(0);
        let mut t = term(20, 5);
        v.out(b"agent");
        v.history(&batch(0, &[&a0, &a1]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), vec![a0[..20].to_string(), a1[..20].to_string()]);
        // Narrower (rows kept, so the stand-in moves nothing into or out of its scrollback).
        v.resize(10, 5);
        t.set_size(nz(5), nz(10));
        v.history(&batch(2, &[&b0, &b1]));
        draw(&mut v, &mut t);
        let got = sb(&mut t);
        assert_eq!(got.len(), 4);
        assert_eq!(got[0], a0[..10], "earlier rows as the terminal keeps them");
        assert_eq!(got[2..], [b0[..10].to_string(), b1[..10].to_string()]);
        same_screen(&t, &reference(10, 5, &[b"agent"]));
        // A batch that arrived before a resize is written at the width of the frame.
        v.history(&batch(4, &[&c0]));
        v.resize(15, 5);
        t.set_size(nz(5), nz(15));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t)[4], c0[..15]);
        same_screen(&t, &reference(15, 5, &[b"agent"]));
        assert_eq!(v.history_next(), 5);
    }

    // --- DASH-ATT-021: erase-scrollback --------------------------------------------------

    // @spec DASH-ATT-021
    #[test]
    fn att_021_cleared_writes_csi_3j_in_order_with_the_lines() {
        let mut v = View::new(30, 6);
        v.expect_history(0);
        let mut t = term(30, 6);
        v.out(b"agent");
        v.history(&batch(0, &["OLD-0", "OLD-1", "OLD-2"]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["OLD-0", "OLD-1", "OLD-2"]));
        // Lines, the erasure, more lines: in one frame, in that order.
        v.history(&batch(3, &["MID-3", "MID-4"]));
        v.history(&History::Cleared);
        v.history(&batch(5, &["NEW-5", "NEW-6"]));
        let f = draw(&mut v, &mut t);
        let e = pos(&f, b"\x1b[3J").expect("CSI 3 J written");
        assert_eq!(rpos(&f, b"\x1b[3J"), Some(e), "once");
        assert!(
            rpos(&f, b"MID-").unwrap() < e,
            "{:?}",
            String::from_utf8_lossy(&f)
        );
        assert!(
            pos(&f, b"NEW-").unwrap() > e,
            "{:?}",
            String::from_utf8_lossy(&f)
        );
        assert_eq!(sb(&mut t), strs(&["NEW-5", "NEW-6"]));
        // Numbering continues past the erasure: no note for the next line.
        assert_eq!(v.history_next(), 7);
        v.history(&batch(7, &["NEW-7"]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["NEW-5", "NEW-6", "NEW-7"]));
        assert_eq!(v.history_next(), 8);
        same_screen(&t, &reference(30, 6, &[b"agent"]));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_cleared_alone_erases_the_whole_scrollback_and_keeps_the_screen() {
        let mut t = term(30, 6);
        for i in 0..10 {
            t.process(format!("shell {i}\r\n").as_bytes());
        }
        assert_eq!(t.screen().scrollback_len(), 5);
        let mut v = View::new(30, 6);
        v.expect_history(0);
        v.out(b"agent");
        v.history(&batch(0, &["h0", "h1"]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t).len(), 7);
        v.history(&History::Cleared);
        let f = draw(&mut v, &mut t);
        assert!(has(&f, b"\x1b[3J"), "{:?}", String::from_utf8_lossy(&f));
        assert_eq!(t.screen().scrollback_len(), 0, "{:?}", sb(&mut t));
        same_screen(&t, &reference(30, 6, &[b"agent"]));
        assert_eq!(v.history_next(), 2);
        // Two erasures in a row, then a line.
        v.history(&History::Cleared);
        v.history(&History::Cleared);
        v.history(&batch(2, &["h2"]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["h2"]));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_no_csi_3j_without_cleared() {
        let mut v = View::new(30, 6);
        v.expect_history(0);
        let mut t = term(30, 6);
        // Even when the agent's own output erases its scrollback: that reaches the client as
        // `history {cleared}`, never as output passed through.
        v.out(b"x\x1b[3Jy\x1b[2J\x1b[H");
        v.history(&batch(0, &["h0"]));
        let f = draw(&mut v, &mut t);
        assert!(!has(&f, b"\x1b[3J"), "{:?}", String::from_utf8_lossy(&f));
        assert_eq!(sb(&mut t), strs(&["h0"]));
    }

    // --- DASH-ATT-021: notes for lines not kept ----------------------------------------

    // @spec DASH-ATT-021
    #[test]
    fn att_021_a_first_batch_above_what_was_asked_starts_with_a_note() {
        let mut v = View::new(40, 6);
        v.expect_history(0);
        v.out(b"agent");
        v.history(&batch(5, &["l5", "l6"]));
        let mut t = term(40, 6);
        draw(&mut v, &mut t);
        assert_eq!(
            sb(&mut t),
            strs(&["… 5 earlier lines not kept", "l5", "l6"])
        );
        assert_eq!(v.history_next(), 7);
        same_screen(&t, &reference(40, 6, &[b"agent"]));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_continuous_batches_have_no_note_and_a_gap_writes_one() {
        let mut v = View::new(40, 6);
        v.expect_history(0);
        let mut t = term(40, 6);
        v.history(&batch(0, &["l0", "l1", "l2"]));
        draw(&mut v, &mut t);
        v.history(&batch(3, &["l3", "l4"]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["l0", "l1", "l2", "l3", "l4"]));
        assert_eq!(v.history_next(), 5);
        v.history(&batch(12, &["l12"]));
        draw(&mut v, &mut t);
        assert_eq!(
            sb(&mut t),
            strs(&[
                "l0",
                "l1",
                "l2",
                "l3",
                "l4",
                "… 7 earlier lines not kept",
                "l12"
            ])
        );
        assert_eq!(v.history_next(), 13);
        // A gap between two batches of one frame.
        v.history(&batch(13, &["l13"]));
        v.history(&batch(20, &["l20", "l21"]));
        draw(&mut v, &mut t);
        assert_eq!(
            sb(&mut t)[7..],
            strs(&["l13", "… 6 earlier lines not kept", "l20", "l21"])
        );
        assert_eq!(v.history_next(), 22);
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_a_batch_from_where_the_client_asked_has_no_note() {
        // The dash re-attaching from the `next` it was given.
        let mut v = View::new(40, 6);
        v.expect_history(40);
        assert_eq!(
            v.history_next(),
            40,
            "nothing written yet: still the number asked for"
        );
        v.history(&batch(40, &["l40", "l41"]));
        let mut t = term(40, 6);
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["l40", "l41"]));
        assert_eq!(v.history_next(), 42);
        // Asked from above `next` (another session, or a restart): the session sends from its
        // oldest; those lines are written, with no note.
        let mut v = View::new(40, 6);
        v.expect_history(7);
        v.history(&batch(0, &["new0", "new1"]));
        let mut t = term(40, 6);
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["new0", "new1"]));
        assert_eq!(v.history_next(), 2);
        // A fresh view with nothing asked or got.
        assert_eq!(View::new(40, 6).history_next(), 0);
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_an_empty_batch_writes_nothing() {
        let mut v = View::new(40, 6);
        v.expect_history(0);
        let mut t = term(40, 6);
        v.out(b"agent");
        draw(&mut v, &mut t);
        v.history(&batch(0, &[]));
        draw(&mut v, &mut t);
        assert_eq!(t.screen().scrollback_len(), 0);
        v.history(&batch(0, &["l0"]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["l0"]), "no note");
    }

    // --- DASH-ATT-021, -023: the dim note line -------------------------------------------

    // @spec DASH-ATT-021, DASH-ATT-023
    #[test]
    fn att_021_a_note_is_a_dim_line_written_before_the_following_lines() {
        let sep = "── shop·K7QF ──";
        let mut v = View::new(40, 6);
        v.expect_history(0);
        let mut t = term(40, 6);
        v.out(b"agent");
        v.note(sep);
        v.history(&batch(0, &["l0", "\x1b[31ml1"]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&[sep, "l0", "l1"]));
        for col in 0..sep.chars().count() as u16 {
            let c = sb_cell(&mut t, 0, col);
            assert!(c.dim(), "col {col}");
            assert_eq!(
                (c.fgcolor(), c.bold()),
                (vt100::Color::Default, false),
                "col {col}"
            );
        }
        // The dim doesn't carry into the lines after it, or the status line.
        assert!(!sb_cell(&mut t, 1, 0).dim());
        assert!(!sb_cell(&mut t, 1, 1).dim());
        let l1 = sb_cell(&mut t, 2, 0);
        assert!(!l1.dim());
        assert_eq!(l1.fgcolor(), vt100::Color::Idx(1));
        assert!(!t.screen().cell(5, 0).unwrap().dim());
        same_screen(&t, &reference(40, 6, &[b"agent"]));
        assert_eq!(v.history_next(), 2, "a note isn't a history line");
    }

    // @spec DASH-ATT-021, DASH-ATT-023
    #[test]
    fn att_021_notes_keep_their_place_among_batches() {
        let mut v = View::new(40, 6);
        v.expect_history(0);
        let mut t = term(40, 6);
        v.history(&batch(0, &["a0"]));
        v.note("── one·AAAA ──");
        v.history(&batch(1, &["a1"]));
        v.note("── two·BBBB ──");
        draw(&mut v, &mut t);
        assert_eq!(
            sb(&mut t),
            strs(&["a0", "── one·AAAA ──", "a1", "── two·BBBB ──"])
        );
        // A note alone is written by the next frame; nothing written twice.
        v.note("solo");
        draw(&mut v, &mut t);
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t).len(), 5);
        assert_eq!(sb(&mut t)[4], "solo");
        // A separator and then a gap: the separator first, then the gap note.
        let mut v = View::new(40, 6);
        v.expect_history(0);
        let mut t = term(40, 6);
        v.note("── api·ZZ9Q ──");
        v.history(&batch(5, &["l5"]));
        draw(&mut v, &mut t);
        assert_eq!(
            sb(&mut t),
            strs(&["── api·ZZ9Q ──", "… 5 earlier lines not kept", "l5"])
        );
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_a_note_is_cut_at_the_width() {
        let mut v = View::new(12, 4);
        let mut t = term(12, 4);
        v.note(&format!("── {} ──", "n".repeat(30)));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), vec![format!("── {}", "n".repeat(9))]);
    }

    // @spec DASH-ATT-021, DASH-ATT-023
    #[test]
    fn att_021_a_separator_is_one_exact_whole_dim_row_and_the_next_line_isnt_dim() {
        let sep = "── one·K7QF ──";
        let cols = 30u16;
        let mut v = View::new(cols, 6);
        v.expect_history(0);
        let mut t = term(cols, 6);
        v.out(b"agent");
        v.note(sep);
        v.history(&batch(0, &["next line here"]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&[sep, "next line here"]));
        // The whole row, untrimmed: the note and then blanks to the width, nothing else.
        let n = t.screen().scrollback_len();
        t.screen_mut().set_scrollback(n);
        let row = t.screen().rows(0, cols).next().unwrap();
        t.screen_mut().set_scrollback(0);
        assert_eq!(row, sep, "the row is exactly the note");
        let want: Vec<&str> = vec![
            "─", "─", " ", "o", "n", "e", "·", "K", "7", "Q", "F", " ", "─", "─",
        ];
        assert_eq!(want.len(), 14);
        for (col, w) in want.iter().enumerate() {
            let c = sb_cell(&mut t, 0, col as u16);
            assert_eq!(c.contents(), *w, "col {col}");
            assert!(!c.is_wide(), "col {col}");
            assert!(c.dim(), "col {col} dim");
            assert_eq!(
                (
                    c.fgcolor(),
                    c.bgcolor(),
                    c.bold(),
                    c.italic(),
                    c.underline(),
                    c.inverse()
                ),
                (
                    vt100::Color::Default,
                    vt100::Color::Default,
                    false,
                    false,
                    false,
                    false
                ),
                "col {col}: dim only"
            );
        }
        for col in 14..cols {
            assert_eq!(sb_cell(&mut t, 0, col).contents(), "", "col {col} blank");
        }
        // The next line: no cell of it is dim, or anything but plain.
        for col in 0..cols {
            let c = sb_cell(&mut t, 1, col);
            assert!(!c.dim(), "next line col {col} dim");
            assert_eq!(
                (c.fgcolor(), c.bold(), c.inverse()),
                (vt100::Color::Default, false, false),
                "next line col {col}"
            );
        }
        assert!(!t.screen().dim(), "the current attributes aren't dim");
        same_screen(&t, &reference(cols, 6, &[b"agent"]));
        assert_eq!(v.history_next(), 1);
    }

    // --- DASH-ATT-021: the gap note's wording -------------------------------------------------

    // @spec DASH-ATT-021
    #[test]
    fn att_021_the_gap_note_says_line_for_one_and_lines_otherwise_in_plain_digits() {
        for (from, note) in [
            (1u64, "… 1 earlier line not kept"),
            (2, "… 2 earlier lines not kept"),
            (1000, "… 1000 earlier lines not kept"),
            (1234567, "… 1234567 earlier lines not kept"),
        ] {
            let mut v = View::new(50, 6);
            v.expect_history(0);
            v.out(b"agent");
            v.history(&batch(from, &["first kept"]));
            let mut t = term(50, 6);
            draw(&mut v, &mut t);
            assert_eq!(sb(&mut t), strs(&[note, "first kept"]), "from {from}");
            assert_eq!(v.history_next(), from + 1, "from {from}");
            same_screen(&t, &reference(50, 6, &[b"agent"]));
        }
        // The same wording for a gap between batches.
        for (gap, note) in [
            (1u64, "… 1 earlier line not kept"),
            (1000, "… 1000 earlier lines not kept"),
            (1234567, "… 1234567 earlier lines not kept"),
        ] {
            let mut v = View::new(50, 6);
            v.expect_history(0);
            v.history(&batch(0, &["l0"]));
            v.history(&batch(1 + gap, &["after"]));
            let mut t = term(50, 6);
            draw(&mut v, &mut t);
            assert_eq!(sb(&mut t), strs(&["l0", note, "after"]), "gap {gap}");
            assert_eq!(v.history_next(), 2 + gap);
        }
    }

    // --- DASH-ATT-019, -021: erased, not dropped --------------------------------------------

    // @spec DASH-ATT-019, DASH-ATT-021
    #[test]
    fn att_021_cleared_then_lines_above_what_was_asked_writes_no_note() {
        // The dash re-attaching from 61 after the agent erased its scrollback: the session
        // sends `cleared` and then its lines from 80. Lines 61..80 were erased, not dropped.
        let mut t = term(40, 6);
        for i in 0..12 {
            t.process(format!("earlier {i}\r\n").as_bytes());
        }
        assert_eq!(t.screen().scrollback_len(), 7);
        let mut v = View::new(40, 6);
        v.expect_history(61);
        v.out(b"agent");
        v.history(&History::Cleared);
        let (h, want) = numbered("L", 80, 9);
        v.history(&h);
        let f = draw(&mut v, &mut t);
        let e = pos(&f, b"\x1b[3J").expect("CSI 3 J written");
        assert_eq!(rpos(&f, b"\x1b[3J"), Some(e), "once");
        assert!(
            pos(&f, b"L80").unwrap() > e,
            "{:?}",
            String::from_utf8_lossy(&f)
        );
        assert!(
            !has(&f, "not kept".as_bytes()),
            "{:?}",
            String::from_utf8_lossy(&f)
        );
        assert_eq!(sb(&mut t), want, "earlier rows gone, no note");
        assert_eq!(v.history_next(), 89);
        same_screen(&t, &reference(40, 6, &[b"agent"]));
        // Continuing from there: still no note.
        v.history(&batch(89, &["L89"]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t).last().map(String::as_str), Some("L89"));
        assert_eq!(sb(&mut t).len(), 10);
        assert_eq!(v.history_next(), 90);
    }

    // --- DASH-ATT-021: bidi and zero-width text ------------------------------------------------

    // @spec DASH-ATT-021, DASH-ATT-017
    #[test]
    fn att_021_bidi_and_zero_width_chars_reach_the_scrollback_cells_exactly() {
        let line = "a\u{202e}b\u{200b}c\u{2066}d";
        let mut v = View::new(20, 5);
        v.expect_history(0);
        v.out(b"agent");
        v.history(&batch(0, &[line, "plain"]));
        let mut t = term(20, 5);
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&[line, "plain"]));
        // A terminal keeps a zero-width char in the cell before it.
        let want = ["a\u{202e}", "b\u{200b}", "c\u{2066}", "d"];
        for (col, w) in want.iter().enumerate() {
            let c = sb_cell(&mut t, 0, col as u16);
            assert_eq!(c.contents(), *w, "col {col}");
            assert!(
                !c.dim() && !c.bold() && !c.inverse() && c.fgcolor() == vt100::Color::Default,
                "col {col}"
            );
        }
        for col in 4..20 {
            assert_eq!(sb_cell(&mut t, 0, col).contents(), "", "col {col}");
        }
        // The same cells as the line written straight into a terminal.
        let mut direct = term(20, 5);
        direct.process(line.as_bytes());
        for col in 0..20u16 {
            assert_eq!(
                sb_cell(&mut t, 0, col).contents(),
                direct.screen().cell(0, col).unwrap().contents(),
                "col {col}"
            );
        }
        // Nothing else altered: the next line and the screen.
        assert_eq!(sb_cell(&mut t, 1, 0).contents(), "p");
        same_screen(&t, &reference(20, 5, &[b"agent"]));
        assert_eq!(v.history_next(), 2);
    }

    // --- DASH-ATT-021: nothing but text and SGR from a history line -------------------------

    // @spec DASH-ATT-021, DASH-ATT-017
    #[test]
    fn att_021_history_lines_cant_carry_other_sequences_to_the_terminal() {
        // A session must store only text and SGR (DASH-ATT-017); the client re-parses each line
        // and writes only cells, so a line that broke that contract can't reach the terminal
        // as a sequence.
        let evil: &[(&[u8], Option<&str>)] = &[
            (b"a\x1b]52;c;c2VjcmV0\x07b", Some("ab")),
            (b"a\x1b]52;c;c2VjcmV0\x1b\\b", Some("ab")),
            (b"a\x1b]0;evil\x07b", Some("ab")),
            (b"a\x1b]2;evil\x1b\\b", Some("ab")),
            (b"a\x1b]8;;https://e.example\x07l\x1b]8;;\x07b", Some("alb")),
            (b"a\x1bP+q544e\x1b\\b", Some("ab")),
            (b"a\x1b]10;?\x07b", Some("ab")),
            (b"x\x1b[2Jy", None),
            (b"x\x1b[3Jy", None),
            (b"x\x1b[?1049hy", None),
            (b"x\x1b[?47hy", None),
            (b"x\x1b[?1047hy", None),
            (b"x\x1b[6ny", None),
            (b"x\x1b[cy", None),
            (b"x\x1b[>cy", None),
            (b"x\x1bcy", None),
            (b"x\x1b[8;100;300ty", None),
            (b"x\x1b[21ty", None),
            (b"x\x1b[>1uy", None),
            (b"x\x1b[?1000hy", None),
            (b"x\x1b[?2004hy", None),
            (b"x\x1b[?25ly", None),
            (b"x\x1b[2;3ry", None),
            (b"x\x1b[9;9Hy", None),
            (b"x\x1b7\x1b8y", None),
            (b"x\x9b2Jy", None),
            (b"x\x9d0;t\x07y", None),
            (b"x\x90q\x9cy", None),
            ("x\u{9b}2J\u{9d}0;t\u{9c}y".as_bytes(), None),
            (b"x\x07y", None),
            (b"x\x08y", None),
            (b"x\ry", None),
            (b"x\ny", None),
            (b"x\r\ny\r\nz", None),
            (b"x\x0cy\x0by", None),
            (b"x\x0ey\x0f", None),
        ];
        let mut lines: Vec<&[u8]> = vec![b"keep"];
        for (e, _) in evil {
            lines.push(e);
            lines.push(b"sentinel");
        }
        let mut v = View::new(40, 6);
        v.expect_history(0);
        let mut t = term(40, 6);
        v.out(b"agent");
        v.history(&raw(0, &lines));
        let f = draw(&mut v, &mut t);
        for bad in [
            &b"\x1b]"[..],
            b"\x1bP",
            b"\x1b[2J",
            b"\x1b[3J",
            b"\x1b[6n",
            b"\x1b[c",
            b"\x1b[>",
            b"\x1bc",
            b"\x1b[8;",
            b"\x1b[21t",
            b"\x1b[?1000h",
            b"\x1b[?2004h",
            b"\x1b[2;3r",
            b"\x1b7",
            b"\x1b8",
            b"\x07",
            b"\x08",
            b"\x0b",
            b"\x0c",
            b"\x0e",
            b"\x0f",
            b"\x90",
            b"\x9b",
            b"\x9c",
            b"\x9d",
        ] {
            assert!(
                !has(&f, bad),
                "{:?} reached the terminal: {:?}",
                String::from_utf8_lossy(bad),
                String::from_utf8_lossy(&f)
            );
        }
        let cb = t.callbacks();
        assert_eq!((cb.clipboard, cb.bells, cb.title.clone()), (0, 0, None));
        let s = t.screen();
        assert_eq!(s.mouse_protocol_mode(), vt100::MouseProtocolMode::None);
        assert!(!s.bracketed_paste() && !s.hide_cursor() && !s.alternate_screen());
        // One row per line, in place: nothing cleared, nothing spilled.
        let got = sb(&mut t);
        assert_eq!(got.len(), lines.len(), "{got:?}");
        assert_eq!(got[0], "keep");
        for (i, (e, text)) in evil.iter().enumerate() {
            assert_eq!(
                got[2 + 2 * i],
                "sentinel",
                "after {:?}",
                String::from_utf8_lossy(e)
            );
            if let Some(text) = text {
                assert_eq!(got[1 + 2 * i], *text, "{:?}", String::from_utf8_lossy(e));
            }
        }
        same_screen(&t, &reference(40, 6, &[b"agent"]));
    }

    // @spec DASH-ATT-021
    #[test]
    fn att_021_a_note_cant_carry_sequences_either() {
        let mut v = View::new(40, 6);
        let mut t = term(40, 6);
        v.out(b"agent");
        v.note("n\x1b]52;c;eA==\x07\x1b[2J\x1b[?1049h\u{9b}6n\x07o");
        let f = draw(&mut v, &mut t);
        for bad in [
            &b"\x1b]"[..],
            b"\x1b[2J",
            b"\x1b[?1049h",
            b"\x07",
            b"\x9b",
            b"\xc2\x9b",
        ] {
            assert!(!has(&f, bad), "{:?}", String::from_utf8_lossy(&f));
        }
        assert_eq!(t.callbacks().clipboard, 0);
        let got = sb(&mut t);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].starts_with('n') && got[0].ends_with('o'), "{got:?}");
        same_screen(&t, &reference(40, 6, &[b"agent"]));
    }

    // --- DASH-ATT-022: the terminal stays on its main screen --------------------------------

    // @spec DASH-ATT-022, DASH-ATT-021
    #[test]
    fn att_022_history_reaches_the_scrollback_while_the_agent_is_on_its_alternate_screen() {
        for enter in [&b"\x1b[?1049h"[..], b"\x1b[?47h", b"\x1b[?1047h"] {
            let leave: Vec<u8> = {
                let mut l = enter.to_vec();
                *l.last_mut().unwrap() = b'l';
                l
            };
            let name = String::from_utf8_lossy(enter).to_string();
            let mut v = View::new(20, 5);
            v.expect_history(0);
            let mut t = term(20, 5);
            v.out(b"main text\r\n");
            draw(&mut v, &mut t);
            v.history(&batch(0, &["m0", "m1"]));
            draw(&mut v, &mut t);
            // vim starts.
            let mut vim = enter.to_vec();
            vim.extend_from_slice(b"\x1b[H\x1b[Jvim screen\x1b[2;1H~");
            v.out(&vim);
            let f = draw(&mut v, &mut t);
            assert!(!has(&f, enter), "{name}");
            assert!(!t.screen().alternate_screen(), "{name}");
            assert_eq!(
                real_rows(&t),
                vec!["vim screen", "~", "", "", STATUS],
                "{name}"
            );
            // History while vim is up still goes into the scrollback.
            v.history(&batch(2, &["a2", "a3", "a4", "a5", "a6", "a7"]));
            draw(&mut v, &mut t);
            assert!(!t.screen().alternate_screen(), "{name}");
            assert_eq!(
                sb(&mut t),
                strs(&["m0", "m1", "a2", "a3", "a4", "a5", "a6", "a7"]),
                "{name}"
            );
            assert_eq!(
                real_rows(&t),
                vec!["vim screen", "~", "", "", STATUS],
                "{name}"
            );
            // vim quits: the main screen is back, the scrollback is untouched.
            v.out(&leave);
            let f = draw(&mut v, &mut t);
            assert!(!has(&f, &leave), "{name}: the terminal never entered it");
            assert!(!t.screen().alternate_screen(), "{name}");
            assert_eq!(real_rows(&t)[4], STATUS, "{name}");
            assert_eq!(real_rows(&t)[0], "main text", "{name}");
            assert_eq!(sb(&mut t).len(), 8, "{name}");
            same_screen(&t, &reference(20, 5, &[b"main text\r\n", &vim, &leave]));
        }
    }

    // @spec DASH-ATT-022
    #[test]
    fn att_022_alternate_screen_sequences_never_reach_the_terminal() {
        // Passes before history exists too: a guard that the scrollback work keeps it so.
        let mut v = View::new(20, 5);
        let mut t = term(20, 5);
        for o in [
            &b"\x1b[?1049h"[..],
            b"\x1b[?1049l",
            b"\x1b[?47h",
            b"\x1b[?47l",
            b"\x1b[?1047h\x1b[?1047l",
            b"\x1b[?1049h\x1b[?1049l\x1b[?1049h",
        ] {
            v.out(o);
            draw(&mut v, &mut t);
            assert!(!t.screen().alternate_screen());
        }
    }

    // --- DASH-ATT-024: never waits for history --------------------------------------------

    /// An output, a resize before it, and the status line.
    type Step = (&'static [u8], Option<(u16, u16)>, &'static str);

    /// Frames of the same output, with and without `expect_history`, and no history arriving.
    fn twin_frames(expect: Option<u64>) -> Vec<Vec<u8>> {
        let steps: Vec<Step> = vec![
            (b"hello\r\n", None, "st"),
            (b"\x1b[1;31mred\x1b[0m world\r\n", None, "st"),
            (b"", None, "st two"),
            (b"\x1b]2;title\x07\x07", None, "st two"),
            (b"\x1b[?2004h\x1b[?25l", None, "st two"),
            (b"more\r\n", Some((30, 8)), "st two"),
            (b"\x1b[?1049h\x1b[Hvim", None, "st"),
            (b"\x1b[?1049l", None, "st"),
            (b"x\x1b[3J", Some((12, 3)), "st"),
            (b"", None, "st"),
        ];
        let mut v = View::new(20, 5);
        if let Some(n) = expect {
            v.expect_history(n);
        }
        let mut frames = vec![];
        for (o, size, st) in steps {
            if let Some((c, r)) = size {
                v.resize(c, r);
            }
            v.out(o);
            frames.push(v.frame(st));
        }
        frames
    }

    // @spec DASH-ATT-024
    #[test]
    fn att_024_without_history_frames_are_byte_identical_to_a_view_that_never_asked() {
        let plain = twin_frames(None);
        for n in [0, 5, u64::MAX] {
            assert_eq!(twin_frames(Some(n)), plain, "expect_history({n})");
        }
        for f in &plain {
            for bad in NEVER {
                assert!(!has(f, bad));
            }
        }
    }

    // @spec DASH-ATT-024
    #[test]
    fn att_024_the_screen_is_drawn_at_once_whether_or_not_history_comes() {
        let mut v = View::new(20, 5);
        v.expect_history(0);
        let mut t = term(20, 5);
        v.out(b"drawn now");
        draw(&mut v, &mut t);
        assert_eq!(real_rows(&t), vec!["drawn now", "", "", "", STATUS]);
        assert_eq!(t.screen().scrollback_len(), 0);
        assert_eq!(v.history_next(), 0);
        v.out(b"\r\nand more");
        draw(&mut v, &mut t);
        assert_eq!(real_rows(&t), vec!["drawn now", "and more", "", "", STATUS]);
    }

    // @spec DASH-ATT-024, DASH-ATT-021
    #[test]
    fn att_024_history_that_comes_after_frames_is_still_written() {
        let mut v = View::new(20, 5);
        v.expect_history(0);
        let mut t = term(20, 5);
        for i in 0..5 {
            v.out(format!("o{i} ").as_bytes());
            draw(&mut v, &mut t);
        }
        v.history(&batch(0, &["late0", "late1"]));
        draw(&mut v, &mut t);
        assert_eq!(sb(&mut t), strs(&["late0", "late1"]));
        same_screen(&t, &reference(20, 5, &[b"o0 o1 o2 o3 o4 "]));
    }

    // --- DASH-PERF-010: a batch of 1 000 lines × 200 columns ------------------------------

    /// 1 000 lines of 200 columns, a colour change every 10 columns, numbered from `from`.
    fn colourful(from: u64) -> (History, Vec<String>) {
        let mut lines = vec![];
        let mut texts = vec![];
        for i in 0..1000u64 {
            let n = from + i;
            let mut l = String::new();
            let mut text = String::new();
            for j in 0..20u64 {
                let cell = format!("{:06}-{:02}-", n % 1_000_000, j);
                l.push_str(&format!(
                    "\x1b[38;5;{};48;5;{}m{cell}",
                    (n + j) % 256,
                    (n * 7 + j) % 256
                ));
                text.push_str(&cell);
            }
            l.push_str("\x1b[0m");
            lines.push(l.into_bytes());
            texts.push(text);
        }
        (History::Lines { from, lines }, texts)
    }

    /// The median time of 20 batches written (`history` and the frame that writes it), and the
    /// last frame's bytes.
    fn median_batch_ms(runs: usize) -> (f64, Vec<u8>, Vec<String>) {
        let mut v = View::new(200, 50);
        v.expect_history(0);
        v.out(b"agent screen");
        let _ = v.frame(STATUS);
        let batches: Vec<(History, Vec<String>)> =
            (0..runs as u64).map(|k| colourful(k * 1000)).collect();
        let mut times = vec![];
        let mut last = vec![];
        for (h, _) in &batches {
            let s = Instant::now();
            v.history(h);
            last = v.frame(STATUS);
            times.push(s.elapsed().as_secs_f64() * 1e3);
        }
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        (times[runs / 2], last, batches.last().unwrap().1.clone())
    }

    fn check_last(last: &[u8], want: &[String]) {
        let mut t = term(200, 50);
        feed(&mut t, last);
        let got = sb(&mut t);
        assert_eq!(got.len(), 1000);
        assert_eq!(got, want);
    }

    // @spec DASH-PERF-010
    #[test]
    #[ignore = "reference hardware, release build: make bench"]
    fn perf_010_a_batch_of_1000_lines_of_200_columns_within_5ms() {
        let (m, last, want) = median_batch_ms(20);
        eprintln!(
            "perf_010: history batch median {m:.2} ms ({} bytes)",
            last.len()
        );
        check_last(&last, &want);
        assert!(m < 5.0, "median {m:.2} ms");
    }

    #[test]
    fn perf_010_a_batch_of_1000_lines_in_a_debug_build() {
        // Not the bar (above); this catches a quadratic slip in any build, and checks the
        // batch really was written.
        let relax: f64 = std::env::var("MUZZLE_PERF_RELAX")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1.0);
        let (m, last, want) = median_batch_ms(5);
        check_last(&last, &want);
        assert!(m <= 500.0 * relax, "median {m:.1} ms");
    }
}

// =============================================================================================
// Session details as a dropdown under the selected row (DASH-UI-005, -007, -012, -016..-018)

mod details {
    use super::*;

    const MIN: u64 = 60_000_000_000;
    const SEC: u64 = 1_000_000_000;

    fn screen(m: &Model, w: u16, h: u16, b: Instant) -> Vec<String> {
        lines(m, w, h, b).iter().map(|l| strip_sgr(l)).collect()
    }

    fn denial(at: u64, host: &str, plain: &str) -> FeedEntry {
        FeedEntry {
            time_ns: at,
            kind: FeedKind::Denial {
                host: host.into(),
                rule: Some("some.rule".into()),
                reason: "not_allowlisted".into(),
                plain: plain.into(),
            },
        }
    }

    fn guard(at: u64, kind: &str, path: &str) -> FeedEntry {
        FeedEntry {
            time_ns: at,
            kind: FeedKind::Guard {
                kind: kind.into(),
                path: path.into(),
                shared: false,
            },
        }
    }

    fn with_feed(
        m: &mut Model,
        f: Facts,
        attention: Vec<AttentionItem>,
        prompts: Vec<PromptInfo>,
        feed: Vec<FeedEntry>,
        b: Instant,
    ) {
        let id = f.session.clone();
        m.message(
            &id,
            ServerMsg::Welcome {
                version: VERSION,
                facts: f,
                section: Section::Working,
                detail: "busy".into(),
                activity: None,
                prompts,
                attention,
                feed,
            },
            b,
        );
    }

    /// The trimmed lines after the selected row (`> …`), up to the next session row or the end.
    fn under_selected(rows: &[String]) -> Vec<String> {
        let i = rows
            .iter()
            .position(|r| r.starts_with('>'))
            .expect("a selected row");
        rows[i + 1..]
            .iter()
            .take_while(|r| r.starts_with("    "))
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect()
    }

    fn group_lines(rows: &[String]) -> Vec<String> {
        rows.iter()
            .map(|r| r.trim().to_string())
            .filter(|r| r.starts_with("denied ") || r.starts_with("guard ") || r.starts_with("… "))
            .collect()
    }

    // Closed (the default): only the rows, plus the selected row's attention lines and prompts.
    // @spec DASH-UI-005, DASH-UI-012
    #[test]
    fn ui_005_closed_shows_rows_attention_and_prompts_only() {
        let b = Instant::now();
        let now = now_ns();
        let mut m = Model::new();
        with_feed(
            &mut m,
            facts("A", "alpha"),
            vec![item("burst")],
            vec![net_prompt(7, "ask.example")],
            vec![denial(now - MIN, "d.example", "the host isn't allowed")],
            b,
        );
        let rows = screen(&m, 160, 40, b);
        let all = rows.join("\n");
        assert!(all.contains("! text of burst"), "{all}");
        assert!(all.contains("prompt 7: reach ask.example:443"), "{all}");
        // Nothing of the old detail pane, nothing of the dropdown.
        for gone in [
            "dir /r/alpha",
            "desc alpha desc",
            "alpha · claude · /r/alpha",
            "recent",
            "denied d.example",
            "d.example",
        ] {
            assert!(!all.contains(gone), "{gone:?} shown while closed:\n{all}");
        }
        // The attention line comes before the prompt, both after the selected row.
        let under = under_selected(&rows);
        let a = under.iter().position(|l| l.contains("text of burst"));
        let p = under.iter().position(|l| l.contains("prompt 7"));
        assert!(a.is_some() && p.is_some() && a < p, "{under:#?}");
    }

    // Space opens, Space closes; Esc closes too.
    // @spec DASH-UI-016, DASH-UI-007
    #[test]
    fn ui_016_space_opens_and_closes() {
        let b = Instant::now();
        let mut m = Model::new();
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], vec![], b);
        let shown = |m: &Model| screen(m, 120, 30, b).join("\n").contains("dir /r/alpha");
        assert!(!shown(&m));
        assert_eq!(m.input(Input::Char(' '), b), vec![]);
        assert!(shown(&m));
        m.input(Input::Char(' '), b);
        assert!(!shown(&m));
        m.input(Input::Char(' '), b);
        assert!(shown(&m));
        m.input(Input::Esc, b);
        assert!(!shown(&m));
        assert_eq!(m.mode(), Mode::Normal);
    }

    // At most one open; moving to another session closes it, and the new one starts closed.
    // @spec DASH-UI-016
    #[test]
    fn ui_016_one_open_and_moving_closes() {
        let b = Instant::now();
        let mut m = Model::new();
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], vec![], b);
        with_feed(&mut m, facts("B", "beta"), vec![], vec![], vec![], b);
        assert_eq!(m.selected().as_deref(), Some("A"));
        m.input(Input::Char(' '), b);
        m.input(Input::Down, b);
        let all = screen(&m, 120, 30, b).join("\n");
        assert!(
            !all.contains("dir /r/alpha") && !all.contains("dir /r/beta"),
            "{all}"
        );
        m.input(Input::Char(' '), b);
        m.input(Input::Up, b);
        let all = screen(&m, 120, 30, b).join("\n");
        assert!(!all.contains("dir /r/"), "{all}");
        m.input(Input::Char(' '), b);
        let all = screen(&m, 120, 30, b).join("\n");
        assert!(
            all.contains("dir /r/alpha") && !all.contains("dir /r/beta"),
            "{all}"
        );
    }

    // Everything else that closes it: a prompt elsewhere taking the selection, the selected
    // session ending, attaching, help, a stop or quit confirmation, the new-session form.
    // @spec DASH-UI-016
    #[test]
    fn ui_016_closes_on_selection_moves_attach_help_confirmations_and_form() {
        let b = Instant::now();
        let open = |m: &mut Model| {
            m.input(Input::Char(' '), b);
            assert!(screen(m, 120, 30, b).join("\n").contains("dir /r/alpha"));
        };
        let closed = |m: &Model, why: &str| {
            assert!(
                !screen(m, 120, 30, b).join("\n").contains("dir /r/"),
                "{why}: still open"
            );
        };
        let fresh = || {
            let mut m = Model::new();
            with_feed(&mut m, detached("A", "alpha"), vec![], vec![], vec![], b);
            with_feed(&mut m, facts("B", "beta"), vec![], vec![], vec![], b);
            m
        };
        // A prompt elsewhere takes the selection (DASH-UI-010).
        let mut m = fresh();
        open(&mut m);
        m.message(
            "B",
            ServerMsg::PromptOpen(net_prompt(3, "p.example")),
            ms(b, 5),
        );
        assert_eq!(m.selected().as_deref(), Some("B"));
        closed(&m, "prompt elsewhere");
        // The selected session ends (DASH-UI-015 moves the selection).
        let mut m = fresh();
        open(&mut m);
        ended(&mut m, "A", ms(b, 5));
        closed(&m, "ended");
        // Attaching.
        let mut m = fresh();
        open(&mut m);
        assert_eq!(m.input(Input::Enter, b), vec![Out::Attach("A".into())]);
        closed(&m, "attach");
        // Help, stop confirmation, new-session form: closed while shown, and still closed after.
        for (k, back) in [
            (Input::Char('?'), Input::Esc),
            (Input::Char('X'), Input::Char('n')),
            (Input::Char('n'), Input::Esc),
        ] {
            let mut m = fresh();
            open(&mut m);
            m.input(k.clone(), b);
            m.input(back, b);
            assert_eq!(m.mode(), Mode::Normal, "{k:?}");
            closed(&m, &format!("{k:?}"));
        }
        // The quit confirmation (a prompt is open, so `q` asks).
        let mut m = fresh();
        m.message("A", ServerMsg::PromptOpen(net_prompt(4, "q.example")), b);
        open(&mut m);
        m.input(Input::Char('q'), ms(b, 500));
        assert_eq!(m.mode(), Mode::ConfirmQuit);
        m.input(Input::Char('n'), ms(b, 600));
        closed(&m, "quit confirmation");
    }

    // A rename or description being typed leaves it open, and Space there is typed, not a toggle.
    // @spec DASH-UI-016
    #[test]
    fn ui_016_typing_leaves_it_open_and_space_is_typed() {
        let b = Instant::now();
        let mut m = Model::new();
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], vec![], b);
        m.input(Input::Char(' '), b);
        m.input(Input::Char('r'), b);
        m.input(Input::Char('a'), b);
        m.input(Input::Char(' '), b);
        m.input(Input::Char('b'), b);
        assert!(
            matches!(m.mode(), Mode::Rename(ref t) if t.ends_with("a b")),
            "{:?}",
            m.mode()
        );
        assert!(screen(&m, 120, 30, b).join("\n").contains("dir /r/alpha"));
    }

    // The exact lines, in order: dir, desc, groups (denials, then guard), each kind newest first.
    // @spec DASH-UI-017
    #[test]
    fn ui_017_exact_lines_grouped_and_ordered() {
        let b = Instant::now();
        let now = now_ns();
        let mut m = Model::new();
        let feed = vec![
            denial(now - 50 * MIN, "a.example", "the host isn't allowed"),
            denial(now - 40 * MIN, "a.example", "the host isn't allowed"),
            denial(
                now - 3 * MIN - 30 * SEC,
                "a.example",
                "the host isn't allowed",
            ),
            // Same host, another reason: its own group.
            denial(
                now - 2 * 60 * MIN - 5 * MIN,
                "a.example",
                "nobody answered in time",
            ),
            denial(
                now - 5 * MIN - 10 * SEC,
                "b.example",
                "the host isn't allowed",
            ),
            guard(now - 25 * 60 * MIN, "hooks", ".git/hooks/pre-commit"),
            guard(now - 26 * 60 * MIN, "hooks", ".git/hooks/pre-commit"),
            guard(now - 10 * MIN, "config", ".git/config"),
        ];
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], feed, b);
        m.input(Input::Char(' '), b);
        let rows = screen(&m, 160, 40, b);
        let under = under_selected(&rows);
        assert_eq!(
            under,
            vec![
                "dir /r/alpha",
                "desc alpha desc",
                "denied a.example ×3 · the host isn't allowed · 3m ago",
                "denied b.example ×1 · the host isn't allowed · 5m ago",
                "denied a.example ×1 · nobody answered in time · 2h ago",
                "guard config .git/config ×1 · 10m ago",
                "guard hooks .git/hooks/pre-commit ×2 · 1d ago",
            ],
            "{rows:#?}"
        );
    }

    // No description: no desc line. No feed: no group lines. Ended: its summary line after desc.
    // @spec DASH-UI-017
    #[test]
    fn ui_017_optional_lines() {
        let b = Instant::now();
        let mut m = Model::new();
        let mut f = facts("A", "alpha");
        f.desc = String::new();
        with_feed(&mut m, f, vec![], vec![], vec![], b);
        m.input(Input::Char(' '), b);
        assert_eq!(
            under_selected(&screen(&m, 120, 30, b)),
            vec!["dir /r/alpha"]
        );

        let mut m = Model::new();
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], vec![], b);
        ended(&mut m, "A", ms(b, 1));
        m.input(Input::Char(' '), b);
        let rows = screen(&m, 160, 30, b);
        assert_eq!(
            under_selected(&rows),
            vec![
                "dir /r/alpha",
                "desc alpha desc",
                "ended · exit 0 · 0 allowed, 0 denied, 0 prompts",
            ],
            "{rows:#?}"
        );
    }

    // At most 5 groups of each kind; the rest counted on one last line.
    // @spec DASH-UI-017
    #[test]
    fn ui_017_five_groups_per_kind_then_more() {
        let b = Instant::now();
        let now = now_ns();
        let mut m = Model::new();
        let mut feed = vec![];
        for i in 0..7u64 {
            feed.push(denial(
                now - (10 + i) * MIN,
                &format!("h{i}.example"),
                "the host isn't allowed",
            ));
        }
        for i in 0..6u64 {
            feed.push(guard(
                now - (20 + i) * MIN,
                "hooks",
                &format!(".git/hooks/h{i}"),
            ));
        }
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], feed, b);
        m.input(Input::Char(' '), b);
        let g = group_lines(&screen(&m, 160, 60, b));
        let want: Vec<String> = (0..5)
            .map(|i| {
                format!(
                    "denied h{i}.example ×1 · the host isn't allowed · {}m ago",
                    10 + i
                )
            })
            .chain((0..5).map(|i| format!("guard hooks .git/hooks/h{i} ×1 · {}m ago", 20 + i)))
            .chain(["… 3 more".to_string()])
            .collect();
        assert_eq!(g, want);
        // Exactly 5 of each: no "more" line.
        let mut m = Model::new();
        let feed: Vec<FeedEntry> = (0..5u64)
            .map(|i| denial(now - (i + 1) * MIN, &format!("h{i}.example"), "x"))
            .collect();
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], feed, b);
        m.input(Input::Char(' '), b);
        let g = group_lines(&screen(&m, 160, 60, b));
        assert_eq!(g.len(), 5, "{g:#?}");
        assert!(!g.iter().any(|l| l.starts_with("…")));
    }

    // Counted over the kept feed only (the last 50 entries).
    // @spec DASH-UI-017
    #[test]
    fn ui_017_counts_over_the_last_50_entries() {
        let b = Instant::now();
        let now = now_ns();
        let mut m = Model::new();
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], vec![], b);
        for i in 0..60u64 {
            m.message(
                "A",
                ServerMsg::Feed(denial(now - (120 - i) * SEC, "a.example", "x")),
                b,
            );
        }
        m.input(Input::Char(' '), b);
        let g = group_lines(&screen(&m, 160, 60, b));
        assert_eq!(g, vec!["denied a.example ×50 · x · 1m ago"]);
    }

    // Lines are cut to the screen width; a session's text can't inject escapes.
    // @spec DASH-UI-017
    #[test]
    fn ui_017_lines_fit_the_width_and_are_escaped() {
        let b = Instant::now();
        let now = now_ns();
        let mut m = Model::new();
        let mut f = facts("A", "alpha");
        f.project = format!("/r/{}", "p".repeat(300));
        f.desc = "evil\x1b[2Jdesc".into();
        with_feed(
            &mut m,
            f,
            vec![],
            vec![],
            vec![denial(now - MIN, &"h".repeat(300), "x")],
            b,
        );
        m.input(Input::Char(' '), b);
        let raw = lines(&m, 60, 30, b);
        for l in &raw {
            assert!(strip_sgr(l).chars().count() <= 60, "{l:?}");
            assert!(!l.contains("\x1b[2J"), "{l:?}");
        }
    }

    // Taller than the screen: the selected row and all its lines stay on screen.
    // @spec DASH-UI-018
    #[test]
    fn ui_018_scrolls_to_keep_the_selected_row_and_its_lines() {
        let b = Instant::now();
        let now = now_ns();
        let mut m = Model::new();
        for i in 0..40 {
            let id = format!("S{i:02}");
            let feed = if i == 39 {
                (0..5u64)
                    .map(|k| denial(now - (k + 1) * MIN, &format!("h{k}.example"), "x"))
                    .collect()
            } else {
                vec![]
            };
            with_feed(
                &mut m,
                facts(&id, &format!("sess{i:02}")),
                vec![],
                vec![],
                feed,
                b,
            );
        }
        while m.selected().as_deref() != Some("S39") {
            m.input(Input::Down, b);
        }
        m.input(Input::Char(' '), b);
        for h in [20u16, 14, 12] {
            let rows = screen(&m, 120, h, b);
            assert!(rows.len() <= h as usize);
            let all = rows.join("\n");
            assert!(all.contains("sess39"), "{h}: {all}");
            assert!(all.contains("dir /r/sess39"), "{h}: {all}");
            assert!(all.contains("denied h4.example"), "{h}: {all}");
        }
        // Too tall for the room: the selected row first, then as many lines as fit.
        let rows = screen(&m, 120, 6, b);
        let all = rows.join("\n");
        assert!(
            all.contains("sess39") && all.contains("dir /r/sess39"),
            "{all}"
        );
    }

    // The help screen documents Space.
    // @spec DASH-UI-007
    #[test]
    fn ui_007_help_lists_space() {
        let b = Instant::now();
        let mut m = Model::new();
        m.input(Input::Char('?'), b);
        let all = screen(&m, 120, 40, b).join("\n");
        assert!(
            all.lines()
                .any(|l| l.trim_start().starts_with("Space") && l.contains("details")),
            "{all}"
        );
    }

    // Nothing that isn't in DASH-UI-016's list closes it: messages for the selected or another
    // session, prompt cycling, dismissing an item, a move that doesn't change the selection.
    // @spec DASH-UI-016
    #[test]
    fn ui_016_stays_open_for_everything_else() {
        let b = Instant::now();
        let now = now_ns();
        let mut m = Model::new();
        with_feed(
            &mut m,
            facts("A", "alpha"),
            vec![item("burst:host:x.example")],
            vec![net_prompt(1, "one.example"), net_prompt(2, "two.example")],
            vec![],
            b,
        );
        m.input(Input::Char(' '), b);
        let open = |m: &Model, why: &str| {
            assert!(
                under_selected(&screen(m, 160, 60, b))
                    .iter()
                    .any(|l| l == "dir /r/alpha"),
                "{why}: closed"
            );
        };
        m.message("A", ServerMsg::Feed(denial(now - MIN, "d.example", "x")), b);
        open(&m, "feed");
        m.message(
            "A",
            ServerMsg::Status {
                section: Section::Attention,
                detail: "d".into(),
                activity: None,
                attention: vec![item("burst:host:x.example")],
            },
            b,
        );
        open(&m, "status");
        with_feed(&mut m, facts("C", "gamma"), vec![], vec![], vec![], b);
        open(&m, "another session's welcome");
        m.message("C", ServerMsg::PromptOpen(net_prompt(9, "c.example")), b);
        assert_eq!(m.selected().as_deref(), Some("A"));
        open(&m, "a prompt elsewhere while this one has prompts");
        for k in [
            Input::Tab,
            Input::Char('l'),
            Input::Char('h'),
            Input::Left,
            Input::Right,
        ] {
            m.input(k.clone(), b);
            open(&m, &format!("{k:?}"));
        }
        m.input(Input::Up, b);
        assert_eq!(m.selected().as_deref(), Some("A"));
        open(&m, "Up on the top row");
        m.input(Input::Char('x'), b);
        open(&m, "x on a burst");
    }

    // Space and Esc elsewhere: no session, ConfirmAllow, the new-session form, a cancelled rename.
    // @spec DASH-UI-016
    #[test]
    fn ui_016_space_and_esc_in_other_modes() {
        let b = Instant::now();
        let mut m = Model::new();
        assert_eq!(m.input(Input::Char(' '), b), vec![]);
        assert_eq!(m.mode(), Mode::Normal);

        let mut m = Model::new();
        with_feed(
            &mut m,
            facts("A", "alpha"),
            vec![],
            vec![net_prompt(1, "a.example")],
            vec![],
            b,
        );
        let shown = |m: &Model| screen(m, 160, 60, b).join("\n").contains("dir /r/alpha");
        // ConfirmAllow: Space only goes back; the dropdown is left as it was (closed here).
        m.input(Input::Char('a'), ms(b, 500));
        assert_eq!(m.mode(), Mode::ConfirmAllow);
        m.input(Input::Char(' '), ms(b, 600));
        assert_eq!(m.mode(), Mode::Normal);
        assert!(!shown(&m));
        // Open, then ConfirmAllow + Space: still open.
        m.input(Input::Char(' '), ms(b, 700));
        m.input(Input::Char('a'), ms(b, 1200));
        m.input(Input::Char(' '), ms(b, 1300));
        assert!(shown(&m));
        // Rename cancelled with Esc: the Esc cancels the rename, the dropdown stays open.
        m.input(Input::Char('r'), b);
        m.input(Input::Esc, b);
        assert_eq!(m.mode(), Mode::Normal);
        assert!(shown(&m));
        // The new-session form: Space is typed into the field.
        m.input(Input::Char('n'), b);
        m.input(Input::Char(' '), b);
        match m.mode() {
            Mode::NewSession(f) => assert!(f.dir.ends_with(' '), "{:?}", f.dir),
            o => panic!("{o:?}"),
        }
    }

    // Dismissing the selected ended session: the next selection starts closed.
    // @spec DASH-UI-016
    #[test]
    fn ui_016_dismissing_the_ended_session_leaves_nothing_open() {
        let b = Instant::now();
        let mut m = Model::new();
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], vec![], b);
        with_feed(&mut m, facts("B", "beta"), vec![], vec![], vec![], b);
        ended(&mut m, "B", b);
        while m.selected().as_deref() != Some("B") {
            m.input(Input::Down, b);
        }
        m.input(Input::Char(' '), b);
        assert!(screen(&m, 120, 30, b).join("\n").contains("dir /r/beta"));
        m.input(Input::Char('x'), b);
        assert_eq!(m.selected().as_deref(), Some("A"));
        assert!(!screen(&m, 120, 30, b).join("\n").contains("dir /r/"));
    }

    // `… k more` counts groups, not entries.
    // @spec DASH-UI-017
    #[test]
    fn ui_017_more_counts_groups_not_entries() {
        let b = Instant::now();
        let now = now_ns();
        let mut m = Model::new();
        let mut feed = vec![];
        for _ in 0..4 {
            feed.push(denial(now - 60 * MIN, "old.example", "x"));
        }
        for i in 0..5u64 {
            feed.push(denial(now - (i + 1) * MIN, &format!("h{i}.example"), "x"));
        }
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], feed, b);
        m.input(Input::Char(' '), b);
        let g = group_lines(&screen(&m, 160, 60, b));
        assert_eq!(g.last().map(String::as_str), Some("… 1 more"), "{g:#?}");
    }

    // Guard groups are keyed by kind and path; denial groups by host and reason.
    // @spec DASH-UI-017
    #[test]
    fn ui_017_group_keys() {
        let b = Instant::now();
        let now = now_ns();
        let mut m = Model::new();
        let feed = vec![
            guard(now - 2 * MIN, "hooks", ".git/x"),
            guard(now - 3 * MIN, "config", ".git/x"),
            denial(now - 4 * MIN, "a.example", "r1"),
            denial(now - 5 * MIN, "b.example", "r1"),
        ];
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], feed, b);
        m.input(Input::Char(' '), b);
        assert_eq!(
            group_lines(&screen(&m, 160, 60, b)),
            vec![
                "denied a.example ×1 · r1 · 4m ago",
                "denied b.example ×1 · r1 · 5m ago",
                "guard hooks .git/x ×1 · 2m ago",
                "guard config .git/x ×1 · 3m ago",
            ]
        );
    }

    // Ages: whole units, rounded down, at every boundary; a future time is 0s.
    // @spec DASH-UI-017
    #[test]
    fn ui_017_age_boundaries() {
        for (s, want) in [
            (0u64, "0s"),
            (59, "59s"),
            (60, "1m"),
            (3599, "59m"),
            (3600, "1h"),
            (86_399, "23h"),
            (86_400, "1d"),
            (10 * 86_400 + 5, "10d"),
        ] {
            assert_eq!(ago(s * SEC), want, "{s}");
            assert_eq!(ago(s * SEC + SEC - 1), want, "{s}+0.999");
        }
        let b = Instant::now();
        let mut m = Model::new();
        with_feed(
            &mut m,
            facts("A", "alpha"),
            vec![],
            vec![],
            vec![denial(now_ns() + 60 * MIN, "f.example", "x")],
            b,
        );
        m.input(Input::Char(' '), b);
        assert_eq!(
            group_lines(&screen(&m, 160, 60, b)),
            vec!["denied f.example ×1 · x · 0s ago"]
        );
    }

    // The ended line is the row's summary, whatever the exit and counts.
    // @spec DASH-UI-017
    #[test]
    fn ui_017_ended_line_is_the_rows_summary() {
        let b = Instant::now();
        let mut m = Model::new();
        with_feed(&mut m, facts("A", "alpha"), vec![], vec![], vec![], b);
        m.message(
            "A",
            ServerMsg::Ended {
                exit: 3,
                summary: Summary {
                    allowed: 12,
                    denied: 4,
                    prompts: 1,
                    ..Default::default()
                },
            },
            b,
        );
        m.input(Input::Char(' '), b);
        let rows = screen(&m, 200, 30, b);
        let row = rows.iter().find(|r| r.starts_with('>')).unwrap();
        let summary = "exit 3 · 12 allowed, 4 denied, 1 prompt";
        assert!(row.contains(summary), "{row}");
        assert!(
            under_selected(&rows).contains(&format!("ended · {summary}")),
            "{rows:#?}"
        );
    }

    // Every dropdown line is cut to the width, not dropped: the exact cut text is shown.
    // @spec DASH-UI-017
    #[test]
    fn ui_017_long_lines_are_cut_exactly() {
        let b = Instant::now();
        let now = now_ns();
        let mut m = Model::new();
        let mut f = facts("A", "alpha");
        f.project = format!("/r/{}", "p".repeat(300));
        f.desc = "d".repeat(300);
        with_feed(
            &mut m,
            f,
            vec![],
            vec![],
            vec![guard(now - MIN, "hooks", &"g".repeat(300))],
            b,
        );
        ended(&mut m, "A", b);
        m.input(Input::Char(' '), b);
        let rows = screen(&m, 60, 30, b);
        let cut = |t: String| -> String { format!("    {t}").chars().take(60).collect() };
        for want in [
            cut(format!("dir /r/{}", "p".repeat(300))),
            cut(format!("desc {}", "d".repeat(300))),
            cut("ended · exit 0 · 0 allowed, 0 denied, 0 prompts".into()),
            cut(format!("guard hooks {}", "g".repeat(300))),
        ] {
            assert!(
                rows.iter().any(|r| r.trim_end() == want.trim_end()),
                "{want:?} in {rows:#?}"
            );
        }
    }

    // The exact under-row lines while closed: attention item, then each prompt with its lines.
    // @spec DASH-UI-005, DASH-UI-012
    #[test]
    fn ui_005_exact_under_row_lines() {
        let b = Instant::now();
        let mut m = Model::new();
        with_feed(
            &mut m,
            facts("A", "alpha"),
            vec![item("burst:host:x.example")],
            vec![net_prompt(7, "ask.example")],
            vec![],
            b,
        );
        let rows = screen(&m, 160, 40, b);
        let i = rows.iter().position(|r| r.starts_with('>')).unwrap();
        assert_eq!(
            rows[i + 1].trim_end(),
            "    ! text of burst:host:x.example — x clears",
            "{rows:#?}"
        );
        assert!(
            rows[i + 2].starts_with("    > prompt 7: reach ask.example:443 ("),
            "{rows:#?}"
        );
        assert_eq!(
            rows[i + 3].trim_end(),
            "        [builtin] domain not in allowlist",
            "{rows:#?}"
        );
    }

    // Scrolling for a row at the top, in the middle, and for prompts (not only the dropdown);
    // the row comes first when its lines don't fit; tiny heights don't panic.
    // @spec DASH-UI-018
    #[test]
    fn ui_018_scroll_top_middle_prompts_and_tiny() {
        let b = Instant::now();
        let mut m = Model::new();
        for i in 0..40 {
            with_feed(
                &mut m,
                facts(&format!("S{i:02}"), &format!("sess{i:02}")),
                vec![],
                vec![],
                vec![],
                b,
            );
        }
        // Top row, open.
        m.input(Input::Char(' '), b);
        let all = screen(&m, 120, 12, b).join("\n");
        assert!(
            all.contains("sess00")
                && all.contains("dir /r/sess00")
                && all.contains("desc sess00 desc"),
            "{all}"
        );
        // Middle row, open: the row, then exactly its lines right after it.
        while m.selected().as_deref() != Some("S20") {
            m.input(Input::Down, b);
        }
        m.input(Input::Char(' '), b);
        let rows = screen(&m, 120, 12, b);
        let i = rows
            .iter()
            .position(|r| r.starts_with('>') && r.contains("sess20"))
            .expect("row");
        assert_eq!(rows[i + 1].trim(), "dir /r/sess20");
        assert_eq!(rows[i + 2].trim(), "desc sess20 desc");
        // The last row, closed, with 3 prompts: every prompt line is on screen.
        let mut m = Model::new();
        for i in 0..40 {
            let p = if i == 39 {
                (1..=3)
                    .map(|k| net_prompt(k, &format!("p{k}.example")))
                    .collect()
            } else {
                vec![]
            };
            with_feed(
                &mut m,
                facts(&format!("S{i:02}"), &format!("sess{i:02}")),
                vec![],
                p,
                vec![],
                b,
            );
        }
        while m.selected().as_deref() != Some("S39") {
            m.input(Input::Down, b);
        }
        let rows = screen(&m, 120, 10, b);
        let all = rows.join("\n");
        for k in 1..=3 {
            assert!(
                all.contains(&format!("prompt {k}: reach p{k}.example")),
                "{all}"
            );
        }
        assert_eq!(
            all.matches("[builtin] domain not in allowlist").count(),
            3,
            "{all}"
        );
        // Too tall: the selected row is the first body line after the header.
        m.input(Input::Char(' '), b);
        let rows = screen(&m, 120, 5, b);
        let first = rows.iter().position(|r| r.starts_with('>'));
        let header = lines(&m, 120, 5, b).len()
            - rows
                .iter()
                .filter(|r| r.starts_with('>') || r.starts_with("    "))
                .count();
        assert!(first.is_some(), "{rows:#?}");
        assert!(
            rows[first.unwrap() + 1..rows.len() - 1]
                .iter()
                .all(|r| r.starts_with("    ") || r.is_empty()),
            "{rows:#?} {header}"
        );
        for h in 0..3u16 {
            assert_eq!(lines(&m, 120, h, b).len(), h as usize);
        }
    }
}
