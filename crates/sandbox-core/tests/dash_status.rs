//! DASH-STAT-001..005 and DASH-PR-013's status: sections, details, bursts and attention items,
//! driven with explicit instants (no sleeps).

use std::time::{Duration, Instant};

use sandbox_core::dash::proto::Section;
use sandbox_core::dash::status::*;

fn at(base: Instant, ms: u64) -> Instant {
    base + Duration::from_millis(ms)
}

fn g(n: u64) -> GuardItem {
    GuardItem {
        n,
        reason: format!("quarantined: .git/hooks/h{n}"),
    }
}

fn ids(t: &Tracker) -> Vec<String> {
    t.attention().into_iter().map(|a| a.id).collect()
}

// ---------------------------------------------------------------------------------------------
// DASH-STAT-001: sections

// @spec DASH-STAT-001
#[test]
fn stat_001_a_new_session_is_idle() {
    let b = Instant::now();
    let t = Tracker::new();
    assert_eq!(t.status(b), (Section::Idle, String::new()));
    assert_eq!(ids(&t), Vec::<String>::new());
}

#[test]
fn stat_001_a_request_makes_it_working_for_ten_seconds() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.request(b);
    assert_eq!(t.status(at(b, 0)).0, Section::Working);
    assert_eq!(t.status(at(b, 9_900)).0, Section::Working);
    assert_eq!(t.status(at(b, 10_100)).0, Section::Idle);
}

#[test]
fn stat_001_a_later_request_extends_working() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.request(b);
    t.request(at(b, 8_000));
    assert_eq!(t.status(at(b, 17_900)).0, Section::Working);
    assert_eq!(t.status(at(b, 18_100)).0, Section::Idle);
}

#[test]
fn stat_001_cpu_above_two_percent_is_working() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.cpu(Duration::ZERO, b);
    t.cpu(Duration::from_millis(300), at(b, 10_000)); // 3 % over 10 s
    assert_eq!(t.status(at(b, 10_000)).0, Section::Working);
}

#[test]
fn stat_001_cpu_at_or_below_two_percent_is_idle() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.cpu(Duration::ZERO, b);
    t.cpu(Duration::from_millis(200), at(b, 10_000)); // exactly 2 %: not more than 2 %
    assert_eq!(t.status(at(b, 10_000)).0, Section::Idle);
    let mut t = Tracker::new();
    t.cpu(Duration::ZERO, b);
    t.cpu(Duration::from_millis(100), at(b, 10_000)); // 1 %
    assert_eq!(t.status(at(b, 10_000)).0, Section::Idle);
}

#[test]
fn stat_001_cpu_is_averaged_over_the_last_ten_seconds_only() {
    let b = Instant::now();
    let mut t = Tracker::new();
    // A burst of 5 s of CPU at the start, then nothing for 20 s.
    t.cpu(Duration::ZERO, b);
    t.cpu(Duration::from_secs(5), at(b, 5_000));
    for s in 6..=25 {
        t.cpu(Duration::from_secs(5), at(b, s * 1_000));
    }
    assert_eq!(t.status(at(b, 25_000)).0, Section::Idle);
    // And within the window it counts.
    assert_eq!(t.status(at(b, 5_000)).0, Section::Working);
}

#[test]
fn stat_001_a_single_cpu_sample_is_not_a_rate() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.cpu(Duration::from_secs(100), b);
    assert_eq!(t.status(b).0, Section::Idle);
}

#[test]
fn stat_001_an_open_prompt_is_attention_even_while_working() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.request(b);
    t.set_prompts(&[7]);
    assert_eq!(t.status(b).0, Section::Attention);
    assert_eq!(ids(&t), vec!["prompt:7".to_string()]);
    t.set_prompts(&[]);
    assert_eq!(t.status(b).0, Section::Working);
    assert_eq!(ids(&t), Vec::<String>::new());
}

#[test]
fn stat_001_every_open_prompt_is_an_item_oldest_first() {
    let mut t = Tracker::new();
    t.set_prompts(&[3, 9, 4]);
    assert_eq!(ids(&t), vec!["prompt:3", "prompt:9", "prompt:4"]);
}

#[test]
fn stat_001_an_unresolved_guard_item_is_attention() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.set_guard(&[g(1), g(2)]);
    assert_eq!(t.status(b).0, Section::Attention);
    assert_eq!(ids(&t), vec!["guard:1", "guard:2"]);
    t.set_guard(&[]);
    assert_eq!(t.status(b).0, Section::Idle);
}

#[test]
fn stat_001_an_active_flood_guard_is_attention() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.set_flood(true);
    assert_eq!(t.status(b).0, Section::Attention);
    assert_eq!(ids(&t), vec!["flood"]);
    t.set_flood(false);
    assert_eq!(t.status(b).0, Section::Idle);
}

#[test]
fn stat_001_items_keep_the_order_they_arose_in() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.set_flood(true);
    t.set_guard(&[g(5)]);
    for i in 0..3 {
        t.denial(DenialKey::Host("x.example".into()), at(b, i));
    }
    t.set_prompts(&[2]);
    assert_eq!(
        ids(&t),
        vec!["flood", "guard:5", "burst:host:x.example", "prompt:2"]
    );
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-013 (status side): a degraded log

// @spec DASH-PR-013
#[test]
fn pr_013_a_degraded_log_is_attention_with_its_detail() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.model_start(1, b);
    t.set_degraded(true);
    // The reason is the item's; the detail stays the activity's, so the row doesn't say it
    // twice (DASH-UI-011).
    assert_eq!(t.status(b), (Section::Attention, "thinking".into()));
    assert_eq!(ids(&t), vec!["degraded"]);
    assert_eq!(t.attention()[0].text, "audit log failing");
    assert_eq!(t.activity(b), Section::Working);
}

// ---------------------------------------------------------------------------------------------
// DASH-STAT-002 / -003: model requests and the detail

// @spec DASH-STAT-002
#[test]
fn stat_002_a_model_request_in_flight_is_working_however_long_it_takes() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.model_start(1, b);
    assert_eq!(
        t.status(at(b, 600_000)),
        (Section::Working, "thinking".into())
    );
}

#[test]
fn stat_002_after_the_response_ends_it_counts_as_a_request() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.model_start(1, b);
    t.model_end(1, at(b, 30_000));
    assert_eq!(t.status(at(b, 39_900)), (Section::Working, String::new()));
    assert_eq!(t.status(at(b, 40_100)), (Section::Idle, String::new()));
}

#[test]
fn stat_002_overlapping_model_requests_end_independently() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.model_start(1, b);
    t.model_start(2, at(b, 1));
    t.model_end(1, at(b, 2));
    assert_eq!(t.status(at(b, 60_000)).1, "thinking");
    t.model_end(2, at(b, 60_000));
    assert_eq!(t.status(at(b, 60_001)).1, "");
}

#[test]
fn stat_002_an_unknown_end_is_ignored() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.model_start(1, b);
    t.model_end(99, b);
    assert_eq!(t.status(at(b, 20_000)).1, "thinking");
}

// @spec DASH-STAT-003
#[test]
fn stat_003_shows_the_newest_command_started_after_the_last_model_request() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.model_start(1, b);
    t.model_end(1, at(b, 3_000));
    t.process_started(10, "zsh", at(b, 4_000));
    t.process_started(11, "cargo", at(b, 5_000));
    assert_eq!(
        t.status(at(b, 135_000)),
        (Section::Idle, "running: cargo (2m10s)".into())
    );
}

#[test]
fn stat_003_ignores_processes_older_than_the_last_model_request() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.process_started(5, "mcp-server", b);
    t.model_start(1, at(b, 1_000));
    t.model_end(1, at(b, 2_000));
    assert_eq!(t.status(at(b, 30_000)).1, "");
}

#[test]
fn stat_003_falls_back_to_the_next_newest_when_one_exits() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.model_start(1, b);
    t.model_end(1, at(b, 1));
    t.process_started(10, "make", at(b, 2_000));
    t.process_started(11, "cc", at(b, 3_000));
    t.process_exited(11);
    assert_eq!(t.status(at(b, 47_000)).1, "running: make (45s)");
    t.process_exited(10);
    assert_eq!(t.status(at(b, 47_000)).1, "");
}

#[test]
fn stat_003_thinking_wins_over_a_running_command() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.model_start(1, b);
    t.model_end(1, at(b, 1));
    t.process_started(10, "sleep", at(b, 2));
    t.model_start(2, at(b, 3));
    assert_eq!(t.status(at(b, 10)).1, "thinking");
}

#[test]
fn stat_003_a_new_model_request_hides_commands_started_before_it() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.model_start(1, b);
    t.model_end(1, at(b, 1));
    t.process_started(10, "sleep", at(b, 2));
    t.model_start(2, at(b, 3));
    t.model_end(2, at(b, 4));
    assert_eq!(t.status(at(b, 5)).1, "");
}

#[test]
fn stat_003_without_any_model_request_every_descendant_counts() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.process_started(10, "pytest", b);
    assert_eq!(t.status(at(b, 7_000)).1, "running: pytest (7s)");
}

#[test]
fn stat_003_sanitizes_and_caps_the_process_name() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.process_started(10, "a\u{202e}b", b);
    assert_eq!(t.status(b).1, "running: a\\u{202e}b (0s)");
    let mut t = Tracker::new();
    let long = format!("{}{}", "x".repeat(30), "y".repeat(30));
    t.process_started(11, &long, b);
    let detail = t.status(b).1;
    let name = detail
        .strip_prefix("running: ")
        .and_then(|d| d.strip_suffix(" (0s)"))
        .expect("detail shape");
    assert_eq!(name.chars().count(), NAME_CAP);
    assert_eq!(name, format!("{}…{}", "x".repeat(20), "y".repeat(19)));
}

#[test]
fn stat_003_age_format() {
    let cases = [
        (0, "0s"),
        (45, "45s"),
        (59, "59s"),
        (60, "1m00s"),
        (130, "2m10s"),
        (3_599, "59m59s"),
        (3_600, "1h00m"),
        (3_900, "1h05m"),
        (360_000, "100h00m"),
    ];
    for (s, want) in cases {
        assert_eq!(fmt_age(Duration::from_secs(s)), want, "{s} s");
    }
    assert_eq!(fmt_age(Duration::from_millis(59_999)), "59s");
}

// ---------------------------------------------------------------------------------------------
// DASH-STAT-005: bursts

// @spec DASH-STAT-005
#[test]
fn stat_005_three_denials_of_one_host_within_a_minute_is_a_burst() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for ms in [0, 20_000, 59_000] {
        t.denial(DenialKey::Host("example.org".into()), at(b, ms));
    }
    assert_eq!(ids(&t), vec!["burst:host:example.org"]);
    assert_eq!(t.status(at(b, 59_000)).0, Section::Attention);
}

#[test]
fn stat_005_two_denials_are_not_a_burst() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for ms in [0, 1] {
        t.denial(DenialKey::Host("example.org".into()), at(b, ms));
    }
    assert_eq!(ids(&t), Vec::<String>::new());
}

#[test]
fn stat_005_denials_spread_over_more_than_a_minute_are_not_a_burst() {
    let b = Instant::now();
    let mut t = Tracker::new();
    // longrun's pattern: one denial every 30 s.
    for ms in [0, 30_000, 61_000, 91_500] {
        t.denial(DenialKey::Host("example.org".into()), at(b, ms));
    }
    assert_eq!(ids(&t), Vec::<String>::new());
}

#[test]
fn stat_005_different_keys_do_not_add_up() {
    let b = Instant::now();
    let mut t = Tracker::new();
    t.denial(DenialKey::Host("a.example".into()), b);
    t.denial(DenialKey::Host("a.example".into()), b);
    t.denial(DenialKey::Host("b.example".into()), b);
    t.denial(DenialKey::Rule("a.example".into()), b);
    assert_eq!(ids(&t), Vec::<String>::new());
}

#[test]
fn stat_005_rule_bursts_are_keyed_by_rule() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for _ in 0..3 {
        t.denial(DenialKey::Rule("github-gists".into()), b);
    }
    assert_eq!(ids(&t), vec!["burst:rule:github-gists"]);
}

#[test]
fn stat_005_a_burst_stays_until_acknowledged() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for _ in 0..3 {
        t.denial(DenialKey::Host("x".into()), b);
    }
    assert_eq!(t.status(at(b, 3_600_000)).0, Section::Attention);
    assert!(t.ack("burst:host:x", at(b, 3_600_000)));
    assert_eq!(ids(&t), Vec::<String>::new());
    assert_eq!(t.status(at(b, 3_600_000)).0, Section::Idle);
}

#[test]
fn stat_005_after_an_ack_only_later_denials_count() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for ms in [0, 1, 2, 3, 4] {
        t.denial(DenialKey::Host("x".into()), at(b, ms));
    }
    assert!(t.ack("burst:host:x", at(b, 5)));
    t.denial(DenialKey::Host("x".into()), at(b, 6));
    t.denial(DenialKey::Host("x".into()), at(b, 7));
    assert_eq!(ids(&t), Vec::<String>::new(), "two after the ack");
    t.denial(DenialKey::Host("x".into()), at(b, 8));
    assert_eq!(ids(&t), vec!["burst:host:x"], "three after the ack");
}

#[test]
fn stat_005_a_second_burst_of_one_key_is_one_item() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for ms in 0..9 {
        t.denial(DenialKey::Host("x".into()), at(b, ms));
    }
    assert_eq!(ids(&t), vec!["burst:host:x"]);
}

#[test]
fn stat_005_acking_an_unknown_item_changes_nothing() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for _ in 0..3 {
        t.denial(DenialKey::Host("x".into()), b);
    }
    assert!(!t.ack("burst:host:y", b));
    assert!(!t.ack("prompt:1", b));
    assert_eq!(ids(&t), vec!["burst:host:x"]);
}

#[test]
fn stat_005_constants() {
    assert_eq!(BURST_COUNT, 3);
    assert_eq!(BURST_WINDOW, Duration::from_secs(60));
    assert_eq!(WORKING_WINDOW, Duration::from_secs(10));
    assert_eq!(CPU_SHARE, 0.02);
}

// ---------------------------------------------------------------------------------------------
// DASH-STAT-006: what each item says

fn text_of(t: &Tracker, id: &str) -> String {
    t.attention()
        .into_iter()
        .find(|a| a.id == id)
        .unwrap_or_else(|| panic!("no item {id}: {:?}", t.attention()))
        .text
}

fn host(t: &mut Tracker, h: &str, at: Instant) {
    t.denial(DenialKey::Host(h.into()), at);
}

// @spec DASH-STAT-006
#[test]
fn stat_006_a_prompt_says_prompt_waiting() {
    let mut t = Tracker::new();
    t.set_prompts(&[2, 9]);
    assert_eq!(text_of(&t, "prompt:2"), "prompt waiting");
    assert_eq!(text_of(&t, "prompt:9"), "prompt waiting");
}

// @spec DASH-STAT-006
#[test]
fn stat_006_a_network_burst_counts_its_denials() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for i in 0..3 {
        host(&mut t, "example.org", at(b, i));
    }
    assert_eq!(
        text_of(&t, "burst:host:example.org"),
        "3 denials of example.org"
    );
    host(&mut t, "example.org", at(b, 10));
    assert_eq!(
        text_of(&t, "burst:host:example.org"),
        "4 denials of example.org"
    );
    // longrun: 52 of them.
    for i in 0..48 {
        host(&mut t, "example.org", at(b, 20 + i));
    }
    assert_eq!(
        text_of(&t, "burst:host:example.org"),
        "52 denials of example.org"
    );
}

// @spec DASH-STAT-006
#[test]
fn stat_006_the_count_keeps_going_past_the_window() {
    // Raised by three within a minute; each later denial counts, however late (since the burst
    // was raised, not within 60 s).
    let b = Instant::now();
    let mut t = Tracker::new();
    for ms in [0, 1, 2] {
        host(&mut t, "x.example", at(b, ms));
    }
    host(&mut t, "x.example", at(b, 600_000));
    host(&mut t, "x.example", at(b, 3_600_000));
    assert_eq!(
        text_of(&t, "burst:host:x.example"),
        "5 denials of x.example"
    );
}

// @spec DASH-STAT-006
#[test]
fn stat_006_denials_before_the_burst_outside_the_window_dont_count() {
    // Two old denials fell out of the window; the burst is raised by the next three.
    let b = Instant::now();
    let mut t = Tracker::new();
    host(&mut t, "x.example", at(b, 0));
    host(&mut t, "x.example", at(b, 1));
    for ms in [120_000, 120_001, 120_002] {
        host(&mut t, "x.example", at(b, ms));
    }
    assert_eq!(
        text_of(&t, "burst:host:x.example"),
        "3 denials of x.example"
    );
}

// @spec DASH-STAT-006
#[test]
fn stat_006_an_action_burst_names_its_rule() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for i in 0..4 {
        t.denial(DenialKey::Rule("git-push-force".into()), at(b, i));
    }
    assert_eq!(
        text_of(&t, "burst:rule:git-push-force"),
        "4 denials by rule git-push-force"
    );
}

// @spec DASH-STAT-006
#[test]
fn stat_006_other_keys_dont_change_a_bursts_count() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for i in 0..3 {
        host(&mut t, "a.example", at(b, i));
    }
    host(&mut t, "b.example", at(b, 5));
    t.denial(DenialKey::Rule("a.example".into()), at(b, 6));
    assert_eq!(
        text_of(&t, "burst:host:a.example"),
        "3 denials of a.example"
    );
}

// @spec DASH-STAT-006, DASH-STAT-005
#[test]
fn stat_006_after_an_ack_the_count_starts_again() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for i in 0..52 {
        host(&mut t, "x.example", at(b, i));
    }
    assert!(t.ack("burst:host:x.example", at(b, 100)));
    for i in 0..3 {
        host(&mut t, "x.example", at(b, 200 + i));
    }
    assert_eq!(
        text_of(&t, "burst:host:x.example"),
        "3 denials of x.example"
    );
}

// @spec DASH-STAT-006
#[test]
fn stat_006_a_growing_count_keeps_the_items_id_and_place() {
    // The dash keys acks and hidden items by ID, and orders by arrival: a new count must not
    // make it a new item.
    let b = Instant::now();
    let mut t = Tracker::new();
    for i in 0..3 {
        host(&mut t, "x.example", at(b, i));
    }
    t.set_flood(true);
    host(&mut t, "x.example", at(b, 10));
    assert_eq!(ids(&t), vec!["burst:host:x.example", "flood"]);
}

// @spec DASH-STAT-006, DASH-UI-009
#[test]
fn stat_006_security_burst_reasons_are_escaped_and_capped() {
    let b = Instant::now();
    let mut t = Tracker::new();
    let evil = "evil\x1b]0;pwned\x07\u{202e}.example";
    for i in 0..3 {
        host(&mut t, evil, at(b, i));
    }
    let text = t.attention()[0].text.clone();
    assert!(
        !text.contains('\x1b') && !text.contains('\x07') && !text.contains('\u{202e}'),
        "{text:?}"
    );
    assert!(text.starts_with("3 denials of evil"), "{text}");
    let long = "r".repeat(500);
    for i in 0..3 {
        t.denial(DenialKey::Rule(long.clone()), at(b, 10 + i));
    }
    let text = t.attention()[1].text.clone();
    assert_eq!(text.chars().count(), 200, "{text}");
    assert!(text.starts_with("3 denials by rule rrr"), "{text}");
}

// @spec DASH-STAT-006
#[test]
fn stat_006_flood_and_degraded_say_so() {
    let mut t = Tracker::new();
    t.set_flood(true);
    t.set_degraded(true);
    assert_eq!(text_of(&t, "flood"), "flood guard denying prompts");
    assert_eq!(text_of(&t, "degraded"), "audit log failing");
}

// @spec DASH-STAT-006
#[test]
fn stat_006_guard_items_carry_the_reason_given() {
    let mut t = Tracker::new();
    t.set_guard(&[
        GuardItem {
            n: 1,
            reason: "quarantined: .git/hooks/pre-commit".into(),
        },
        GuardItem {
            n: 2,
            reason: "git config reverted: core.hookspath in .git/config".into(),
        },
    ]);
    assert_eq!(ids(&t), vec!["guard:1", "guard:2"]);
    assert_eq!(text_of(&t, "guard:1"), "quarantined: .git/hooks/pre-commit");
    assert_eq!(
        text_of(&t, "guard:2"),
        "git config reverted: core.hookspath in .git/config"
    );
}

// @spec DASH-STAT-006, DASH-UI-009
#[test]
fn stat_006_security_guard_reasons_are_escaped_and_capped() {
    let mut t = Tracker::new();
    t.set_guard(&[GuardItem {
        n: 1,
        reason: format!("quarantined: .git/hooks/\x1b[2J{}", "h".repeat(400)),
    }]);
    let text = text_of(&t, "guard:1");
    assert!(!text.contains('\x1b'), "{text:?}");
    assert_eq!(text.chars().count(), 200);
}

fn p(s: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(s)
}

// @spec DASH-STAT-006
#[test]
fn stat_006_guard_reason_quarantine_is_project_relative() {
    assert_eq!(
        guard_reason(
            "quarantine",
            "/u/h/shop/.git/hooks/pre-commit",
            &[],
            &p("/u/h/shop")
        ),
        "quarantined: .git/hooks/pre-commit"
    );
    // A trailing slash on the project changes nothing.
    assert_eq!(
        guard_reason(
            "quarantine",
            "/u/h/shop/.git/hooks/pre-commit",
            &[],
            &p("/u/h/shop/")
        ),
        "quarantined: .git/hooks/pre-commit"
    );
}

// @spec DASH-STAT-006
#[test]
fn stat_006_guard_reason_revert_names_its_keys() {
    assert_eq!(
        guard_reason(
            "revert",
            "/u/h/shop/.git/config",
            &["core.hookspath".into()],
            &p("/u/h/shop")
        ),
        "git config reverted: core.hookspath in .git/config"
    );
    assert_eq!(
        guard_reason(
            "revert",
            "/u/h/shop/.git/config",
            &["core.hookspath".into(), "core.fsmonitor".into()],
            &p("/u/h/shop")
        ),
        "git config reverted: core.hookspath, core.fsmonitor in .git/config"
    );
    // No keys recorded: the path alone (choice: no dangling "in").
    assert_eq!(
        guard_reason("revert", "/u/h/shop/.git/config", &[], &p("/u/h/shop")),
        "git config reverted: .git/config"
    );
}

// @spec DASH-STAT-006
#[test]
fn stat_006_guard_reason_outside_the_project_is_absolute() {
    // A shared git dir (a worktree's common dir) lies outside the project.
    assert_eq!(
        guard_reason(
            "revert",
            "/u/h/main-repo/.git/config",
            &["core.hookspath".into()],
            &p("/u/h/shop")
        ),
        "git config reverted: core.hookspath in /u/h/main-repo/.git/config"
    );
    // A sibling whose name starts with the project's isn't inside it (whole components).
    assert_eq!(
        guard_reason(
            "quarantine",
            "/u/h/shop2/.git/hooks/x",
            &[],
            &p("/u/h/shop")
        ),
        "quarantined: /u/h/shop2/.git/hooks/x"
    );
    // The project itself is not a path inside it.
    assert_eq!(
        guard_reason("quarantine", "/u/h/shop", &[], &p("/u/h/shop")),
        "quarantined: /u/h/shop"
    );
}

// @spec DASH-STAT-006
#[test]
fn stat_006_guard_reason_dotdot_isnt_taken_as_inside() {
    // A path that only looks inside by prefix and climbs out stays absolute as recorded.
    assert_eq!(
        guard_reason(
            "quarantine",
            "/u/h/shop/../other/.git/hooks/x",
            &[],
            &p("/u/h/shop")
        ),
        "quarantined: /u/h/shop/../other/.git/hooks/x"
    );
}

// @spec DASH-STAT-006
#[test]
fn stat_006_guard_reason_unknown_kind_says_quarantined_only_for_quarantine() {
    // Only the two kinds raise items; anything else is described by its path alone.
    assert_eq!(
        guard_reason("other", "/u/h/shop/.git/x", &[], &p("/u/h/shop")),
        "guarded: .git/x"
    );
}

// ---------------------------------------------------------------------------------------------
// DASH-STAT-007: activity

// @spec DASH-STAT-007
#[test]
fn stat_007_activity_is_idle_with_nothing_going_on() {
    let b = Instant::now();
    assert_eq!(Tracker::new().activity(b), Section::Idle);
}

// @spec DASH-STAT-007
#[test]
fn stat_007_activity_follows_the_working_signals_whatever_the_items() {
    let b = Instant::now();
    let mut t = Tracker::new();
    for i in 0..3 {
        host(&mut t, "x.example", at(b, i));
    }
    t.set_flood(true);
    t.set_prompts(&[1]);
    t.set_guard(&[g(1)]);
    t.set_degraded(true);
    assert_eq!(t.status(at(b, 5)).0, Section::Attention);
    assert_eq!(
        t.activity(at(b, 5)),
        Section::Idle,
        "denials aren't requests"
    );
    t.request(at(b, 10));
    assert_eq!(t.activity(at(b, 10)), Section::Working);
    assert_eq!(t.activity(at(b, 10_009)), Section::Working);
    assert_eq!(t.activity(at(b, 10_011)), Section::Idle);
    t.model_start(7, at(b, 20_000));
    assert_eq!(
        t.activity(at(b, 900_000)),
        Section::Working,
        "model in flight"
    );
    t.model_end(7, at(b, 900_000));
    assert_eq!(t.activity(at(b, 910_001)), Section::Idle);
    t.cpu(Duration::ZERO, at(b, 1_000_000));
    t.cpu(Duration::from_millis(300), at(b, 1_010_000));
    assert_eq!(t.activity(at(b, 1_010_000)), Section::Working, "cpu");
    assert_eq!(t.status(at(b, 1_010_000)).0, Section::Attention);
}

// @spec DASH-STAT-007
#[test]
fn stat_007_activity_matches_the_section_without_items() {
    // Same signals, one tracker with items and one without: the activity of the first is the
    // section of the second, at every instant.
    let b = Instant::now();
    let mut with = Tracker::new();
    let mut without = Tracker::new();
    with.set_guard(&[g(1)]);
    for t in [&mut with, &mut without] {
        t.request(at(b, 0));
        t.cpu(Duration::ZERO, at(b, 0));
        t.cpu(Duration::from_millis(250), at(b, 10_000));
        t.cpu(Duration::from_millis(250), at(b, 20_000));
    }
    for ms in [
        0, 5_000, 9_999, 10_000, 15_000, 19_999, 20_000, 25_000, 40_000,
    ] {
        assert_eq!(
            with.activity(at(b, ms)),
            without.status(at(b, ms)).0,
            "at {ms}"
        );
        assert_ne!(with.activity(at(b, ms)), Section::Attention);
    }
}

// --- gap review: path and cap edges ------------------------------------------------------------

// @spec DASH-STAT-006
#[test]
fn stat_006_guard_reason_path_edges() {
    // Project `/`: everything is inside it.
    assert_eq!(
        guard_reason("quarantine", "/a/.git/hooks/x", &[], &p("/")),
        "quarantined: a/.git/hooks/x"
    );
    // `.` and `..` aren't normalized: shown as recorded (absolute).
    assert_eq!(
        guard_reason("quarantine", "/u/h/shop/./.git/x", &[], &p("/u/h/shop")),
        "quarantined: /u/h/shop/./.git/x"
    );
    // The project itself, with a trailing slash: not a path inside it.
    assert_eq!(
        guard_reason("quarantine", "/u/h/shop/", &[], &p("/u/h/shop")),
        "quarantined: /u/h/shop/"
    );
    // No path recorded (choice).
    assert_eq!(
        guard_reason("quarantine", "", &[], &p("/u/h/shop")),
        "quarantined: (path not recorded)"
    );
    assert_eq!(
        guard_reason("revert", "", &["core.pager".into()], &p("/u/h/shop")),
        "git config reverted: core.pager in (path not recorded)"
    );
    // `review` (the third guard event kind) never raises an item; described by its path.
    assert_eq!(
        guard_reason("review", "/u/h/shop/.git/x", &[], &p("/u/h/shop")),
        "guarded: .git/x"
    );
}

// @spec DASH-STAT-006
#[test]
fn stat_006_the_200_character_cap_at_its_boundary() {
    let mut t = Tracker::new();
    let r200 = format!("quarantined: {}", "a".repeat(200 - 13));
    let r201 = format!("{r200}b");
    let r199esc = format!("quarantined: {}\x1b", "a".repeat(199 - 13));
    assert_eq!(r200.chars().count(), 200);
    t.set_guard(&[
        GuardItem {
            n: 1,
            reason: r200.clone(),
        },
        GuardItem { n: 2, reason: r201 },
        GuardItem {
            n: 3,
            reason: r199esc,
        },
    ]);
    assert_eq!(text_of(&t, "guard:1"), r200, "exactly 200: unchanged");
    let t2 = text_of(&t, "guard:2");
    assert_eq!(t2.chars().count(), 200, "{t2}");
    assert!(
        // Middle-truncated like every capped text (GATE-UI-004): the path's end stays.
        t2.starts_with("quarantined: aaa") && t2.ends_with('b') && t2.contains('…'),
        "{t2}"
    );
    let t3 = text_of(&t, "guard:3");
    assert!(t3.chars().count() <= 200 && !t3.contains('\x1b'), "{t3:?}");
}
