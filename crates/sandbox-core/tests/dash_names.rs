//! DASH-NAME-001..003: default names, and the rules for `--name`, `--desc` and renames.

use std::path::Path;

use sandbox_core::dash::names::*;

// @spec DASH-NAME-001
#[test]
fn name_001_default_is_the_project_basename() {
    assert_eq!(
        default_name(Path::new("/Users/dev/shortlink"), &[], "K7QF"),
        "shortlink"
    );
}

#[test]
fn name_001_worktree_projects_use_their_own_name() {
    assert_eq!(
        default_name(
            Path::new("/r/acme-app/.claude/worktrees/gitops"),
            &[],
            "XSYZ"
        ),
        "gitops"
    );
}

#[test]
fn name_001_a_trailing_slash_does_not_empty_the_name() {
    assert_eq!(
        default_name(Path::new("/Users/dev/api/"), &[], "K7QF"),
        "api"
    );
}

#[test]
fn name_001_appends_the_sigil_when_a_live_session_has_the_name() {
    let live = vec!["acme-app".to_string(), "other".to_string()];
    assert_eq!(
        default_name(Path::new("/r/acme-app"), &live, "K7QF"),
        "acme-app·K7QF"
    );
}

#[test]
fn name_001_other_live_names_do_not_add_the_sigil() {
    let live = vec!["acme".to_string(), "acme-app2".to_string()];
    assert_eq!(
        default_name(Path::new("/r/acme-app"), &live, "K7QF"),
        "acme-app"
    );
}

#[test]
fn name_001_compares_names_exactly() {
    // Case matters: `API` is not `api`.
    let live = vec!["API".to_string()];
    assert_eq!(default_name(Path::new("/r/api"), &live, "K7QF"), "api");
}

#[test]
fn name_001_sanitizes_the_directory_name() {
    assert_eq!(
        default_name(Path::new("/r/a\u{202e}b"), &[], "K7QF"),
        "a\\u{202e}b"
    );
}

// @spec DASH-NAME-002
#[test]
fn name_002_accepts_one_to_forty_characters() {
    assert_eq!(check_name("a"), Ok("a".into()));
    let forty = "n".repeat(40);
    assert_eq!(check_name(&forty), Ok(forty.clone()));
}

#[test]
fn name_002_refuses_an_empty_name() {
    assert_eq!(check_name(""), Err(NameError::Empty));
}

#[test]
fn name_002_refuses_forty_one_characters() {
    assert_eq!(
        check_name(&"n".repeat(41)),
        Err(NameError::TooLong { max: 40, len: 41 })
    );
}

#[test]
fn name_002_counts_characters_not_bytes() {
    let forty = "é".repeat(40);
    assert_eq!(forty.len(), 80);
    assert_eq!(check_name(&forty), Ok(forty.clone()));
    let emoji = "🦀".repeat(40);
    assert_eq!(check_name(&emoji), Ok(emoji.clone()));
    assert_eq!(
        check_name(&"é".repeat(41)),
        Err(NameError::TooLong { max: 40, len: 41 })
    );
}

#[test]
fn name_002_description_may_be_empty_and_up_to_120() {
    assert_eq!(check_desc(""), Ok(String::new()));
    let d = "d".repeat(120);
    assert_eq!(check_desc(&d), Ok(d.clone()));
    assert_eq!(
        check_desc(&"d".repeat(121)),
        Err(NameError::TooLong { max: 120, len: 121 })
    );
}

#[test]
fn name_002_limits_are_40_and_120() {
    assert_eq!(NAME_MAX, 40);
    assert_eq!(DESC_MAX, 120);
}

// @spec DASH-NAME-003
#[test]
fn name_003_escapes_control_bidi_and_zero_width_characters() {
    assert_eq!(check_name("a\u{7}b"), Ok("a\\u{7}b".into()));
    assert_eq!(check_name("a\nb"), Ok("a\\u{a}b".into()));
    assert_eq!(check_name("x\u{202e}y"), Ok("x\\u{202e}y".into()));
    assert_eq!(check_name("x\u{200b}y"), Ok("x\\u{200b}y".into()));
    assert_eq!(check_desc("tab\there"), Ok("tab\\u{9}here".into()));
}

#[test]
fn name_003_counts_length_after_escaping() {
    // 35 characters plus one bell, which escapes to 5 more (`\u{7}`): 40 fits.
    let s = format!("{}\u{7}", "a".repeat(35));
    assert_eq!(check_name(&s), Ok(format!("{}\\u{{7}}", "a".repeat(35))));
    // 36 plus the bell: 41 after escaping.
    let s = format!("{}\u{7}", "a".repeat(36));
    assert_eq!(check_name(&s), Err(NameError::TooLong { max: 40, len: 41 }));
}

#[test]
fn name_003_a_name_of_only_a_control_character_is_not_empty() {
    assert_eq!(check_name("\u{0}"), Ok("\\u{0}".into()));
}

#[test]
fn name_003_plain_text_is_unchanged() {
    assert_eq!(check_name("api · v2 (fix)"), Ok("api · v2 (fix)".into()));
}
