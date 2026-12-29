//! DASH-PROTO: the control socket's wire format. Lines are compared as parsed JSON (key order
//! is not part of the contract), and every message round-trips both ways.

use sandbox_core::dash::proto::*;
use serde_json::{Value, json};

fn parse(v: Value) -> Result<ClientMsg, ProtoError> {
    parse_client(v.to_string().as_bytes())
}

fn token_hex() -> String {
    (0u8..32).map(|b| format!("{b:02x}")).collect()
}

fn token_bytes() -> Vec<u8> {
    (0u8..32).collect()
}

/// A line without its newline, as JSON.
fn line_json(bytes: &[u8]) -> Value {
    assert_eq!(
        bytes.last(),
        Some(&b'\n'),
        "a message line ends in a newline"
    );
    let body = &bytes[..bytes.len() - 1];
    assert!(
        !body.contains(&b'\n'),
        "a message is exactly one line: {:?}",
        String::from_utf8_lossy(bytes)
    );
    serde_json::from_slice(body).expect("a message is JSON")
}

// ---------------------------------------------------------------------------------------------
// DASH-PROTO-001: client messages

// @spec DASH-PROTO-001
#[test]
fn proto_001_parses_hello() {
    let m = parse(json!({"type": "hello", "version": "1.0", "token": token_hex()})).unwrap();
    assert_eq!(
        m,
        ClientMsg::Hello {
            version: (1, 0),
            token: token_bytes(),
            role: Role::Dash
        }
    );
}

#[test]
fn proto_001_hello_accepts_uppercase_token_hex() {
    let m = parse(json!({"type": "hello", "version": "1.0", "token": token_hex().to_uppercase()}))
        .unwrap();
    assert_eq!(
        m,
        ClientMsg::Hello {
            version: (1, 0),
            token: token_bytes(),
            role: Role::Dash
        }
    );
}

#[test]
fn proto_001_hello_keeps_other_versions_for_the_session_to_refuse() {
    let m = parse(json!({"type": "hello", "version": "2.7", "token": token_hex()})).unwrap();
    assert_eq!(
        m,
        ClientMsg::Hello {
            version: (2, 7),
            token: token_bytes(),
            role: Role::Dash
        }
    );
}

#[test]
fn proto_001_hello_keeps_a_short_token_for_the_token_check() {
    let m = parse(json!({"type": "hello", "version": "1.0", "token": "abcd"})).unwrap();
    assert_eq!(
        m,
        ClientMsg::Hello {
            version: (1, 0),
            token: vec![0xab, 0xcd],
            role: Role::Dash
        }
    );
}

#[test]
fn proto_001_hello_rejects_malformed_versions() {
    for v in [
        json!("1"),
        json!("1.0.0"),
        json!("a.b"),
        json!("-1.0"),
        json!(1.0),
        json!(null),
        json!(""),
    ] {
        assert_eq!(
            parse(json!({"type": "hello", "version": v, "token": token_hex()})),
            Err(ProtoError::BadField("version")),
            "version {v}"
        );
    }
    assert_eq!(
        parse(json!({"type": "hello", "token": token_hex()})),
        Err(ProtoError::BadField("version"))
    );
}

#[test]
fn proto_001_hello_rejects_bad_tokens() {
    for t in [json!("xyz"), json!("abc"), json!(12), json!(null)] {
        assert_eq!(
            parse(json!({"type": "hello", "version": "1.0", "token": t})),
            Err(ProtoError::BadField("token")),
            "token {t}"
        );
    }
    assert_eq!(
        parse(json!({"type": "hello", "version": "1.0"})),
        Err(ProtoError::BadField("token"))
    );
}

#[test]
fn proto_001_parses_every_answer_choice() {
    let cases = [
        ("approve_once", Choice::ApproveOnce),
        ("allow_session", Choice::AllowSession),
        ("allowlist", Choice::Allowlist),
        ("deny", Choice::Deny),
    ];
    assert_eq!(cases.len(), 4);
    for (s, c) in cases {
        assert_eq!(
            parse(json!({"type": "answer", "prompt": 7, "choice": s})).unwrap(),
            ClientMsg::Answer {
                prompt: 7,
                choice: c
            },
            "{s}"
        );
    }
}

#[test]
fn proto_001_answer_accepts_prompt_ids_0_and_u64_max() {
    for id in [0u64, u64::MAX] {
        assert_eq!(
            parse(json!({"type": "answer", "prompt": id, "choice": "deny"})).unwrap(),
            ClientMsg::Answer {
                prompt: id,
                choice: Choice::Deny
            }
        );
    }
}

#[test]
fn proto_001_answer_rejects_bad_prompt_ids() {
    for p in [json!(-1), json!(1.5), json!("7"), json!(null)] {
        assert_eq!(
            parse(json!({"type": "answer", "prompt": p, "choice": "deny"})),
            Err(ProtoError::BadField("prompt")),
            "prompt {p}"
        );
    }
    assert_eq!(
        parse(json!({"type": "answer", "choice": "deny"})),
        Err(ProtoError::BadField("prompt"))
    );
}

#[test]
fn proto_001_answer_rejects_unknown_choices() {
    for c in [
        json!("always"),
        json!("o"),
        json!("APPROVE_ONCE"),
        json!(1),
        json!(null),
    ] {
        assert_eq!(
            parse(json!({"type": "answer", "prompt": 1, "choice": c})),
            Err(ProtoError::BadField("choice")),
            "choice {c}"
        );
    }
}

#[test]
fn proto_001_parses_rename_with_either_or_both_fields() {
    assert_eq!(
        parse(json!({"type": "rename", "name": "api"})).unwrap(),
        ClientMsg::Rename {
            name: Some("api".into()),
            desc: None
        }
    );
    assert_eq!(
        parse(json!({"type": "rename", "desc": "fixes the api"})).unwrap(),
        ClientMsg::Rename {
            name: None,
            desc: Some("fixes the api".into())
        }
    );
    assert_eq!(
        parse(json!({"type": "rename", "name": "api", "desc": ""})).unwrap(),
        ClientMsg::Rename {
            name: Some("api".into()),
            desc: Some(String::new())
        }
    );
}

#[test]
fn proto_001_rename_needs_a_field_of_string_type() {
    assert_eq!(
        parse(json!({"type": "rename"})),
        Err(ProtoError::BadField("name"))
    );
    assert_eq!(
        parse(json!({"type": "rename", "name": 3})),
        Err(ProtoError::BadField("name"))
    );
    assert_eq!(
        parse(json!({"type": "rename", "desc": ["x"]})),
        Err(ProtoError::BadField("desc"))
    );
}

#[test]
fn proto_001_parses_ack_and_flood_override() {
    assert_eq!(
        parse(json!({"type": "ack", "item": "burst:host:example.com"})).unwrap(),
        ClientMsg::Ack {
            item: "burst:host:example.com".into()
        }
    );
    assert_eq!(
        parse(json!({"type": "ack"})),
        Err(ProtoError::BadField("item"))
    );
    assert_eq!(
        parse(json!({"type": "flood_override"})).unwrap(),
        ClientMsg::FloodOverride
    );
}

#[test]
fn proto_001_ignores_unknown_fields() {
    assert_eq!(
        parse(json!({"type": "flood_override", "extra": {"x": 1}})).unwrap(),
        ClientMsg::FloodOverride
    );
}

#[test]
fn proto_001_refuses_unknown_and_server_types() {
    for t in ["approve", "welcome", "prompt.open", "error", "HELLO", ""] {
        assert_eq!(
            parse(json!({"type": t})),
            Err(ProtoError::UnknownType(t.into())),
            "type {t:?}"
        );
    }
}

#[test]
fn proto_001_refuses_a_missing_or_non_string_type() {
    assert_eq!(parse(json!({})), Err(ProtoError::BadField("type")));
    assert_eq!(parse(json!({"type": 1})), Err(ProtoError::BadField("type")));
    assert_eq!(
        parse(json!({"type": null})),
        Err(ProtoError::BadField("type"))
    );
}

#[test]
fn proto_001_refuses_json_that_is_not_an_object() {
    for v in ["[]", "1", "\"hello\"", "null", "true"] {
        assert_eq!(
            parse_client(v.as_bytes()),
            Err(ProtoError::NotObject),
            "{v}"
        );
    }
}

#[test]
fn proto_001_refuses_text_that_is_not_json() {
    for v in [
        &b"{"[..],
        b"hello",
        b"",
        b"{\"type\":\"ack\",\"item\":\"x\"} trailing",
    ] {
        assert_eq!(
            parse_client(v),
            Err(ProtoError::NotJson),
            "{:?}",
            String::from_utf8_lossy(v)
        );
    }
}

#[test]
fn proto_001_refuses_invalid_utf8() {
    let mut line = br#"{"type":"ack","item":""#.to_vec();
    line.extend([0xff, 0xfe]);
    line.extend(br#""}"#);
    assert_eq!(parse_client(&line), Err(ProtoError::NotJson));
}

#[test]
fn proto_001_accepts_a_line_of_exactly_64_kib() {
    let head = r#"{"type":"ack","item":""#;
    let tail = r#""}"#;
    let pad = MAX_LINE - head.len() - tail.len();
    let line = format!("{head}{}{tail}", "a".repeat(pad));
    assert_eq!(line.len(), 65_536);
    assert_eq!(
        parse_client(line.as_bytes()).unwrap(),
        ClientMsg::Ack {
            item: "a".repeat(pad)
        }
    );
}

#[test]
fn proto_001_refuses_a_line_one_byte_over_64_kib() {
    let head = r#"{"type":"ack","item":""#;
    let tail = r#""}"#;
    let pad = MAX_LINE - head.len() - tail.len() + 1;
    let line = format!("{head}{}{tail}", "a".repeat(pad));
    assert_eq!(line.len(), 65_537);
    assert_eq!(parse_client(line.as_bytes()), Err(ProtoError::TooLong));
}

#[test]
fn proto_001_size_is_checked_before_parsing() {
    // Over the limit and not JSON: the size wins, so a huge line is never parsed.
    let line = vec![b'x'; MAX_LINE + 10];
    assert_eq!(parse_client(&line), Err(ProtoError::TooLong));
}

#[test]
fn proto_001_client_messages_round_trip_as_single_lines() {
    let all = vec![
        ClientMsg::Hello {
            version: VERSION,
            token: token_bytes(),
            role: Role::Dash,
        },
        ClientMsg::Answer {
            prompt: 42,
            choice: Choice::AllowSession,
        },
        ClientMsg::Rename {
            name: Some("line\nbreak".into()),
            desc: Some("tab\there".into()),
        },
        ClientMsg::Rename {
            name: None,
            desc: Some("only a description".into()),
        },
        ClientMsg::Ack {
            item: "prompt:3".into(),
        },
        ClientMsg::FloodOverride,
    ];
    assert_eq!(all.len(), 6);
    for m in all {
        let bytes = encode_client(&m);
        let _ = line_json(&bytes);
        assert_eq!(parse_client(&bytes[..bytes.len() - 1]).unwrap(), m);
    }
}

#[test]
fn proto_001_encodes_hello_on_the_wire_as_specified() {
    let bytes = encode_client(&ClientMsg::Hello {
        version: (1, 0),
        token: token_bytes(),
        role: Role::Dash,
    });
    assert_eq!(
        line_json(&bytes),
        json!({"type": "hello", "version": "1.0", "token": token_hex(), "role": "dash"})
    );
}

#[test]
fn proto_001_encodes_answer_rename_ack_and_override_as_specified() {
    assert_eq!(
        line_json(&encode_client(&ClientMsg::Answer {
            prompt: 9,
            choice: Choice::Allowlist
        })),
        json!({"type": "answer", "prompt": 9, "choice": "allowlist"})
    );
    assert_eq!(
        line_json(&encode_client(&ClientMsg::Rename {
            name: Some("n".into()),
            desc: None
        })),
        json!({"type": "rename", "name": "n"})
    );
    assert_eq!(
        line_json(&encode_client(&ClientMsg::Ack {
            item: "flood".into()
        })),
        json!({"type": "ack", "item": "flood"})
    );
    assert_eq!(
        line_json(&encode_client(&ClientMsg::FloodOverride)),
        json!({"type": "flood_override"})
    );
}

// @spec DASH-ATT-019
#[test]
fn att_019_protocol_version_is_1_1() {
    // History (DASH-ATT-019) is protocol minor version 1: the version is 1.1.
    assert_eq!(VERSION, (1, 1));
    assert_eq!(MAX_LINE, 65_536);
}

// ---------------------------------------------------------------------------------------------
// DASH-PROTO-005: server messages

fn facts() -> Facts {
    Facts {
        session: "01MAKJ2BQRVWVTTW2DKAQWRT6G".into(),
        sigil: "K7QF".into(),
        name: "rustcli".into(),
        desc: "builds tmstat".into(),
        project: "/Users/dev/repo".into(),
        agent: "claude".into(),
        argc: 2,
        pid: 4121,
        start_ns: 1_766_000_000_000_000_000,
        interactive: false,
        detached: false,
    }
}

fn net_prompt() -> PromptInfo {
    PromptInfo {
        id: 3,
        kind: "network".into(),
        class: None,
        rules: vec![],
        host: "example.org".into(),
        port: 443,
        method: None,
        path: None,
        reasons: vec!["[builtin] domain not in allowlist".into()],
        details: vec![],
        remaining_ms: 299_500,
    }
}

fn action_prompt() -> PromptInfo {
    PromptInfo {
        id: 4,
        kind: "action".into(),
        class: Some("write".into()),
        rules: vec!["git-push-ci".into()],
        host: "github.com".into(),
        port: 443,
        method: Some("POST".into()),
        path: Some("/o/r.git/git-receive-pack".into()),
        reasons: vec!["[builtin] push changing CI definitions".into()],
        details: vec!["refs/heads/main against old: .github/workflows/ci.yml added".into()],
        remaining_ms: 1,
    }
}

fn all_server() -> Vec<ServerMsg> {
    vec![
        ServerMsg::Welcome {
            version: VERSION,
            facts: facts(),
            section: Section::Attention,
            detail: "thinking".into(),
            activity: Some(Section::Working),
            prompts: vec![net_prompt(), action_prompt()],
            attention: vec![AttentionItem {
                id: "prompt:3".into(),
                text: "asks to reach example.org".into(),
            }],
            feed: vec![
                FeedEntry {
                    time_ns: 5,
                    kind: FeedKind::Denial {
                        host: "gist.github.com".into(),
                        rule: Some("github-gists".into()),
                        reason: "gate_denied:github-gists".into(),
                        plain: "rule github-gists refuses it".into(),
                    },
                },
                FeedEntry {
                    time_ns: 6,
                    kind: FeedKind::Guard {
                        kind: "quarantine".into(),
                        path: ".git/hooks/pre-push".into(),
                        shared: true,
                    },
                },
            ],
        },
        ServerMsg::PromptOpen(net_prompt()),
        ServerMsg::PromptClose {
            id: 3,
            outcome: "approve_once".into(),
            via: Via::Dash,
        },
        ServerMsg::Feed(FeedEntry {
            time_ns: 7,
            kind: FeedKind::Denial {
                host: "example.org".into(),
                rule: None,
                reason: "not_allowlisted".into(),
                plain: "the host isn't allowed in this session".into(),
            },
        }),
        ServerMsg::Status {
            section: Section::Working,
            detail: "running: cargo (2m10s)".into(),
            activity: Some(Section::Working),
            attention: vec![],
        },
        ServerMsg::Status {
            section: Section::Idle,
            detail: String::new(),
            activity: Some(Section::Idle),
            attention: vec![],
        },
        // From a muzzle that doesn't send activity.
        ServerMsg::Status {
            section: Section::Attention,
            detail: String::new(),
            activity: None,
            attention: vec![AttentionItem {
                id: "guard:1".into(),
                text: "quarantined: .git/hooks/pre-commit".into(),
            }],
        },
        ServerMsg::Renamed {
            name: "api".into(),
            desc: "".into(),
        },
        ServerMsg::Ended {
            exit: 3,
            summary: Summary {
                allowed: 240,
                denied: 11,
                prompts: 6,
                guard: None,
            },
        },
        ServerMsg::Error {
            code: "closed".into(),
            message: "prompt 3 is already answered".into(),
        },
    ]
}

// @spec DASH-PROTO-005
#[test]
fn proto_005_server_messages_round_trip_as_single_lines() {
    let all = all_server();
    assert_eq!(all.len(), 10);
    for m in all {
        let bytes = encode_server(&m);
        let _ = line_json(&bytes);
        assert_eq!(parse_server(&bytes[..bytes.len() - 1]).unwrap(), m);
    }
}

#[test]
fn proto_005_welcome_on_the_wire() {
    let ServerMsg::Welcome { .. } = &all_server()[0] else {
        unreachable!()
    };
    let v = line_json(&encode_server(&all_server()[0]));
    assert_eq!(
        v,
        json!({
            "type": "welcome",
            "version": "1.1",
            "facts": {
                "session": "01MAKJ2BQRVWVTTW2DKAQWRT6G", "sigil": "K7QF", "name": "rustcli",
                "desc": "builds tmstat", "project": "/Users/dev/repo", "agent": "claude",
                "argc": 2, "pid": 4121, "start_ns": 1_766_000_000_000_000_000u64, "interactive": false,
                "detached": false
            },
            "section": "attention",
            "detail": "thinking",
            "activity": "working",
            "prompts": [
                {"id": 3, "kind": "network", "class": null, "rules": [], "host": "example.org",
                 "port": 443, "method": null, "path": null,
                 "reasons": ["[builtin] domain not in allowlist"], "details": [], "remaining_ms": 299_500},
                {"id": 4, "kind": "action", "class": "write", "rules": ["git-push-ci"],
                 "host": "github.com", "port": 443, "method": "POST",
                 "path": "/o/r.git/git-receive-pack",
                 "reasons": ["[builtin] push changing CI definitions"],
                 "details": ["refs/heads/main against old: .github/workflows/ci.yml added"],
                 "remaining_ms": 1}
            ],
            "attention": [{"id": "prompt:3", "text": "asks to reach example.org"}],
            "feed": [
                {"time_ns": 5, "kind": "denial", "host": "gist.github.com", "rule": "github-gists",
                 "reason": "gate_denied:github-gists", "plain": "rule github-gists refuses it"},
                {"time_ns": 6, "kind": "guard", "event": "quarantine",
                 "path": ".git/hooks/pre-push", "shared": true}
            ]
        })
    );
}

#[test]
fn proto_005_prompt_close_status_renamed_ended_error_on_the_wire() {
    let s = all_server();
    assert_eq!(
        line_json(&encode_server(&s[2])),
        json!({"type": "prompt.close", "id": 3, "outcome": "approve_once", "via": "dash"})
    );
    assert_eq!(
        line_json(&encode_server(&s[4])),
        json!({"type": "status", "section": "working", "detail": "running: cargo (2m10s)", "activity": "working", "attention": []})
    );
    assert_eq!(
        line_json(&encode_server(&s[5])),
        json!({"type": "status", "section": "idle", "detail": "", "activity": "idle", "attention": []})
    );
    // No activity: the key is left out, as an older muzzle sends it.
    assert_eq!(
        line_json(&encode_server(&s[6])),
        json!({"type": "status", "section": "attention", "detail": "",
               "attention": [{"id": "guard:1", "text": "quarantined: .git/hooks/pre-commit"}]})
    );
    assert_eq!(
        line_json(&encode_server(&s[7])),
        json!({"type": "renamed", "name": "api", "desc": ""})
    );
    assert_eq!(
        line_json(&encode_server(&s[8])),
        json!({"type": "ended", "exit": 3, "summary": {"allowed": 240, "denied": 11, "prompts": 6}})
    );
    assert_eq!(
        line_json(&encode_server(&s[9])),
        json!({"type": "error", "code": "closed", "message": "prompt 3 is already answered"})
    );
}

#[test]
fn proto_005_prompt_open_and_feed_on_the_wire() {
    let s = all_server();
    assert_eq!(
        line_json(&encode_server(&s[1])),
        json!({"type": "prompt.open", "id": 3, "kind": "network", "class": null, "rules": [],
               "host": "example.org", "port": 443, "method": null, "path": null,
               "reasons": ["[builtin] domain not in allowlist"], "details": [],
               "remaining_ms": 299_500})
    );
    assert_eq!(
        line_json(&encode_server(&s[3])),
        json!({"type": "feed", "time_ns": 7, "kind": "denial", "host": "example.org",
               "rule": null, "reason": "not_allowlisted",
               "plain": "the host isn't allowed in this session"})
    );
}

#[test]
fn proto_005_every_via_value_encodes() {
    for (via, s) in [
        (Via::Terminal, "terminal"),
        (Via::Dash, "dash"),
        (Via::System, "system"),
    ] {
        let v = line_json(&encode_server(&ServerMsg::PromptClose {
            id: 1,
            outcome: "timeout".into(),
            via,
        }));
        assert_eq!(v["via"], json!(s));
    }
}

#[test]
fn proto_005_parse_server_refuses_client_types_and_oversize() {
    assert_eq!(
        parse_server(br#"{"type":"hello","version":"1.0","token":"00"}"#),
        Err(ProtoError::UnknownType("hello".into()))
    );
    let long = vec![b' '; MAX_LINE + 1];
    assert_eq!(parse_server(&long), Err(ProtoError::TooLong));
}

#[test]
fn proto_005_strings_with_newlines_stay_on_one_line() {
    let m = ServerMsg::Renamed {
        name: "a\nb".into(),
        desc: "c\r\nd".into(),
    };
    let bytes = encode_server(&m);
    assert_eq!(bytes.iter().filter(|b| **b == b'\n').count(), 1);
    assert_eq!(parse_server(&bytes[..bytes.len() - 1]).unwrap(), m);
}

// ---------------------------------------------------------------------------------------------
// DASH-PROTO-001 / -007, DASH-ATT, DASH-STOP: the attach and stop messages and hello's role.
// Terminal bytes travel as standard base64 with padding (RFC 4648 §4): "hi" is "aGk=".

// @spec DASH-PROTO-007
#[test]
fn proto_007_hello_without_a_role_is_a_dash() {
    let m = parse(json!({"type": "hello", "version": "1.0", "token": token_hex()})).unwrap();
    assert_eq!(
        m,
        ClientMsg::Hello {
            version: (1, 0),
            token: token_bytes(),
            role: Role::Dash
        }
    );
}

#[test]
fn proto_007_hello_with_role_dash_or_watch() {
    for (r, want) in [("dash", Role::Dash), ("watch", Role::Watch)] {
        let m = parse(json!({"type": "hello", "version": "1.0", "token": token_hex(), "role": r}))
            .unwrap();
        assert_eq!(
            m,
            ClientMsg::Hello {
                version: (1, 0),
                token: token_bytes(),
                role: want
            },
            "role {r}"
        );
    }
}

#[test]
fn proto_007_hello_with_an_unknown_or_non_string_role_is_refused() {
    for r in [
        json!("observer"),
        json!("Watch"),
        json!(""),
        json!(1),
        json!(null),
        json!(["watch"]),
    ] {
        assert_eq!(
            parse(json!({"type": "hello", "version": "1.0", "token": token_hex(), "role": r})),
            Err(ProtoError::BadField("role")),
            "role {r}"
        );
    }
}

#[test]
fn proto_007_hello_encodes_its_role() {
    for (role, r) in [(Role::Dash, "dash"), (Role::Watch, "watch")] {
        let v = line_json(&encode_client(&ClientMsg::Hello {
            version: (1, 0),
            token: token_bytes(),
            role,
        }));
        assert_eq!(
            v,
            json!({"type": "hello", "version": "1.0", "token": token_hex(), "role": r})
        );
    }
}

// @spec DASH-PROTO-001, DASH-STOP-001
#[test]
fn proto_001_parses_stop_and_detach() {
    assert_eq!(parse(json!({"type": "stop"})).unwrap(), ClientMsg::Stop);
    assert_eq!(parse(json!({"type": "detach"})).unwrap(), ClientMsg::Detach);
}

// @spec DASH-PROTO-001, DASH-ATT-001
#[test]
fn proto_001_parses_attach_and_resize_sizes() {
    assert_eq!(
        parse(json!({"type": "attach", "cols": 120, "rows": 39})).unwrap(),
        ClientMsg::Attach {
            cols: 120,
            rows: 39,
            history_from: None
        }
    );
    assert_eq!(
        parse(json!({"type": "resize", "cols": 80, "rows": 23})).unwrap(),
        ClientMsg::Resize { cols: 80, rows: 23 }
    );
    // The wire takes any size a u16 holds; clamping is the session's (DASH-ATT-001).
    assert_eq!(
        parse(json!({"type": "attach", "cols": 0, "rows": 65535})).unwrap(),
        ClientMsg::Attach {
            cols: 0,
            rows: 65535,
            history_from: None
        }
    );
}

#[test]
fn proto_001_refuses_attach_and_resize_with_bad_sizes() {
    for (t, k, v) in [
        ("attach", "cols", json!(-1)),
        ("attach", "rows", json!(65536)),
        ("attach", "cols", json!(1.5)),
        ("attach", "rows", json!("24")),
        ("resize", "cols", json!(null)),
        ("resize", "rows", json!(true)),
    ] {
        let mut o = json!({"type": t, "cols": 80, "rows": 24});
        o[k] = v.clone();
        assert_eq!(
            parse(o),
            Err(ProtoError::BadField(if k == "cols" {
                "cols"
            } else {
                "rows"
            })),
            "{t} {k}={v}"
        );
    }
    assert_eq!(
        parse(json!({"type": "attach", "rows": 24})),
        Err(ProtoError::BadField("cols"))
    );
    assert_eq!(
        parse(json!({"type": "resize", "cols": 80})),
        Err(ProtoError::BadField("rows"))
    );
}

// @spec DASH-PROTO-001, DASH-ATT-003
#[test]
fn proto_001_in_decodes_base64_exactly() {
    assert_eq!(
        parse(json!({"type": "in", "data": "aGk="})).unwrap(),
        ClientMsg::In(b"hi".to_vec())
    );
    // Every byte value survives, NUL, ESC and 0xff included.
    let all: Vec<u8> = (0u8..=255).collect();
    let b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t/g4eLj5OXm5+jp6uvs7e7v8PHy8/T19vf4+fr7/P3+/w==";
    assert_eq!(
        parse(json!({"type": "in", "data": b64})).unwrap(),
        ClientMsg::In(all)
    );
    // Empty input is a valid (if useless) message.
    assert_eq!(
        parse(json!({"type": "in", "data": ""})).unwrap(),
        ClientMsg::In(vec![])
    );
}

#[test]
fn proto_001_in_refuses_data_that_is_not_standard_base64() {
    for d in [
        json!("aGk"),   // missing padding
        json!("aG k="), // a space
        json!("aGk=="), // too much padding
        json!("a-_k"),  // URL-safe alphabet
        json!("@@@@"),
        json!(5),
        json!(null),
    ] {
        assert_eq!(
            parse(json!({"type": "in", "data": d})),
            Err(ProtoError::BadField("data")),
            "data {d}"
        );
    }
    assert_eq!(
        parse(json!({"type": "in"})),
        Err(ProtoError::BadField("data"))
    );
}

#[test]
fn proto_001_new_client_messages_round_trip_as_single_lines() {
    let all = vec![
        ClientMsg::Stop,
        ClientMsg::Attach {
            cols: 500,
            rows: 200,
            history_from: None,
        },
        ClientMsg::In(b"\x1b[A\r\n\x00\xff".to_vec()),
        ClientMsg::In(vec![]),
        ClientMsg::Resize { cols: 2, rows: 1 },
        ClientMsg::Detach,
        ClientMsg::Hello {
            version: (1, 0),
            token: token_bytes(),
            role: Role::Watch,
        },
    ];
    assert_eq!(all.len(), 7);
    for m in &all {
        let line = encode_client(m);
        let _ = line_json(&line);
        assert_eq!(&parse_client(&line[..line.len() - 1]).unwrap(), m);
    }
}

#[test]
fn proto_001_new_client_messages_on_the_wire() {
    assert_eq!(
        line_json(&encode_client(&ClientMsg::Stop)),
        json!({"type": "stop"})
    );
    assert_eq!(
        line_json(&encode_client(&ClientMsg::Detach)),
        json!({"type": "detach"})
    );
    assert_eq!(
        line_json(&encode_client(&ClientMsg::Attach {
            cols: 120,
            rows: 39,
            history_from: None,
        })),
        json!({"type": "attach", "cols": 120, "rows": 39})
    );
    assert_eq!(
        line_json(&encode_client(&ClientMsg::Resize { cols: 80, rows: 23 })),
        json!({"type": "resize", "cols": 80, "rows": 23})
    );
    assert_eq!(
        line_json(&encode_client(&ClientMsg::In(b"hi".to_vec()))),
        json!({"type": "in", "data": "aGk="})
    );
}

// @spec DASH-ATT-001, DASH-ATT-003, DASH-ATT-008
#[test]
fn att_server_messages_on_the_wire() {
    assert_eq!(
        line_json(&encode_server(&ServerMsg::Attached {
            cols: 120,
            rows: 39,
            history: None,
        })),
        json!({"type": "attached", "cols": 120, "rows": 39})
    );
    assert_eq!(
        line_json(&encode_server(&ServerMsg::Out(b"hi".to_vec()))),
        json!({"type": "out", "data": "aGk="})
    );
    for (reason, exit, want) in [
        (
            "client",
            None,
            json!({"type": "detached", "reason": "client"}),
        ),
        (
            "taken_over",
            None,
            json!({"type": "detached", "reason": "taken_over"}),
        ),
        (
            "ended",
            Some(3),
            json!({"type": "detached", "reason": "ended", "exit": 3}),
        ),
        (
            "ended",
            Some(143),
            json!({"type": "detached", "reason": "ended", "exit": 143}),
        ),
    ] {
        assert_eq!(
            line_json(&encode_server(&ServerMsg::Detached {
                reason: reason.into(),
                exit
            })),
            want
        );
    }
}

#[test]
fn att_server_messages_round_trip() {
    let all = vec![
        ServerMsg::Attached {
            cols: 2,
            rows: 1,
            history: None,
        },
        ServerMsg::Out((0u8..=255).collect()),
        ServerMsg::Out(vec![]),
        ServerMsg::Detached {
            reason: "client".into(),
            exit: None,
        },
        ServerMsg::Detached {
            reason: "ended".into(),
            exit: Some(0),
        },
    ];
    assert_eq!(all.len(), 5);
    for m in &all {
        let line = encode_server(m);
        assert_eq!(&parse_server(&line[..line.len() - 1]).unwrap(), m);
    }
}

#[test]
fn att_out_of_16_kib_is_one_line_under_the_64_kib_limit() {
    // DASH-ATT-003 caps `out` at 16 KiB of terminal bytes: base64 makes that 21 848 bytes, well
    // inside MAX_LINE whatever the bytes are.
    let line = encode_server(&ServerMsg::Out(vec![0xff; 16 * 1024]));
    assert!(line.len() < MAX_LINE, "{}", line.len());
    assert_eq!(line_json(&line)["data"].as_str().unwrap().len(), 21_848);
}

// @spec DASH-REG-004
#[test]
fn reg_004_facts_carry_detached() {
    let ServerMsg::Welcome { facts, .. } = &all_server()[0] else {
        unreachable!()
    };
    let mut f = facts.clone();
    f.detached = true;
    assert_eq!(facts_value(&f)["detached"], json!(true));
    let o = facts_value(&f);
    assert_eq!(facts_from(o.as_object().unwrap()).unwrap(), f);
}

#[test]
fn reg_004_facts_from_an_older_session_without_detached_read_as_not_detached() {
    let ServerMsg::Welcome { facts, .. } = &all_server()[0] else {
        unreachable!()
    };
    let mut o = facts_value(facts);
    o.as_object_mut().unwrap().remove("detached");
    let f = facts_from(o.as_object().unwrap()).unwrap();
    assert!(!f.detached);
    assert_eq!(f, *facts);
}

#[test]
fn reg_004_facts_with_a_non_bool_detached_are_refused() {
    let ServerMsg::Welcome { facts, .. } = &all_server()[0] else {
        unreachable!()
    };
    let mut o = facts_value(facts);
    o["detached"] = json!("yes");
    assert_eq!(
        facts_from(o.as_object().unwrap()),
        Err(ProtoError::BadField("detached"))
    );
}

// @spec DASH-PROTO-005, GATE-GRD-026
#[test]
fn proto_005_ended_carries_guard_counts_only_when_the_guard_acted() {
    let with = ServerMsg::Ended {
        exit: 0,
        summary: Summary {
            allowed: 1,
            denied: 2,
            prompts: 3,
            guard: Some(GuardCounts {
                quarantined: 4,
                reverted: 1,
            }),
        },
    };
    assert_eq!(
        line_json(&encode_server(&with)),
        json!({"type": "ended", "exit": 0, "summary": {"allowed": 1, "denied": 2, "prompts": 3,
               "guard": {"quarantined": 4, "reverted": 1}}})
    );
    let line = encode_server(&with);
    assert_eq!(parse_server(&line[..line.len() - 1]).unwrap(), with);
    let without = ServerMsg::Ended {
        exit: 0,
        summary: Summary {
            allowed: 1,
            denied: 2,
            prompts: 3,
            guard: None,
        },
    };
    let v = line_json(&encode_server(&without));
    assert!(v["summary"].get("guard").is_none(), "no guard key: {v}");
    let line = encode_server(&without);
    assert_eq!(parse_server(&line[..line.len() - 1]).unwrap(), without);
}

#[test]
fn proto_005_a_bad_guard_object_is_refused() {
    for g in [
        json!(1),
        json!({"quarantined": -1, "reverted": 0}),
        json!({"quarantined": 1}),
        json!(null),
    ] {
        let line = json!({"type": "ended", "exit": 0,
                          "summary": {"allowed": 0, "denied": 0, "prompts": 0, "guard": g}})
        .to_string();
        assert_eq!(
            parse_server(line.as_bytes()),
            Err(ProtoError::BadField("guard")),
            "guard {g}"
        );
    }
}

// @spec DASH-STAT-007, DASH-PROTO-005
#[test]
fn stat_007_activity_on_the_wire_parses_and_is_optional() {
    let parse = |j: serde_json::Value| parse_server(j.to_string().as_bytes());
    let base = json!({"type": "status", "section": "attention", "detail": "", "attention": []});
    for (v, want) in [
        ("working", Some(Section::Working)),
        ("idle", Some(Section::Idle)),
    ] {
        let mut j = base.clone();
        j["activity"] = json!(v);
        let ServerMsg::Status { activity, .. } = parse(j).unwrap() else {
            unreachable!()
        };
        assert_eq!(activity, want, "{v}");
    }
    // Absent (an older muzzle) and null: none.
    let ServerMsg::Status { activity, .. } = parse(base.clone()).unwrap() else {
        unreachable!()
    };
    assert_eq!(activity, None);
    let mut j = base.clone();
    j["activity"] = serde_json::Value::Null;
    let ServerMsg::Status { activity, .. } = parse(j).unwrap() else {
        unreachable!()
    };
    assert_eq!(activity, None);
    // Activity is never attention, and any other value is a protocol error, like a bad section.
    for bad in [
        json!("attention"),
        json!("busy"),
        json!(""),
        json!(1),
        json!(["idle"]),
    ] {
        let mut j = base.clone();
        j["activity"] = bad.clone();
        assert!(parse(j).is_err(), "{bad}");
    }
    // The same in welcome.
    let mut w = line_json(&encode_server(&all_server()[0]));
    w["activity"] = json!("idle");
    let ServerMsg::Welcome { activity, .. } = parse(w.clone()).unwrap() else {
        unreachable!()
    };
    assert_eq!(activity, Some(Section::Idle));
    w.as_object_mut().unwrap().remove("activity");
    let ServerMsg::Welcome { activity, .. } = parse(w.clone()).unwrap() else {
        unreachable!()
    };
    assert_eq!(activity, None);
    w["activity"] = json!("attention");
    assert!(parse(w).is_err());
}

// @spec DASH-STAT-007
#[test]
fn stat_007_an_encoder_never_sends_attention_as_activity() {
    // A sender holding Some(Attention) (a bug) must not put it on the wire: it is left out.
    let m = ServerMsg::Status {
        section: Section::Attention,
        detail: String::new(),
        activity: Some(Section::Attention),
        attention: vec![],
    };
    let v = line_json(&encode_server(&m));
    assert!(v.get("activity").is_none(), "{v}");
}

// @spec DASH-STAT-007, DASH-PROTO-004
#[test]
fn stat_007_welcome_without_activity_leaves_the_key_out() {
    for act in [None, Some(Section::Attention)] {
        let ServerMsg::Welcome {
            version,
            facts,
            section,
            detail,
            prompts,
            attention,
            feed,
            ..
        } = all_server().remove(0)
        else {
            unreachable!()
        };
        let m = ServerMsg::Welcome {
            version,
            facts,
            section,
            detail,
            activity: act,
            prompts,
            attention,
            feed,
        };
        let v = line_json(&encode_server(&m));
        assert!(v.get("activity").is_none(), "{act:?}: {v}");
        if act.is_none() {
            let b = encode_server(&m);
            assert_eq!(parse_server(&b[..b.len() - 1]).unwrap(), m, "round trip");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-019, -020: history on the wire

/// An `attach` of 80 × 24 with `history_from` set to `v`.
fn attach_with(v: Value) -> Result<ClientMsg, ProtoError> {
    parse(json!({"type": "attach", "cols": 80, "rows": 24, "history_from": v}))
}

fn attach_from(n: Option<u64>) -> ClientMsg {
    ClientMsg::Attach {
        cols: 80,
        rows: 24,
        history_from: n,
    }
}

fn server(v: Value) -> Result<ServerMsg, ProtoError> {
    parse_server(v.to_string().as_bytes())
}

fn wire_server(m: &ServerMsg) -> Value {
    line_json(&encode_server(m))
}

fn round_trip_server(m: &ServerMsg) -> ServerMsg {
    let line = encode_server(m);
    parse_server(&line[..line.len() - 1]).unwrap()
}

fn round_trip_client(m: &ClientMsg) -> ClientMsg {
    let line = encode_client(m);
    assert_eq!(line.last(), Some(&b'\n'));
    assert!(!line[..line.len() - 1].contains(&b'\n'));
    parse_client(&line[..line.len() - 1]).unwrap()
}

// @spec DASH-ATT-019
#[test]
fn att_019_attach_parses_history_from_0_through_u64_max() {
    for n in [0u64, 1, 999, 1000, 4096, 1 << 53, u64::MAX - 1, u64::MAX] {
        assert_eq!(attach_with(json!(n)).unwrap(), attach_from(Some(n)), "{n}");
    }
    // The largest value, as raw text on the wire.
    let raw = br#"{"type":"attach","cols":80,"rows":24,"history_from":18446744073709551615}"#;
    assert_eq!(parse_client(raw).unwrap(), attach_from(Some(u64::MAX)));
}

// @spec DASH-ATT-019, DASH-ATT-024
#[test]
fn att_019_attach_without_history_from_is_an_old_client_wanting_none() {
    assert_eq!(
        parse(json!({"type": "attach", "cols": 80, "rows": 24})).unwrap(),
        attach_from(None)
    );
}

// @spec DASH-ATT-019
#[test]
fn att_019_attach_refuses_a_history_from_that_is_not_a_non_negative_integer() {
    for bad in [
        json!(-1),
        json!(i64::MIN),
        json!(1.5),
        json!(1.0),
        json!(0.0),
        json!(1e3),
        json!("5"),
        json!(""),
        json!(null),
        json!(true),
        json!(false),
        json!([0]),
        json!({"n": 0}),
    ] {
        assert_eq!(
            attach_with(bad.clone()),
            Err(ProtoError::BadField("history_from")),
            "{bad}"
        );
    }
    // One past u64::MAX and an exponent form, as raw text: not a u64.
    for raw in [
        r#"{"type":"attach","cols":80,"rows":24,"history_from":18446744073709551616}"#,
        r#"{"type":"attach","cols":80,"rows":24,"history_from":1E2}"#,
        r#"{"type":"attach","cols":80,"rows":24,"history_from":-0.5}"#,
    ] {
        assert_eq!(
            parse_client(raw.as_bytes()),
            Err(ProtoError::BadField("history_from")),
            "{raw}"
        );
    }
}

// @spec DASH-ATT-019
#[test]
fn att_019_attach_with_history_from_still_checks_its_sizes() {
    assert_eq!(
        parse(json!({"type": "attach", "cols": -1, "rows": 24, "history_from": 0})),
        Err(ProtoError::BadField("cols"))
    );
    assert_eq!(
        parse(json!({"type": "attach", "cols": 80, "history_from": 0})),
        Err(ProtoError::BadField("rows"))
    );
}

// @spec DASH-ATT-019
#[test]
fn att_019_attach_ignores_unknown_extra_fields() {
    assert_eq!(
        parse(
            json!({"type": "attach", "cols": 80, "rows": 24, "history_from": 3,
                     "history_to": 9, "x": [1, 2]})
        )
        .unwrap(),
        attach_from(Some(3))
    );
}

// @spec DASH-ATT-019
#[test]
fn att_019_attach_encodes_history_from_only_when_given() {
    assert_eq!(
        line_json(&encode_client(&ClientMsg::Attach {
            cols: 120,
            rows: 39,
            history_from: Some(0)
        })),
        json!({"type": "attach", "cols": 120, "rows": 39, "history_from": 0})
    );
    assert_eq!(
        line_json(&encode_client(&ClientMsg::Attach {
            cols: 120,
            rows: 39,
            history_from: Some(1499)
        })),
        json!({"type": "attach", "cols": 120, "rows": 39, "history_from": 1499})
    );
    let max = encode_client(&ClientMsg::Attach {
        cols: 2,
        rows: 1,
        history_from: Some(u64::MAX),
    });
    assert_eq!(
        line_json(&max),
        json!({"type": "attach", "cols": 2, "rows": 1, "history_from": u64::MAX})
    );
    assert!(
        String::from_utf8(max)
            .unwrap()
            .contains("18446744073709551615"),
        "u64::MAX is written as an integer"
    );
    // None: the key is left out, so an old session sees the attach it knows.
    let none = line_json(&encode_client(&attach_from(None)));
    assert_eq!(none, json!({"type": "attach", "cols": 80, "rows": 24}));
    assert!(none.get("history_from").is_none());
}

// @spec DASH-ATT-019
#[test]
fn att_019_attach_round_trips_with_and_without_history_from() {
    for n in [None, Some(0), Some(1), Some(1499), Some(u64::MAX)] {
        let m = attach_from(n);
        assert_eq!(round_trip_client(&m), m, "{n:?}");
    }
}

// @spec DASH-ATT-019
#[test]
fn att_019_attached_carries_the_history_range_when_given() {
    let m = ServerMsg::Attached {
        cols: 120,
        rows: 39,
        history: Some(HistRange {
            oldest: 499,
            next: 1499,
        }),
    };
    assert_eq!(
        wire_server(&m),
        json!({"type": "attached", "cols": 120, "rows": 39,
               "history": {"oldest": 499, "next": 1499}})
    );
    assert_eq!(round_trip_server(&m), m);
    for (o, n) in [(0, 0), (0, 1000), (7, 7), (u64::MAX, u64::MAX)] {
        let m = ServerMsg::Attached {
            cols: 2,
            rows: 1,
            history: Some(HistRange { oldest: o, next: n }),
        };
        assert_eq!(
            wire_server(&m),
            json!({"type": "attached", "cols": 2, "rows": 1,
                   "history": {"oldest": o, "next": n}}),
            "{o} {n}"
        );
        assert_eq!(round_trip_server(&m), m, "{o} {n}");
    }
    // Parsed from the wire as a client sees it, extra fields ignored.
    assert_eq!(
        server(json!({"type": "attached", "cols": 80, "rows": 24,
                      "history": {"oldest": 3, "next": 9, "x": 1}, "y": true}))
        .unwrap(),
        ServerMsg::Attached {
            cols: 80,
            rows: 24,
            history: Some(HistRange { oldest: 3, next: 9 })
        }
    );
}

// @spec DASH-ATT-019, DASH-ATT-024
#[test]
fn att_019_attached_without_history_leaves_the_key_out_and_parses_as_none() {
    let m = ServerMsg::Attached {
        cols: 80,
        rows: 24,
        history: None,
    };
    let v = wire_server(&m);
    assert_eq!(v, json!({"type": "attached", "cols": 80, "rows": 24}));
    assert!(v.get("history").is_none());
    assert_eq!(round_trip_server(&m), m);
    // A session from before 1.1 sends no history: none.
    assert_eq!(
        server(json!({"type": "attached", "cols": 80, "rows": 24})).unwrap(),
        m
    );
}

// @spec DASH-ATT-019
#[test]
fn att_019_attached_refuses_a_bad_history_object() {
    for bad in [
        json!(1),
        json!("0-9"),
        json!([0, 9]),
        json!(true),
        json!({}),
        json!({"oldest": 1}),
        json!({"next": 1}),
        json!({"oldest": -1, "next": 0}),
        json!({"oldest": 0, "next": -1}),
        json!({"oldest": 1.5, "next": 2}),
        json!({"oldest": 1, "next": 2.5}),
        json!({"oldest": "1", "next": 2}),
        json!({"oldest": null, "next": 2}),
    ] {
        assert_eq!(
            server(json!({"type": "attached", "cols": 80, "rows": 24, "history": bad.clone()})),
            Err(ProtoError::BadField("history")),
            "{bad}"
        );
    }
}

// @spec DASH-ATT-019, DASH-ATT-020
#[test]
fn att_019_history_lines_on_the_wire() {
    let m = ServerMsg::History(History::Lines {
        from: 7,
        lines: vec![b"a".to_vec(), vec![], b"\x1b[1mx".to_vec()],
    });
    assert_eq!(
        wire_server(&m),
        json!({"type": "history", "from": 7, "lines": ["YQ==", "", "G1sxbXg="]})
    );
    assert_eq!(round_trip_server(&m), m);
    // An empty batch and the extreme numbers keep their exact shape.
    let m = ServerMsg::History(History::Lines {
        from: 0,
        lines: vec![],
    });
    assert_eq!(
        wire_server(&m),
        json!({"type": "history", "from": 0, "lines": []})
    );
    assert_eq!(round_trip_server(&m), m);
    let m = ServerMsg::History(History::Lines {
        from: u64::MAX,
        lines: vec![b"z".to_vec()],
    });
    assert_eq!(
        wire_server(&m),
        json!({"type": "history", "from": u64::MAX, "lines": ["eg=="]})
    );
    assert_eq!(round_trip_server(&m), m);
}

// @spec DASH-ATT-020
#[test]
fn att_020_history_cleared_on_the_wire() {
    let m = ServerMsg::History(History::Cleared);
    let v = wire_server(&m);
    assert_eq!(v, json!({"type": "history", "cleared": true}));
    assert_eq!(
        v.as_object().unwrap().len(),
        2,
        "only type and cleared: {v}"
    );
    assert_eq!(round_trip_server(&m), m);
    assert_eq!(
        server(json!({"type": "history", "cleared": true, "x": 1})).unwrap(),
        m,
        "extra fields are ignored"
    );
}

// @spec DASH-ATT-019
#[test]
fn att_019_history_lines_carry_arbitrary_bytes_exactly() {
    // Every byte value, a long line, invalid UTF-8 and an empty line: base64 keeps them all.
    let lines = vec![
        (0u8..=255).collect::<Vec<u8>>(),
        vec![0xff; 32 * 1024],
        b"\xc3\x28\xa0\xa1\x00\n\r".to_vec(),
        vec![],
        "日本語 e\u{301} 🙂".as_bytes().to_vec(),
    ];
    let m = ServerMsg::History(History::Lines {
        from: 41,
        lines: lines.clone(),
    });
    let v = wire_server(&m);
    let wire: Vec<&str> = v["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    use base64::Engine;
    let std = base64::engine::general_purpose::STANDARD;
    assert_eq!(wire.len(), lines.len());
    for (w, l) in wire.iter().zip(&lines) {
        assert_eq!(*w, std.encode(l), "standard base64 with padding");
    }
    assert_eq!(round_trip_server(&m), m);
}

// @spec DASH-ATT-019
#[test]
fn att_019_a_thousand_line_batch_round_trips_in_order() {
    let lines: Vec<Vec<u8>> = (0..1000)
        .map(|n| format!("line {n:04}").into_bytes())
        .collect();
    let m = ServerMsg::History(History::Lines {
        from: 499,
        lines: lines.clone(),
    });
    let line = encode_server(&m);
    assert!(line.len() < MAX_LINE, "{}", line.len());
    assert_eq!(
        round_trip_server(&m),
        ServerMsg::History(History::Lines { from: 499, lines })
    );
}

// @spec DASH-ATT-019, DASH-ATT-020
#[test]
fn att_019_history_refuses_bad_fields() {
    let lines_err =
        |v: Value| assert_eq!(server(v.clone()), Err(ProtoError::BadField("lines")), "{v}");
    for bad in [
        json!("YQ=="),
        json!([1]),
        json!([null]),
        json!(["not base64!"]),
        json!(["YQ"]),
        json!(["-_8="]),
        json!(["YQ==", 5]),
        json!({"0": "YQ=="}),
        json!(null),
    ] {
        lines_err(json!({"type": "history", "from": 0, "lines": bad}));
    }
    for bad in [json!(-1), json!(1.5), json!("1"), json!(null), json!([1])] {
        assert_eq!(
            server(json!({"type": "history", "from": bad.clone(), "lines": ["YQ=="]})),
            Err(ProtoError::BadField("from")),
            "{bad}"
        );
    }
    assert_eq!(
        server(json!({"type": "history", "lines": ["YQ=="]})),
        Err(ProtoError::BadField("from"))
    );
    for bad in [json!(false), json!("true"), json!(1), json!(null)] {
        assert_eq!(
            server(json!({"type": "history", "cleared": bad.clone()})),
            Err(ProtoError::BadField("cleared")),
            "{bad}"
        );
    }
    // Neither lines nor cleared: a protocol error (which field it names is not part of the
    // contract).
    assert!(
        matches!(
            server(json!({"type": "history"})),
            Err(ProtoError::BadField(_))
        ),
        "{:?}",
        server(json!({"type": "history"}))
    );
}

// @spec DASH-ATT-019
#[test]
fn att_019_history_is_a_server_message_only() {
    // A client may not send history; the session refuses it as an unknown client type.
    assert_eq!(
        parse(json!({"type": "history", "cleared": true})),
        Err(ProtoError::UnknownType("history".into()))
    );
}

// @spec DASH-ATT-019, DASH-PROTO-001
#[test]
fn att_019_a_history_line_of_exactly_64_kib_parses_and_one_more_byte_is_refused() {
    let head = r#"{"type":"history","from":0,"lines":[""#;
    let tail = r#""]}"#;
    let room = MAX_LINE - head.len() - tail.len();
    let b64 = "A".repeat(room / 4 * 4);
    // JSON whitespace fills the line to exactly 64 KiB.
    let pad = " ".repeat(room - b64.len());
    let line = format!("{head}{b64}\"]{pad}}}");
    assert_eq!(line.len(), MAX_LINE);
    assert_eq!(
        parse_server(line.as_bytes()).unwrap(),
        ServerMsg::History(History::Lines {
            from: 0,
            lines: vec![vec![0u8; b64.len() / 4 * 3]]
        })
    );
    let over = format!("{head}{b64}\"]{pad} }}");
    assert_eq!(over.len(), MAX_LINE + 1);
    assert_eq!(parse_server(over.as_bytes()), Err(ProtoError::TooLong));
}

// @spec DASH-ATT-019
#[test]
fn att_019_a_batch_sized_under_the_limit_round_trips() {
    // The session sizes each batch (whole lines) to fit 64 KiB with its newline; the codec
    // carries one that does exactly.
    // 47 KiB of lines: base64 makes it about 62.7 KiB, under the limit with the JSON around it
    // (48 KiB would be 64 KiB of base64 alone).
    let lines = vec![vec![b'q'; 32 * 1024], vec![b'r'; 15 * 1024]];
    let m = ServerMsg::History(History::Lines {
        from: 12,
        lines: lines.clone(),
    });
    let line = encode_server(&m);
    assert!(line.len() <= MAX_LINE, "{}", line.len());
    assert_eq!(
        round_trip_server(&m),
        ServerMsg::History(History::Lines { from: 12, lines })
    );
}
