//! The session's push observer: the record follows the host's answer, made at the report's
//! flush and never from a cut-off answer (GATE-PUSH-014, GATE-PUSH-019 to -021).

use std::sync::{Arc, Mutex};

use egress::observe::{Ended, Flow, ResponseObserver};
use muzzle_cli::pushobs::PushObserver;
use sandbox_core::gate::push::{Command, PushLedger, REPORT_DECODED_LIMIT, repo_from_url};

const A: &str = "1111111111111111111111111111111111111111";
const B: &str = "2222222222222222222222222222222222222222";
const Z: &str = "0000000000000000000000000000000000000000";

fn pkt(p: &[u8]) -> Vec<u8> {
    let mut v = format!("{:04x}", p.len() + 4).into_bytes();
    v.extend_from_slice(p);
    v
}

fn band1(p: &[u8]) -> Vec<u8> {
    let mut b = vec![1];
    b.extend_from_slice(p);
    pkt(&b)
}

fn report(lines: &[&str]) -> Vec<u8> {
    let mut v = vec![];
    for l in lines {
        v.extend(pkt(format!("{l}\n").as_bytes()));
    }
    v.extend_from_slice(b"0000");
    v
}

fn ct() -> Vec<(String, Vec<u8>)> {
    vec![(
        "Content-Type".into(),
        b"application/x-git-receive-pack-result".to_vec(),
    )]
}

/// A push of `old..new` to refs/heads/a, asking for report-status and side-band-64k.
fn observer(ledger: &Arc<Mutex<PushLedger>>, old: &str, new: &str) -> PushObserver {
    let cmd = Command {
        old: old.into(),
        new: new.into(),
        refname: "refs/heads/a".into(),
    };
    let mut body =
        pkt(format!("{old} {new} refs/heads/a\0report-status side-band-64k\n").as_bytes());
    body.extend_from_slice(b"0000PACK");
    PushObserver::new(
        ledger.clone(),
        repo_from_url("https://github.com/o/r.git").unwrap(),
        vec![cmd],
        &body,
    )
}

fn tip(ledger: &Arc<Mutex<PushLedger>>) -> Option<String> {
    let r = repo_from_url("https://github.com/o/r.git").unwrap();
    ledger
        .lock()
        .unwrap()
        .tip(&r, "refs/heads/a")
        .map(str::to_string)
}

// @spec GATE-PUSH-014, GATE-PUSH-020, GATE-PUSH-021
#[test]
fn pushobs_records_at_the_reports_flush() {
    let ledger = Arc::new(Mutex::new(PushLedger::default()));
    let mut o = observer(&ledger, Z, A);
    assert_eq!(o.limit(), REPORT_DECODED_LIMIT);
    assert_eq!(o.head(200, &ct()), Flow::More);
    assert_eq!(o.body(&pkt(b"\x02remote: Resolving deltas\n")), Flow::More);
    assert_eq!(tip(&ledger), None, "not before the report");
    // The report's flush: recorded at once, and the observer is done (no end needed).
    assert_eq!(
        o.body(&band1(&report(&["unpack ok", "ok refs/heads/a"]))),
        Flow::Done
    );
    assert_eq!(tip(&ledger).as_deref(), Some(A));
}

// @spec GATE-PUSH-014
#[test]
fn pushobs_rejected_push_keeps_the_accepted_tip() {
    let ledger = Arc::new(Mutex::new(PushLedger::default()));
    let mut o = observer(&ledger, Z, A);
    o.head(200, &ct());
    o.body(&band1(&report(&["unpack ok", "ok refs/heads/a"])));
    // The Shortlink case: the next push is refused by the host.
    let mut o = observer(&ledger, A, B);
    o.head(200, &ct());
    let mut body = pkt(b"\x02refusing to allow an OAuth App to create or update workflow `.github/workflows/ci.yml` without `workflow` scope\n");
    body.extend(band1(&report(&[
        "unpack ok",
        "ng refs/heads/a pre-receive hook declined",
    ])));
    assert_eq!(o.body(&body), Flow::Done);
    assert_eq!(tip(&ledger).as_deref(), Some(A));
}

// @spec GATE-PUSH-019
#[test]
fn pushobs_cut_off_records_nothing() {
    let ledger = Arc::new(Mutex::new(PushLedger::default()));
    let mut o = observer(&ledger, Z, A);
    o.head(200, &ct());
    let rep = report(&["unpack ok", "ok refs/heads/a"]);
    assert_eq!(o.body(&band1(&rep[..rep.len() - 4])), Flow::More);
    o.end(Ended::CutOff);
    assert_eq!(tip(&ledger), None);
    // A complete end without the report's flush records nothing either.
    let mut o = observer(&ledger, Z, A);
    o.head(200, &ct());
    o.body(&band1(&rep[..rep.len() - 4]));
    o.end(Ended::Complete);
    assert_eq!(tip(&ledger), None);
}

// @spec GATE-PUSH-016, GATE-PUSH-021
#[test]
fn pushobs_wrong_answer_is_done_at_once() {
    let ledger = Arc::new(Mutex::new(PushLedger::default()));
    let mut o = observer(&ledger, Z, A);
    assert_eq!(o.head(403, &ct()), Flow::Done);
    assert_eq!(tip(&ledger), None);
}
