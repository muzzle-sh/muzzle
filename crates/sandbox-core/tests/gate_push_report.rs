//! GATE: the push record follows the host's answer (GATE-PUSH-014, GATE-PUSH-016 to -021).
//! Responses are built the way `git receive-pack` writes them: pkt-lines, a report-status of
//! `unpack`, then `ok`/`ng` per ref and a flush, wrapped in sideband packets when the request
//! asked for one.

use sandbox_core::gate::push::{
    Command, PushLedger, REPORT_DECODED_LIMIT, REPORT_LIMIT, RepoId, ReportReader, ReportStep,
    repo_from_url,
};

const CT: &[u8] = b"application/x-git-receive-pack-result";
const A: &str = "1111111111111111111111111111111111111111";
const B: &str = "2222222222222222222222222222222222222222";
const Z: &str = "0000000000000000000000000000000000000000";

fn pkt(payload: &[u8]) -> Vec<u8> {
    let mut v = format!("{:04x}", payload.len() + 4).into_bytes();
    v.extend_from_slice(payload);
    v
}

fn band(n: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![n];
    p.extend_from_slice(payload);
    pkt(&p)
}

/// A push request body: one command per ref, capabilities on the first.
fn request(caps: &str, refs: &[&str]) -> Vec<u8> {
    let mut v = vec![];
    for (i, r) in refs.iter().enumerate() {
        let line = if i == 0 {
            format!("{A} {B} {r}\0{caps}\n")
        } else {
            format!("{A} {B} {r}\n")
        };
        v.extend(pkt(line.as_bytes()));
    }
    v.extend_from_slice(b"0000PACK");
    v
}

/// A report-status: the lines, then a flush.
fn report(lines: &[&str]) -> Vec<u8> {
    let mut v = vec![];
    for l in lines {
        v.extend(pkt(format!("{l}\n").as_bytes()));
    }
    v.extend_from_slice(b"0000");
    v
}

/// Wrap a report-status in band-1 packets of at most `size` payload bytes, then the final flush.
fn sidebanded(report: &[u8], size: usize) -> Vec<u8> {
    let mut v = vec![];
    for c in report.chunks(size) {
        v.extend(band(1, c));
    }
    v.extend_from_slice(b"0000");
    v
}

/// Feed `body` in one call after a good head; the last step.
fn read(caps: &str, refs: &[&str], body: &[u8]) -> ReportStep {
    let mut r = ReportReader::new(&request(caps, refs));
    assert_eq!(r.head(200, Some(CT)), ReportStep::More);
    r.body(body)
}

fn some(refs: &[&str]) -> ReportStep {
    ReportStep::Done(Some(refs.iter().map(|s| s.to_string()).collect()))
}

// ---------------------------------------------------------------------------------------------
// GATE-PUSH-016: what counts as an answer

// @spec GATE-PUSH-016
#[test]
fn push_016_plain_report_accepted() {
    let body = report(&["unpack ok", "ok refs/heads/a"]);
    assert_eq!(
        read("report-status", &["refs/heads/a"], &body),
        some(&["refs/heads/a"])
    );
    // report-status-v2 counts too.
    assert_eq!(
        read("report-status-v2", &["refs/heads/a"], &body),
        some(&["refs/heads/a"])
    );
    // The media type, case-insensitive, with parameters.
    let mut r = ReportReader::new(&request("report-status", &["refs/heads/a"]));
    assert_eq!(
        r.head(
            200,
            Some(b"Application/X-Git-Receive-Pack-Result; charset=utf-8")
        ),
        ReportStep::More
    );
    assert_eq!(r.body(&body), some(&["refs/heads/a"]));
}

// @spec GATE-PUSH-016
#[test]
fn push_016_wrong_status_or_type_records_nothing() {
    for (status, ct) in [
        (403u16, Some(CT)),
        (500, Some(CT)),
        (204, Some(CT)),
        (200, Some(b"text/plain".as_slice())),
        (
            200,
            Some(b"application/x-git-upload-pack-result".as_slice()),
        ),
        (200, None),
    ] {
        let mut r = ReportReader::new(&request("report-status", &["refs/heads/a"]));
        assert_eq!(
            r.head(status, ct),
            ReportStep::Done(None),
            "{status} {ct:?}"
        );
    }
}

// @spec GATE-PUSH-016
#[test]
fn push_016_no_report_capability_records_nothing() {
    // Without report-status the host sends no report: nothing to go on.
    let mut r = ReportReader::new(&request(
        "side-band-64k quiet agent=git/2.50",
        &["refs/heads/a"],
    ));
    assert_eq!(r.head(200, Some(CT)), ReportStep::Done(None));
    // A body that isn't a push (no command line) has no capabilities either.
    let mut r = ReportReader::new(b"0000");
    assert_eq!(r.head(200, Some(CT)), ReportStep::Done(None));
    // A capability that only starts with the name doesn't count.
    let mut r = ReportReader::new(&request("report-statusx", &["refs/heads/a"]));
    assert_eq!(r.head(200, Some(CT)), ReportStep::Done(None));
}

// @spec GATE-PUSH-016
#[test]
fn push_016_unpack_failure_records_nothing() {
    for first in [
        "unpack index-pack abnormal exit",
        "unpack",
        "ok refs/heads/a",
    ] {
        let body = report(&[first, "ok refs/heads/a"]);
        assert_eq!(
            read("report-status", &["refs/heads/a"], &body),
            ReportStep::Done(None),
            "{first}"
        );
    }
}

// @spec GATE-PUSH-016
#[test]
fn push_016_report_limit() {
    assert_eq!(REPORT_LIMIT, 64 * 1024);
    // Build a report of `n` ng lines, then the ok line; size it around the limit.
    let build = |target: usize| -> Vec<u8> {
        let mut lines = vec!["unpack ok".to_string()];
        let mut size = pkt(b"unpack ok\n").len() + pkt(b"ok refs/heads/a\n").len() + 4;
        let mut i = 0;
        loop {
            let l = format!("ng refs/heads/x{i:06} rejected");
            let n = pkt(format!("{l}\n").as_bytes()).len();
            if size + n > target {
                break;
            }
            size += n;
            lines.push(l);
            i += 1;
        }
        lines.push("ok refs/heads/a".into());
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        report(&refs)
    };
    let under = build(REPORT_LIMIT);
    assert!(under.len() <= REPORT_LIMIT);
    assert_eq!(
        read("report-status", &["refs/heads/a"], &under),
        some(&["refs/heads/a"])
    );
    let over = build(REPORT_LIMIT + 200);
    assert!(over.len() > REPORT_LIMIT);
    assert_eq!(
        read("report-status", &["refs/heads/a"], &over),
        ReportStep::Done(None)
    );
    // Under a sideband the limit counts band-1 payload, not the packet framing.
    assert_eq!(
        read(
            "report-status side-band-64k",
            &["refs/heads/a"],
            &sidebanded(&under, 1000)
        ),
        some(&["refs/heads/a"])
    );
}

// ---------------------------------------------------------------------------------------------
// GATE-PUSH-017: sideband

// @spec GATE-PUSH-017
#[test]
fn push_017_report_split_across_band1_at_every_byte() {
    let rep = report(&[
        "unpack ok",
        "ok refs/heads/a",
        "ng refs/heads/b fetch first",
    ]);
    let caps = "report-status side-band-64k";
    let refs = ["refs/heads/a", "refs/heads/b"];
    for k in 1..rep.len() {
        let mut body = band(1, &rep[..k]);
        body.extend(band(1, &rep[k..]));
        body.extend_from_slice(b"0000");
        assert_eq!(
            read(caps, &refs, &body),
            some(&["refs/heads/a"]),
            "split at {k}"
        );
    }
    // One byte per band-1 packet.
    assert_eq!(
        read(caps, &refs, &sidebanded(&rep, 1)),
        some(&["refs/heads/a"])
    );
    // And the whole response fed one byte per call, as EGR may hand it over.
    let body = sidebanded(&rep, 7);
    let mut r = ReportReader::new(&request(caps, &refs));
    assert_eq!(r.head(200, Some(CT)), ReportStep::More);
    let mut last = ReportStep::More;
    for b in &body {
        last = r.body(std::slice::from_ref(b));
        if last != ReportStep::More {
            break;
        }
    }
    assert_eq!(last, some(&["refs/heads/a"]));
}

// @spec GATE-PUSH-017
#[test]
fn push_017_progress_skipped_and_not_counted() {
    // 300 KiB of progress (GitHub's `remote:` lines) before the report: skipped, and not
    // counted toward the report's 64 KiB.
    let mut body = vec![];
    let line = b"Resolving deltas: 100% (3/3), done.\r\n";
    while body.len() < 300 * 1024 {
        body.extend(band(2, line));
    }
    body.extend(band(
        2,
        b"refusing to allow an OAuth App to create or update workflow `.github/workflows/ci.yml` without `workflow` scope\n",
    ));
    body.extend(sidebanded(
        &report(&["unpack ok", "ok refs/heads/a"]),
        65515,
    ));
    assert_eq!(
        read("report-status side-band-64k", &["refs/heads/a"], &body),
        some(&["refs/heads/a"])
    );
    // `side-band` (1000-byte packets) works the same.
    let body = sidebanded(&report(&["unpack ok", "ok refs/heads/a"]), 995);
    assert_eq!(
        read("report-status side-band", &["refs/heads/a"], &body),
        some(&["refs/heads/a"])
    );
    // Without a sideband the body is the report itself; a band byte would be wrong there.
    let body = report(&["unpack ok", "ok refs/heads/a"]);
    assert_eq!(
        read("report-status", &["refs/heads/a"], &body),
        some(&["refs/heads/a"])
    );
}

// ---------------------------------------------------------------------------------------------
// GATE-PUSH-018: which refs

// @spec GATE-PUSH-018
#[test]
fn push_018_only_the_requests_refs() {
    let body = report(&[
        "unpack ok",
        "ok refs/heads/a",
        "ok refs/heads/c",
        "ng refs/heads/b pre-receive hook declined",
    ]);
    assert_eq!(
        read("report-status", &["refs/heads/a", "refs/heads/b"], &body),
        some(&["refs/heads/a"])
    );
    // All rejected (an atomic push the host refused): nothing to record, but an answer.
    let body = report(&[
        "unpack ok",
        "ng refs/heads/a atomic push failed",
        "ng refs/heads/b atomic push failed",
    ]);
    assert_eq!(
        read(
            "report-status atomic",
            &["refs/heads/a", "refs/heads/b"],
            &body
        ),
        some(&[])
    );
    // A command the report doesn't mention isn't recorded.
    let body = report(&["unpack ok", "ok refs/heads/a"]);
    assert_eq!(
        read("report-status", &["refs/heads/a", "refs/heads/b"], &body),
        some(&["refs/heads/a"])
    );
}

// @spec GATE-PUSH-018
#[test]
fn push_018_v2_options() {
    let body = report(&[
        "unpack ok",
        "ok refs/heads/a",
        "option forced-update",
        "ok refs/heads/b",
        "option refname refs/heads/other",
        "ok refs/heads/c",
        &format!("option new-oid {A}"),
        "ok refs/heads/d",
        &format!("option old-oid {B}"),
        "ok refs/heads/e",
    ]);
    let refs = [
        "refs/heads/a",
        "refs/heads/b",
        "refs/heads/c",
        "refs/heads/d",
        "refs/heads/e",
    ];
    assert_eq!(
        read("report-status-v2", &refs, &body),
        some(&["refs/heads/a", "refs/heads/e"])
    );
}

// ---------------------------------------------------------------------------------------------
// GATE-PUSH-019: fail closed

// @spec GATE-PUSH-019
#[test]
fn push_019_fatal_band_malformed_or_cut_off() {
    let caps = "report-status side-band-64k";
    let refs = ["refs/heads/a"];
    // Band 3 before the report's flush.
    let mut body = band(2, b"progress\n");
    body.extend(band(3, b"fatal: the remote end hung up\n"));
    assert_eq!(read(caps, &refs, &body), ReportStep::Done(None));
    // Band 3 after a partial report.
    let rep = report(&["unpack ok", "ok refs/heads/a"]);
    let mut body = band(1, &rep[..12]);
    body.extend(band(3, b"error\n"));
    assert_eq!(read(caps, &refs, &body), ReportStep::Done(None));
    // A malformed pkt-line length, outside and inside the sideband.
    assert_eq!(read(caps, &refs, b"zz12abcdefgh"), ReportStep::Done(None));
    assert_eq!(
        read("report-status", &refs, b"00x5unpack ok\n"),
        ReportStep::Done(None)
    );
    let mut inner = pkt(b"unpack ok\n");
    inner.extend_from_slice(b"0g0aok x\n");
    assert_eq!(
        read(caps, &refs, &sidebanded(&inner, 100)),
        ReportStep::Done(None)
    );
    // Lengths 1 to 3 aren't valid pkt-lines.
    assert_eq!(
        read("report-status", &refs, b"0003"),
        ReportStep::Done(None)
    );
    // Cut off: everything but the flush arrives, and the reader never decides to record.
    let rep = report(&["unpack ok", "ok refs/heads/a"]);
    let cut = &rep[..rep.len() - 4];
    let mut r = ReportReader::new(&request("report-status", &refs));
    assert_eq!(r.head(200, Some(CT)), ReportStep::More);
    assert_eq!(r.body(cut), ReportStep::More);
}

// ---------------------------------------------------------------------------------------------
// GATE-PUSH-020 / -021: when it decides, and its limit

// @spec GATE-PUSH-020, GATE-PUSH-021
#[test]
fn push_020_021_decides_at_the_reports_flush() {
    assert_eq!(REPORT_DECODED_LIMIT, 1024 * 1024);
    // Without a sideband: More until the bytes holding the flush, then Done.
    let rep = report(&["unpack ok", "ok refs/heads/a"]);
    let mut r = ReportReader::new(&request("report-status", &["refs/heads/a"]));
    assert_eq!(r.head(200, Some(CT)), ReportStep::More);
    assert_eq!(r.body(&rep[..rep.len() - 2]), ReportStep::More);
    assert_eq!(r.body(&rep[rep.len() - 2..]), some(&["refs/heads/a"]));
    // With a sideband: Done on the band-1 packet holding the report's flush, before the
    // sideband's own closing flush arrives.
    let mut r = ReportReader::new(&request("report-status side-band-64k", &["refs/heads/a"]));
    assert_eq!(r.head(200, Some(CT)), ReportStep::More);
    assert_eq!(r.body(&band(2, b"remote: ok\n")), ReportStep::More);
    assert_eq!(r.body(&band(1, &rep)), some(&["refs/heads/a"]));
    // Deciding to record nothing is also Done at once (GATE-PUSH-021).
    let mut r = ReportReader::new(&request("report-status", &["refs/heads/a"]));
    assert_eq!(r.head(200, Some(CT)), ReportStep::More);
    assert_eq!(r.body(&pkt(b"unpack error\n")), ReportStep::Done(None));
}

// ---------------------------------------------------------------------------------------------
// GATE-PUSH-014: the record

fn repo() -> RepoId {
    repo_from_url("https://github.com/o/r.git").unwrap()
}

fn cmd(old: &str, new: &str, r: &str) -> Command {
    Command {
        old: old.into(),
        new: new.into(),
        refname: r.into(),
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

// @spec GATE-PUSH-014
#[test]
fn push_014_records_only_accepted_refs() {
    let mut l = PushLedger::default();
    let r = repo();
    // First push: a accepted, b rejected.
    l.record(
        &r,
        false,
        &[cmd(Z, A, "refs/heads/a"), cmd(Z, A, "refs/heads/b")],
        &s(&["refs/heads/a"]),
    );
    assert_eq!(l.tip(&r, "refs/heads/a"), Some(A));
    assert_eq!(l.tip(&r, "refs/heads/b"), None);
    // The Shortlink case: a later push to a is rejected; the accepted tip stays.
    l.record(&r, false, &[cmd(A, B, "refs/heads/a")], &[]);
    assert_eq!(l.tip(&r, "refs/heads/a"), Some(A));
    // Accepted later: replaced.
    l.record(
        &r,
        false,
        &[cmd(A, B, "refs/heads/a")],
        &s(&["refs/heads/a"]),
    );
    assert_eq!(l.tip(&r, "refs/heads/a"), Some(B));
    // A rejected delete keeps the entry; an accepted one removes it.
    l.record(&r, false, &[cmd(B, Z, "refs/heads/a")], &[]);
    assert_eq!(l.tip(&r, "refs/heads/a"), Some(B));
    l.record(
        &r,
        false,
        &[cmd(B, Z, "refs/heads/a")],
        &s(&["refs/heads/a"]),
    );
    assert_eq!(l.tip(&r, "refs/heads/a"), None);
    // An accepted ref the request didn't name changes nothing.
    l.record(
        &r,
        false,
        &[cmd(Z, A, "refs/heads/a")],
        &s(&["refs/heads/zzz"]),
    );
    assert_eq!(l.tip(&r, "refs/heads/a"), None);
    assert_eq!(l.tip(&r, "refs/heads/zzz"), None);
    // A foreign push records nothing, even accepted.
    l.record(
        &r,
        true,
        &[cmd(Z, A, "refs/heads/f")],
        &s(&["refs/heads/f"]),
    );
    assert_eq!(l.tip(&r, "refs/heads/f"), None);
}
