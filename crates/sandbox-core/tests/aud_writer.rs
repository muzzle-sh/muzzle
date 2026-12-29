//! AUD-WR (writer), AUD-FLOOD (flood control), AUD-FAIL (failure semantics), AUD-SINK (sinks),
//! AUD-ANCHOR (seal anchoring) and AUD-PERF.

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use common::aud::*;
use sandbox_core::audit::local::LocalFileSink;
use sandbox_core::audit::store::read_index;
use sandbox_core::audit::writer::{Notice, SealStatus};
use sandbox_core::audit::{AuditSink, AuditWriter, EventType, SealedRecord, WriterConfig};
use serde_json::{Value, json};

fn log_path(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join(format!("{SESSION_ID}.jsonl"))
}

fn local_json(dir: &std::path::Path) -> Vec<Value> {
    lines(&log_path(dir))
        .iter()
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect()
}

fn types(v: &[Value]) -> Vec<String> {
    v.iter()
        .map(|r| r["type"].as_str().unwrap().to_string())
        .collect()
}

type NoticeLog = Arc<Mutex<Vec<Notice>>>;

fn notices() -> (NoticeLog, Arc<dyn Fn(Notice) + Send + Sync>) {
    let got = Arc::new(Mutex::new(vec![]));
    let g = got.clone();
    (got, Arc::new(move |n| g.lock().unwrap().push(n)))
}

// ------------------------------------------------------------------ AUD-WR

// @spec AUD-WR-002, AUD-WR-007, AUD-FLOOD-001, AUD-FLOOD-002
#[test]
fn spec_defaults() {
    let (_t, dir) = sessions_dir();
    let c = WriterConfig::new("x".into(), dir, SystemTime::now(), [0; 32]);
    assert_eq!(c.queue_capacity, 4096);
    assert_eq!(c.enqueue_timeout, Duration::from_millis(250));
    assert_eq!(c.watchdog, Duration::from_secs(2));
    assert_eq!(c.coalesce_window, Duration::from_secs(1));
    assert_eq!(c.cap_bytes, 100 * 1024 * 1024);
}

// @spec AUD-WR-001, AUD-SINK-003
#[test]
fn concurrent_producers_get_one_gap_free_chain_in_every_sink() {
    let (_t, dir) = sessions_dir();
    let (extra, seen) = MemSink::new("siem", true, Faults::default());
    let (w, h) = AuditWriter::start(config(&dir), vec![extra], header()).unwrap();
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let h = h.clone();
            thread::spawn(move || {
                for i in 0..50 {
                    h.send(event(
                        t * 1000 + i,
                        EventType::DnsResolve,
                        json!({"host": format!("h{t}-{i}.example"), "decision": "allow"}),
                    ))
                    .unwrap();
                }
            })
        })
        .collect();
    threads.into_iter().for_each(|t| t.join().unwrap());
    w.seal(end(1_000_000));
    let local = lines(&log_path(&dir));
    assert_eq!(local.len(), 1 + 400 + 1);
    let mut prev = NONCE;
    for (i, l) in local.iter().enumerate() {
        let v: Value = serde_json::from_slice(l).unwrap();
        assert_eq!(v["seq"], i.to_string());
        prev = check_hash(&prev, l);
    }
    let extra_lines: Vec<Vec<u8>> = seen
        .lock()
        .unwrap()
        .records()
        .iter()
        .map(|r| r.line.clone())
        .collect();
    assert_eq!(
        extra_lines, local,
        "extra sink must receive the same bytes as the local file"
    );
}

// @spec AUD-WR-002, AUD-WR-003
#[test]
fn full_queue_times_out_and_degrades() {
    let (_t, dir) = sessions_dir();
    let (slow, _) = MemSink::new(
        "slow",
        false,
        Faults {
            write_delay: Some(Duration::from_millis(400)),
            ..Default::default()
        },
    );
    let mut c = config(&dir);
    c.queue_capacity = 2;
    c.enqueue_timeout = Duration::from_millis(50);
    c.watchdog = Duration::from_secs(5);
    let (w, h) = AuditWriter::start(c, vec![slow], header()).unwrap();
    let start = Instant::now();
    let mut failed = None;
    for i in 0..20 {
        if h.send(event(
            i,
            EventType::DnsResolve,
            json!({"host": "a.example"}),
        ))
        .is_err()
        {
            failed = Some(start.elapsed());
            break;
        }
    }
    let waited = failed.expect("a send must fail once the queue stays full");
    assert!(
        waited < Duration::from_millis(400),
        "producer waited {waited:?}"
    );
    assert!(h.is_degraded());
    w.seal(end(100));
}

// @spec AUD-WR-004
#[test]
fn each_wakeup_hands_everything_dequeued_to_each_sink() {
    let (_t, dir) = sessions_dir();
    let (sink, seen) = MemSink::new(
        "m",
        true,
        Faults {
            write_delay: Some(Duration::from_millis(30)),
            ..Default::default()
        },
    );
    let (w, h) = AuditWriter::start(config(&dir), vec![sink], header()).unwrap();
    for i in 0..100 {
        h.send(event(
            i,
            EventType::DnsResolve,
            json!({"host": "a.example", "decision": "allow"}),
        ))
        .unwrap();
    }
    w.seal(end(1000));
    let s = seen.lock().unwrap();
    let total: usize = s.batches.iter().map(Vec::len).sum();
    assert_eq!(total, 100);
    assert!(
        s.batches.len() < 100,
        "records must be batched per wakeup, got {} writes",
        s.batches.len()
    );
}

fn sealed(seq: u64, line: &str) -> SealedRecord {
    SealedRecord {
        seq,
        ty: "dns.resolve".into(),
        line: line.as_bytes().to_vec(),
        hash: [0; 32],
    }
}

// @spec AUD-WR-004
#[test]
fn local_sink_uses_one_write_per_batch() {
    let (_t, dir) = sessions_dir();
    let mut s = LocalFileSink::new(&dir, SESSION_ID);
    s.open(&sealed(0, "{\"h\":0}")).unwrap();
    let before = s.stats.writes.load(Ordering::SeqCst);
    s.write(&[
        sealed(1, "{\"a\":1}"),
        sealed(2, "{\"a\":2}"),
        sealed(3, "{\"a\":3}"),
    ])
    .unwrap();
    assert_eq!(s.stats.writes.load(Ordering::SeqCst) - before, 1);
    assert_eq!(
        lines(&s.path).len(),
        4,
        "records reach the file before the next wakeup"
    );
}

// @spec AUD-WR-005
#[test]
fn local_sink_syncs_at_most_once_per_second_and_on_seal() {
    let (_t, dir) = sessions_dir();
    let mut s = LocalFileSink::new(&dir, SESSION_ID);
    s.open(&sealed(0, "{}")).unwrap();
    let base = s.stats.syncs.load(Ordering::SeqCst);
    for i in 1..20 {
        s.write(&[sealed(i, "{}")]).unwrap();
    }
    assert!(
        s.stats.syncs.load(Ordering::SeqCst) - base <= 1,
        "synced more than once within a second"
    );
    let before_close = s.stats.syncs.load(Ordering::SeqCst);
    s.close(&sealed(20, "{}")).unwrap();
    assert_eq!(
        s.stats.syncs.load(Ordering::SeqCst),
        before_close + 1,
        "seal must be synced"
    );
}

// @spec AUD-WR-006
#[test]
fn creating_the_log_syncs_the_directory() {
    let (_t, dir) = sessions_dir();
    let mut s = LocalFileSink::new(&dir, SESSION_ID);
    s.open(&sealed(0, "{}")).unwrap();
    assert_eq!(s.stats.dir_syncs.load(Ordering::SeqCst), 1);
}

// @spec AUD-WR-007
#[test]
fn slow_required_sink_is_failed_by_watchdog() {
    let (_t, dir) = sessions_dir();
    let (slow, _) = MemSink::new(
        "nfs",
        true,
        Faults {
            write_delay: Some(Duration::from_millis(600)),
            ..Default::default()
        },
    );
    let mut c = config(&dir);
    c.watchdog = Duration::from_millis(200);
    let (w, h) = AuditWriter::start(c, vec![slow], header()).unwrap();
    h.send(event(
        1,
        EventType::DnsResolve,
        json!({"host": "a.example"}),
    ))
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !h.is_degraded() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(h.is_degraded(), "watchdog (200 ms in tests) did not fire");
    w.seal(end(10));
    assert!(types(&local_json(&dir)).contains(&"audit.degraded".to_string()));
}

// ------------------------------------------------------------------ AUD-FLOOD

// @spec AUD-FLOOD-001
#[test]
fn consecutive_identical_denials_coalesce() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    for i in 0..50 {
        h.send(denied_connect(1_000 + i, "10.0.0.1:6379")).unwrap();
    }
    h.send(denied_connect(2_000, "10.0.0.2:6379")).unwrap();
    h.send(event(
        3_000,
        EventType::DnsResolve,
        json!({"host": "a.example", "decision": "allow"}),
    ))
    .unwrap();
    h.send(event(
        3_001,
        EventType::DnsResolve,
        json!({"host": "a.example", "decision": "allow"}),
    ))
    .unwrap();
    w.seal(end(10_000));
    let v = local_json(&dir);
    let co: Vec<&Value> = v
        .iter()
        .filter(|r| r["type"] == "audit.coalesced")
        .collect();
    assert_eq!(co.len(), 1, "{:?}", types(&v));
    assert_eq!(co[0]["data"]["count"], "50");
    assert_eq!(co[0]["data"]["first_ev_ns"], "1000");
    assert_eq!(co[0]["data"]["last_ev_ns"], "1049");
    assert_eq!(
        v.iter().filter(|r| r["type"] == "net.connect").count(),
        1,
        "the different destination stays separate"
    );
    assert_eq!(
        v.iter().filter(|r| r["type"] == "dns.resolve").count(),
        2,
        "allowed events are never coalesced"
    );
}

// @spec AUD-FLOOD-001
#[test]
fn denials_outside_the_window_are_not_coalesced() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    h.send(denied_connect(0, "10.0.0.1:22")).unwrap();
    h.send(denied_connect(1_500_000_000, "10.0.0.1:22"))
        .unwrap();
    w.seal(end(2_000_000_000));
    let v = local_json(&dir);
    assert_eq!(v.iter().filter(|r| r["type"] == "net.connect").count(), 2);
}

// @spec AUD-FLOOD-002, AUD-FLOOD-003
#[test]
fn size_cap_switches_to_counting_and_seal_carries_counts() {
    let (_t, dir) = sessions_dir();
    let mut c = config(&dir);
    c.cap_bytes = 4096;
    let (w, h) = AuditWriter::start(c, vec![], header()).unwrap();
    for i in 0..200 {
        h.send(event(
            i,
            EventType::DnsResolve,
            json!({"host": format!("host-{i}.example"), "decision": "allow"}),
        ))
        .unwrap();
    }
    w.seal(end(10_000));
    let size = std::fs::metadata(log_path(&dir)).unwrap().len();
    let v = local_json(&dir);
    assert_eq!(
        v.iter()
            .filter(|r| r["type"] == "audit.cap_reached")
            .count(),
        1
    );
    let cap_at = v
        .iter()
        .position(|r| r["type"] == "audit.cap_reached")
        .unwrap();
    assert_eq!(
        types(&v[cap_at + 1..]),
        ["session.end"],
        "only the seal after the cap"
    );
    assert!(size < 4096 + 2048, "log grew to {size} bytes");
    let written = v.iter().filter(|r| r["type"] == "dns.resolve").count() as u64;
    let suppressed: u64 = v.last().unwrap()["data"]["suppressed"]["dns.resolve"]["allow"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(written + suppressed, 200);
}

// ------------------------------------------------------------------ AUD-SINK

// @spec AUD-SINK-001, AUD-SINK-002
#[test]
fn local_file_sink_is_always_present_and_required() {
    let (_t, dir) = sessions_dir();
    let (w, _h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    w.seal(end(1));
    assert_eq!(types(&local_json(&dir)), ["session.start", "session.end"]);
    assert!(LocalFileSink::new(&dir, "other").required());
}

// @spec AUD-SINK-001
#[test]
fn sinks_receive_scrubbed_chained_records() {
    let (_t, dir) = sessions_dir();
    let (m, seen) = MemSink::new("m", false, Faults::default());
    let (w, h) = AuditWriter::start(config(&dir), vec![m], header()).unwrap();
    h.register_secret("npm", b"npm_SECRETVALUE123");
    h.send(event(
        1,
        EventType::NetRequest,
        json!({"path": "/?t=npm_SECRETVALUE123"}),
    ))
    .unwrap();
    w.seal(end(2));
    let s = seen.lock().unwrap();
    let recs = s.records();
    assert!(
        recs.iter()
            .all(|r| !String::from_utf8_lossy(&r.line).contains("npm_SECRETVALUE123"))
    );
    let mut prev = NONCE;
    for r in &recs {
        prev = check_hash(&prev, &r.line);
        assert_eq!(r.hash, prev);
    }
}

// ------------------------------------------------------------------ AUD-FAIL

// @spec AUD-FAIL-001
#[test]
fn required_sink_open_failure_aborts_and_tells_opened_sinks() {
    let (_t, dir) = sessions_dir();
    let (ok, ok_seen) = MemSink::new("ok", false, Faults::default());
    let (bad, _) = MemSink::new(
        "bad",
        true,
        Faults {
            fail_open: true,
            ..Default::default()
        },
    );
    assert!(AuditWriter::start(config(&dir), vec![ok, bad], header()).is_err());
    let local = local_json(&dir);
    assert_eq!(local.last().unwrap()["type"], "session.abort");
    assert_eq!(local.last().unwrap()["data"]["reason"], "sink_open_failed");
    assert_eq!(
        ok_seen.lock().unwrap().types().last().map(String::as_str),
        Some("session.abort")
    );
}

// @spec AUD-FAIL-002, AUD-FAIL-003
#[test]
fn required_sink_failure_degrades_irreversibly() {
    let (_t, dir) = sessions_dir();
    let (bad, bad_seen) = MemSink::new(
        "siem",
        true,
        Faults {
            fail_write_from: Some(0),
            ..Default::default()
        },
    );
    let (w, h) = AuditWriter::start(config(&dir), vec![bad], header()).unwrap();
    let other = h.clone();
    // The sink fails from its first write, the header, so this send may already report
    // Degraded: either way the session must end up degraded.
    let _ = h.send(event(
        1,
        EventType::DnsResolve,
        json!({"host": "a.example"}),
    ));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !h.is_degraded() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        h.is_degraded() && other.is_degraded(),
        "every handle sees the degraded flag"
    );
    // Producers can still record (denials) to the remaining sinks.
    h.send(denied_connect(2, "1.1.1.1:443")).ok();
    thread::sleep(Duration::from_millis(50));
    assert!(h.is_degraded(), "degraded never reverts");
    w.seal(end(3));
    let local = types(&local_json(&dir));
    assert!(local.contains(&"audit.degraded".to_string()));
    assert!(local.contains(&"net.connect".to_string()));
    assert!(
        bad_seen.lock().unwrap().batches.is_empty(),
        "failed sink must not be written again"
    );
}

// @spec AUD-FAIL-004
#[test]
fn degraded_session_keeps_running_to_a_seal() {
    let (_t, dir) = sessions_dir();
    let (bad, _) = MemSink::new(
        "siem",
        true,
        Faults {
            fail_write_from: Some(0),
            ..Default::default()
        },
    );
    let (w, h) = AuditWriter::start(config(&dir), vec![bad], header()).unwrap();
    // On a slow machine the header's failed write may degrade the session first, and then the
    // send is refused (AUD-FAIL-003); either way the session must still seal.
    let _ = h.send(event(
        1,
        EventType::DnsResolve,
        json!({"host": "a.example"}),
    ));
    thread::sleep(Duration::from_millis(100));
    // The writer does not stop or tear anything down; the session seals normally.
    let out = w.seal(end(2));
    assert_eq!(out.status, SealStatus::Sealed);
}

// @spec AUD-FAIL-005
#[test]
fn one_notice_naming_sink_and_lost_records() {
    let (_t, dir) = sessions_dir();
    let (got, cb) = notices();
    let mut c = config(&dir);
    c.on_notice = cb;
    let (bad, _) = MemSink::new(
        "siem",
        true,
        Faults {
            fail_write_from: Some(0),
            ..Default::default()
        },
    );
    let (w, h) = AuditWriter::start(c, vec![bad], header()).unwrap();
    for i in 0..3 {
        h.send(event(
            i,
            EventType::DnsResolve,
            json!({"host": "a.example"}),
        ))
        .ok();
    }
    thread::sleep(Duration::from_millis(100));
    w.seal(end(5));
    let n = got.lock().unwrap();
    let degraded: Vec<_> = n.iter().filter(|n| n.text.contains("siem")).collect();
    assert_eq!(degraded.len(), 1, "{n:?}");
    assert!(
        degraded[0].text.chars().any(|c| c.is_ascii_digit()),
        "lost-record count missing: {}",
        degraded[0].text
    );
}

// @spec AUD-FAIL-006
#[test]
fn optional_sink_failure_disables_it_without_degrading() {
    let (_t, dir) = sessions_dir();
    let (opt, opt_seen) = MemSink::new(
        "webhook",
        false,
        Faults {
            fail_write_from: Some(0),
            ..Default::default()
        },
    );
    let (w, h) = AuditWriter::start(config(&dir), vec![opt], header()).unwrap();
    h.send(event(
        1,
        EventType::DnsResolve,
        json!({"host": "a.example"}),
    ))
    .unwrap();
    thread::sleep(Duration::from_millis(50));
    h.send(event(
        2,
        EventType::DnsResolve,
        json!({"host": "b.example"}),
    ))
    .unwrap();
    w.seal(end(3));
    assert!(!h.is_degraded());
    assert!(types(&local_json(&dir)).contains(&"audit.degraded".to_string()));
    assert!(opt_seen.lock().unwrap().batches.is_empty());
    assert!(
        opt_seen.lock().unwrap().closed.is_none(),
        "disabled sink is not closed with the seal"
    );
}

// @spec AUD-FAIL-007, AUD-ANCHOR-002
#[test]
fn seal_failure_reported_and_indexed() {
    let (_t, dir) = sessions_dir();
    let (bad, _) = MemSink::new(
        "siem",
        true,
        Faults {
            fail_close: true,
            ..Default::default()
        },
    );
    let (got, cb) = notices();
    let mut c = config(&dir);
    c.on_notice = cb;
    let (w, _h) = AuditWriter::start(c, vec![bad], header()).unwrap();
    let out = w.seal(end(1));
    assert_eq!(out.status, SealStatus::SealFailed);
    assert!(
        !got.lock().unwrap().is_empty(),
        "seal failure must be reported"
    );
    let idx = read_index(&dir).unwrap();
    assert_eq!(idx.last().unwrap().status, SealStatus::SealFailed);
}

// ------------------------------------------------------------------ AUD-ANCHOR

// @spec AUD-ANCHOR-001
#[test]
fn anchor_line_has_session_id_and_hash_prefix() {
    let (_t, dir) = sessions_dir();
    let (w, _h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    let out = w.seal(end(1));
    let line = out
        .anchor_line
        .expect("sealed sessions print an anchor line");
    let prefix = format!("muzzle: session {SESSION_ID} sealed ");
    assert!(line.starts_with(&prefix), "{line}");
    let shown = &line[prefix.len()..];
    assert!(
        shown.len() >= 8 && hex::encode(out.final_hash).starts_with(shown),
        "{line}"
    );
    assert!(!line.contains('\n'));
}

// @spec AUD-ANCHOR-002
#[test]
fn index_entry_for_sealed_and_aborted_sessions() {
    let (_t, dir) = sessions_dir();
    let (w, _h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    let out = w.seal(end(1));
    let idx = read_index(&dir).unwrap();
    assert_eq!(idx.len(), 1);
    assert_eq!(idx[0].session_id, SESSION_ID);
    assert_eq!(idx[0].status, SealStatus::Sealed);
    assert_eq!(idx[0].final_hash, out.final_hash);
    assert!(idx[0].end >= idx[0].start);

    let (_t2, dir2) = sessions_dir();
    let (w, _h) = AuditWriter::start(config(&dir2), vec![], header()).unwrap();
    w.seal(sandbox_core::audit::events::session_abort(
        1,
        sandbox_core::audit::events::AbortReason::PolicyUntrusted,
        "refused",
    ));
    assert_eq!(read_index(&dir2).unwrap()[0].status, SealStatus::Aborted);
}

// ------------------------------------------------------------------ AUD-PERF

// @spec AUD-PERF-001
#[test]
#[ignore = "timing: run with --release --ignored on the reference hardware (make bench)"]
fn enqueue_p99_under_5_us() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    let mut samples: Vec<u128> = (0..20_000)
        .map(|i| {
            let e = event(
                i,
                EventType::DnsResolve,
                json!({"host": "a.example", "decision": "allow"}),
            );
            let t = Instant::now();
            h.send(e).unwrap();
            let d = t.elapsed().as_nanos();
            // Bursts of 64 with a pause the writer can drain them in: the bound holds "while the
            // writer is keeping up", not while producers wait on a full queue.
            if i % 64 == 0 {
                thread::sleep(Duration::from_millis(1));
            }
            d
        })
        .collect();
    w.seal(end(u64::MAX / 2));
    samples.sort();
    let p99 = samples[samples.len() * 99 / 100];
    assert!(
        p99 <= 5_000 * u128::from(relax()),
        "p99 enqueue {p99} ns > 5 µs"
    );
}

// ================================================================== edge cases

// @spec AUD-WR-001
#[test]
fn seal_drains_everything_already_enqueued() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    for i in 0..1000 {
        h.send(event(
            i,
            EventType::DnsResolve,
            json!({"host": format!("h{i}.example"), "decision": "allow"}),
        ))
        .unwrap();
    }
    let out = w.seal(end(5_000));
    assert_eq!(out.status, SealStatus::Sealed);
    let v = local_json(&dir);
    assert_eq!(
        v.iter().filter(|r| r["type"] == "dns.resolve").count(),
        1000,
        "events lost at seal"
    );
    assert_eq!(types(&v).last().unwrap(), "session.end");
    assert_eq!(v.first().unwrap()["type"], "session.start");
    for (i, r) in v.iter().enumerate() {
        assert_eq!(r["seq"], i.to_string(), "gap or reorder at {i}");
    }
}

// @spec AUD-WR-001
#[test]
fn send_after_seal_is_refused_not_silently_dropped_into_the_log() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    w.seal(end(1));
    assert!(
        h.send(event(
            2,
            EventType::DnsResolve,
            json!({"host": "late.example"})
        ))
        .is_err()
    );
    assert!(!types(&local_json(&dir)).iter().any(|t| t == "dns.resolve"));
}

// @spec AUD-WR-001
#[test]
fn chain_in_file_verifies_record_by_record() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    for i in 0..20 {
        h.send(event(
            i,
            EventType::DnsResolve,
            json!({"host": "a.example", "i": i}),
        ))
        .unwrap();
    }
    let out = w.seal(end(100));
    let mut prev = NONCE;
    for l in lines(&log_path(&dir)) {
        prev = check_hash(&prev, &l);
    }
    assert_eq!(prev, out.final_hash);
}

// @spec AUD-SINK-003
#[test]
fn multiple_extra_sinks_each_get_identical_records() {
    let (_t, dir) = sessions_dir();
    let (a, sa) = MemSink::new("a", false, Faults::default());
    let (b, sb) = MemSink::new("b", true, Faults::default());
    let (w, h) = AuditWriter::start(config(&dir), vec![a, b], header()).unwrap();
    for i in 0..30 {
        h.send(event(
            i,
            EventType::DnsResolve,
            json!({"host": "x.example", "i": i}),
        ))
        .unwrap();
    }
    w.seal(end(99));
    let ra: Vec<Vec<u8>> = sa
        .lock()
        .unwrap()
        .records()
        .into_iter()
        .map(|r| r.line)
        .collect();
    let rb: Vec<Vec<u8>> = sb
        .lock()
        .unwrap()
        .records()
        .into_iter()
        .map(|r| r.line)
        .collect();
    assert_eq!(ra, rb);
    assert_eq!(
        ra,
        lines(&log_path(&dir)),
        "extra sinks see exactly the local-file bytes"
    );
    assert!(sa.lock().unwrap().opened.is_some() && sb.lock().unwrap().closed.is_some());
}

// @spec AUD-FLOOD-001
#[test]
fn a_single_denial_is_not_coalesced_and_runs_split_by_other_events() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    h.send(denied_connect(1, "10.0.0.9:22")).unwrap();
    h.send(event(
        2,
        EventType::DnsResolve,
        json!({"host": "a.example", "decision": "allow"}),
    ))
    .unwrap();
    for i in 0..3 {
        h.send(denied_connect(10 + i, "10.0.0.9:22")).unwrap();
    }
    w.seal(end(100));
    let v = local_json(&dir);
    let co: Vec<&Value> = v
        .iter()
        .filter(|r| r["type"] == "audit.coalesced")
        .collect();
    let nc: Vec<&Value> = v.iter().filter(|r| r["type"] == "net.connect").collect();
    assert_eq!(
        nc.len(),
        1,
        "the lone denial stays a plain record: {:?}",
        types(&v)
    );
    assert_eq!(nc[0]["ev_ns"], "1");
    assert_eq!(
        co.len(),
        1,
        "the run after the allowed event coalesces separately: {:?}",
        types(&v)
    );
    assert_eq!(co[0]["data"]["count"], "3");
    assert_eq!(co[0]["data"]["first_ev_ns"], "10");
    assert_eq!(co[0]["data"]["last_ev_ns"], "12");
    let pos = |t: &str| v.iter().position(|r| r["type"] == t).unwrap();
    assert!(
        pos("net.connect") < pos("dns.resolve") && pos("dns.resolve") < pos("audit.coalesced"),
        "order preserved"
    );
}

// @spec AUD-FLOOD-002
#[test]
fn cap_counting_still_accepts_sends_and_is_not_degraded() {
    let (_t, dir) = sessions_dir();
    let mut c = config(&dir);
    c.cap_bytes = 2048;
    let (w, h) = AuditWriter::start(c, vec![], header()).unwrap();
    for i in 0..100 {
        assert!(
            h.send(event(
                i,
                EventType::DnsResolve,
                json!({"host": "a.example", "pad": "x".repeat(100)})
            ))
            .is_ok()
        );
    }
    assert!(!h.is_degraded(), "reaching the cap is not a degradation");
    assert_eq!(w.seal(end(1)).status, SealStatus::Sealed);
}

// @spec AUD-FAIL-001
#[test]
fn optional_sink_open_failure_does_not_abort() {
    let (_t, dir) = sessions_dir();
    let (opt, _) = MemSink::new(
        "webhook",
        false,
        Faults {
            fail_open: true,
            ..Default::default()
        },
    );
    let (w, h) = AuditWriter::start(config(&dir), vec![opt], header())
        .expect("optional open failure must not abort");
    assert!(!h.is_degraded());
    assert_eq!(w.seal(end(1)).status, SealStatus::Sealed);
}

// @spec AUD-FAIL-002, AUD-FAIL-005
#[test]
fn failure_on_a_later_write_degrades_and_counts_exactly_the_lost_records() {
    let (_t, dir) = sessions_dir();
    let (got, cb) = notices();
    let mut c = config(&dir);
    c.on_notice = cb;
    let (bad, seen) = MemSink::new(
        "siem",
        true,
        Faults {
            fail_write_from: Some(1),
            ..Default::default()
        },
    );
    let (w, h) = AuditWriter::start(c, vec![bad], header()).unwrap();
    h.send(event(
        1,
        EventType::DnsResolve,
        json!({"host": "ok.example"}),
    ))
    .unwrap();
    thread::sleep(Duration::from_millis(100));
    assert!(!h.is_degraded(), "first write succeeded");
    h.send(event(
        2,
        EventType::DnsResolve,
        json!({"host": "lost.example"}),
    ))
    .ok();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !h.is_degraded() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(h.is_degraded());
    assert!(
        h.send(event(
            3,
            EventType::DnsResolve,
            json!({"host": "after.example"})
        ))
        .is_err(),
        "sends after degrade report it"
    );
    w.seal(end(4));
    let s = seen.lock().unwrap();
    let lost: usize = s.attempted[1..].iter().sum();
    let n = got.lock().unwrap();
    let siem: Vec<_> = n.iter().filter(|n| n.text.contains("siem")).collect();
    assert_eq!(siem.len(), 1, "exactly one notice: {n:?}");
    assert!(
        siem[0].text.contains(&lost.to_string()),
        "notice must carry the lost count {lost}: {}",
        siem[0].text
    );
    // The local file still received everything.
    let hosts: Vec<String> = local_json(&dir)
        .iter()
        .filter_map(|r| r["data"]["host"].as_str().map(String::from))
        .collect();
    assert!(hosts.contains(&"lost.example".to_string()));
}

// @spec AUD-ANCHOR-002
#[test]
fn index_records_start_time_and_final_hash() {
    let (_t, dir) = sessions_dir();
    let out = AuditWriter::start(config(&dir), vec![], header())
        .unwrap()
        .0
        .seal(end(1));
    let idx = read_index(&dir).unwrap();
    assert_eq!(idx.len(), 1);
    assert_eq!(idx[0].session_id, SESSION_ID);
    assert_eq!(idx[0].final_hash, out.final_hash);
    assert_eq!(idx[0].status, SealStatus::Sealed);
    assert_eq!(
        idx[0].start,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    );
    assert!(idx[0].end >= idx[0].start);
}

// @spec AUD-WR-005
#[test]
fn sync_happens_within_about_a_second_while_running() {
    let (_t, dir) = sessions_dir();
    let mut s = LocalFileSink::new(&dir, "S");
    s.open(&sealed(0, "{}")).unwrap();
    let base = s.stats.syncs.load(Ordering::SeqCst);
    s.write(&[sealed(1, "{}")]).unwrap();
    thread::sleep(Duration::from_millis(1100));
    s.write(&[sealed(2, "{}")]).unwrap();
    assert!(
        s.stats.syncs.load(Ordering::SeqCst) > base,
        "no sync after a second of writes"
    );
}

// ================================================================== review round 2

// @spec AUD-FLOOD-004, AUD-EVT-004
#[test]
fn open_run_is_flushed_before_the_seal() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    for i in 0..5 {
        h.send(denied_connect(100 + i, "10.9.9.9:22")).unwrap();
    }
    w.seal(end(200));
    let v = local_json(&dir);
    assert_eq!(
        types(&v),
        ["session.start", "audit.coalesced", "session.end"]
    );
    assert_eq!(v[1]["data"]["count"], "5");
    assert_eq!(v[1]["data"]["first_ev_ns"], "100");
    assert_eq!(v[1]["data"]["last_ev_ns"], "104");
    assert_eq!(v[1]["data"]["dest"], "10.9.9.9:22");
    assert_eq!(v[1]["data"]["type"], "net.connect");
    assert_eq!(v[1]["data"]["decision"], "deny");
    assert_eq!(
        v[2]["data"]["counts"]["net.connect"]["deny"], "5",
        "counts are events, not records"
    );
    assert!(
        v[2]["data"]["counts"].get("audit.coalesced").is_none(),
        "writer records are not counted as events"
    );
}

// @spec AUD-FLOOD-004
#[test]
fn open_run_is_flushed_before_cap_reached() {
    let (_t, dir) = sessions_dir();
    let mut c = config(&dir);
    c.cap_bytes = 2048;
    let (w, h) = AuditWriter::start(c, vec![], header()).unwrap();
    for i in 0..5 {
        h.send(denied_connect(100 + i, "10.9.9.9:22")).unwrap();
    }
    h.send(event(
        300,
        EventType::DnsResolve,
        json!({"host": "big.example", "decision": "allow", "pad": "x".repeat(3000)}),
    ))
    .unwrap();
    w.seal(end(400));
    let v = local_json(&dir);
    assert_eq!(
        types(&v),
        [
            "session.start",
            "audit.coalesced",
            "audit.cap_reached",
            "session.end"
        ]
    );
    assert_eq!(v[1]["data"]["count"], "5");
    let end = &v[3]["data"];
    assert_eq!(end["suppressed"]["dns.resolve"]["allow"], "1");
    assert_eq!(end["counts"]["net.connect"]["deny"], "5");
    assert_eq!(
        end["counts"]["dns.resolve"]["allow"], "1",
        "suppressed events were still received"
    );
}

// @spec AUD-FLOOD-004, AUD-WR-004
#[test]
fn open_run_is_flushed_within_about_a_second_without_further_events() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    h.send(denied_connect(1, "10.9.9.9:22")).unwrap();
    h.send(denied_connect(2, "10.9.9.9:22")).unwrap();
    // About a second; allow for a loaded machine, but not for "only at the seal".
    let t0 = std::time::Instant::now();
    let mut mid = local_json(&dir);
    while types(&mid).len() < 2 && t0.elapsed() < Duration::from_secs(4) {
        thread::sleep(Duration::from_millis(50));
        mid = local_json(&dir);
    }
    assert_eq!(
        types(&mid),
        ["session.start", "audit.coalesced"],
        "run not flushed while idle"
    );
    assert_eq!(mid[1]["data"]["count"], "2");
    // The run is closed: an identical denial now starts a new run, here a run of one.
    h.send(denied_connect(3, "10.9.9.9:22")).unwrap();
    w.seal(end(10));
    let v = local_json(&dir);
    assert_eq!(
        types(&v),
        [
            "session.start",
            "audit.coalesced",
            "net.connect",
            "session.end"
        ]
    );
    assert_eq!(v[2]["ev_ns"], "3");
    assert_eq!(v[3]["data"]["counts"]["net.connect"]["deny"], "3");
}

// @spec AUD-FLOOD-001
#[test]
fn run_window_is_measured_from_the_first_event() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    // 0, 0.6 s, 1.0 s are within 1 s of the first; 1.2 s is not, even though it is 0.2 s after the previous.
    for ns in [0u64, 600_000_000, 1_000_000_000, 1_200_000_000] {
        h.send(denied_connect(ns, "10.9.9.9:22")).unwrap();
    }
    w.seal(end(2_000_000_000));
    let v = local_json(&dir);
    assert_eq!(
        types(&v),
        [
            "session.start",
            "audit.coalesced",
            "net.connect",
            "session.end"
        ]
    );
    assert_eq!(v[1]["data"]["count"], "3");
    assert_eq!(v[1]["data"]["last_ev_ns"], "1000000000");
    assert_eq!(v[2]["ev_ns"], "1200000000");
}

// @spec AUD-FLOOD-001
#[test]
fn coalescing_key_includes_type_and_decision() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    h.send(event(
        1,
        EventType::NetConnect,
        json!({"dest": "a.example:443", "decision": "deny"}),
    ))
    .unwrap();
    h.send(event(
        2,
        EventType::NetRequest,
        json!({"dest": "a.example:443", "decision": "deny"}),
    ))
    .unwrap();
    h.send(event(
        3,
        EventType::NetRequest,
        json!({"dest": "a.example:443", "decision": "deny_degraded"}),
    ))
    .unwrap();
    w.seal(end(10));
    assert_eq!(
        types(&local_json(&dir)),
        [
            "session.start",
            "net.connect",
            "net.request",
            "net.request",
            "session.end"
        ]
    );
}

// @spec AUD-STORE-003, AUD-ANCHOR-002, AUD-WR-001
#[test]
fn concurrent_sessions_in_one_sessions_dir_stay_separate_and_intact() {
    let (_t, dir) = sessions_dir();
    let ids: Vec<String> = (0..6)
        .map(|i| ulid::Ulid::from_parts(1_700_000_000_000 + i, i as u128).to_string())
        .collect();
    let finals: Vec<[u8; 32]> = thread::scope(|s| {
        let hs: Vec<_> = ids
            .iter()
            .map(|id| {
                let dir = dir.clone();
                let id = id.clone();
                s.spawn(move || {
                    let mut c = config(&dir);
                    c.session_id = id.clone();
                    let (w, h) = AuditWriter::start(c, vec![], header()).unwrap();
                    for i in 0..300 {
                        h.send(event(
                            i,
                            EventType::DnsResolve,
                            json!({"host": format!("{id}-{i}.example"), "decision": "allow"}),
                        ))
                        .unwrap();
                    }
                    w.seal(end(1_000)).final_hash
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (id, fin) in ids.iter().zip(&finals) {
        let p = dir.join(format!("{id}.jsonl"));
        assert_eq!(
            sandbox_core::audit::verify::verify_file(&p).unwrap(),
            sandbox_core::audit::verify::VerifyStatus::IntactSealed
        );
        let text = std::fs::read_to_string(&p).unwrap();
        for other in ids.iter().filter(|o| *o != id) {
            assert!(
                !text.contains(&format!("{other}-")),
                "records of {other} leaked into {id}"
            );
        }
        assert_eq!(text.lines().count(), 302);
        let _ = fin;
    }
    let idx = read_index(&dir).unwrap();
    assert_eq!(idx.len(), 6);
    for (id, fin) in ids.iter().zip(&finals) {
        let e = idx
            .iter()
            .find(|e| &e.session_id == id)
            .expect("index entry per session");
        assert_eq!(&e.final_hash, fin);
    }
}

// @spec AUD-ANCHOR-002
#[test]
fn concurrent_index_appends_never_interleave() {
    use sandbox_core::audit::store::{IndexEntry, append_index};
    let (_t, dir) = sessions_dir();
    thread::scope(|s| {
        for t in 0..16u8 {
            let dir = dir.clone();
            s.spawn(move || {
                for n in 0..50u8 {
                    let e = IndexEntry {
                        session_id: format!("{t:02}-{n:02}-{}", "Z".repeat(200)),
                        start: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
                        end: SystemTime::UNIX_EPOCH + Duration::from_secs(2),
                        status: SealStatus::Sealed,
                        final_hash: [t ^ n; 32],
                        name: String::new(),
                        desc: String::new(),
                    };
                    append_index(&dir, &e).unwrap();
                }
            });
        }
    });
    let raw = std::fs::read_to_string(dir.join("index.jsonl")).unwrap();
    assert!(raw.ends_with('\n'));
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 800);
    for l in &lines {
        serde_json::from_str::<Value>(l).unwrap_or_else(|e| panic!("interleaved line {l:?}: {e}"));
    }
    let idx = read_index(&dir).unwrap();
    assert_eq!(idx.len(), 800);
    let mut ids: Vec<&str> = idx.iter().map(|e| e.session_id.as_str()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 800, "every entry present exactly once");
}

/// CI's hosted runners and kernel VMs aren't the reference hardware: `MUZZLE_PERF_RELAX=N`
/// multiplies the budgets (CI sets 3, as for `make bench-check`, REL-BENCH-004).
fn relax() -> u32 {
    std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}

// ------------------------------------------------------------------ DASH-NAME-005

// @spec DASH-NAME-005, AUD-ANCHOR-002
#[test]
fn index_entry_carries_the_final_name_and_description() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    h.set_name("shortlink", "");
    h.set_name("api", "fixes the api");
    w.seal(end(1));
    let idx = read_index(&dir).unwrap();
    assert_eq!(idx[0].name, "api", "the last name set wins");
    assert_eq!(idx[0].desc, "fixes the api");
    let raw = std::fs::read_to_string(dir.join("index.jsonl")).unwrap();
    let v: Value = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
    assert_eq!(v["name"], "api");
    assert_eq!(v["desc"], "fixes the api");
}

#[test]
fn index_entry_of_an_aborted_session_carries_its_name() {
    let (_t, dir) = sessions_dir();
    let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
    h.set_name("gitops", "ci edits");
    w.seal(sandbox_core::audit::events::session_abort(
        1,
        sandbox_core::audit::events::AbortReason::PolicyUntrusted,
        "refused",
    ));
    let idx = read_index(&dir).unwrap();
    assert_eq!(idx[0].status, SealStatus::Aborted);
    assert_eq!(
        (idx[0].name.as_str(), idx[0].desc.as_str()),
        ("gitops", "ci edits")
    );
}

#[test]
fn index_entry_name_set_just_before_the_seal_is_kept() {
    // set_name travels with the event queue: a rename right before the seal still lands.
    for _ in 0..20 {
        let (_t, dir) = sessions_dir();
        let (w, h) = AuditWriter::start(config(&dir), vec![], header()).unwrap();
        h.set_name("late", "x");
        w.seal(end(1));
        assert_eq!(read_index(&dir).unwrap()[0].name, "late");
    }
}

#[test]
fn index_entries_written_before_names_existed_still_read() {
    let (_t, dir) = sessions_dir();
    let old = format!(
        "{{\"end\":\"2026-01-01T00:00:02Z\",\"final_hash\":\"{}\",\"session_id\":\"OLD\",\"start\":\"2026-01-01T00:00:01Z\",\"status\":\"sealed\"}}\n",
        "ab".repeat(32)
    );
    std::fs::write(dir.join("index.jsonl"), old).unwrap();
    let idx = read_index(&dir).unwrap();
    assert_eq!(idx.len(), 1);
    assert_eq!(idx[0].session_id, "OLD");
    assert_eq!((idx[0].name.as_str(), idx[0].desc.as_str()), ("", ""));
}

#[test]
fn index_entry_round_trips_escaped_names() {
    use sandbox_core::audit::store::{IndexEntry, append_index};
    let (_t, dir) = sessions_dir();
    let e = IndexEntry {
        session_id: "S".into(),
        start: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
        end: SystemTime::UNIX_EPOCH + Duration::from_secs(2),
        status: SealStatus::Sealed,
        final_hash: [1; 32],
        name: "a\\u{202e}b \"quoted\"".into(),
        desc: "line\\u{a}two".into(),
    };
    append_index(&dir, &e).unwrap();
    assert_eq!(read_index(&dir).unwrap(), vec![e]);
}
