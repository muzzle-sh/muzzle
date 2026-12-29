//! The session's advertisement observer: the record of the host's protected refs follows the
//! host's own answer to `info/refs?service=git-receive-pack` (GATE-PUSH-025).

use std::sync::{Arc, Mutex};

use egress::observe::{Ended, Flow, ResponseObserver};
use muzzle_cli::advertobs::AdvertObserver;
use sandbox_core::gate::ci::{ADVERT_DECODED_LIMIT, AdvertBook, AdvertisedRef};
use sandbox_core::gate::push::repo_from_url;

const A: &str = "1111111111111111111111111111111111111111";
const B: &str = "2222222222222222222222222222222222222222";

fn pkt(p: &[u8]) -> Vec<u8> {
    let mut v = format!("{:04x}", p.len() + 4).into_bytes();
    v.extend_from_slice(p);
    v
}

fn advert() -> Vec<u8> {
    let mut b = pkt(b"# service=git-receive-pack\n");
    b.extend_from_slice(b"0000");
    b.extend(pkt(format!(
        "{A} refs/heads/feat\0report-status side-band-64k\n"
    )
    .as_bytes()));
    b.extend(pkt(format!("{B} refs/heads/main\n").as_bytes()));
    b.extend_from_slice(b"0000");
    b
}

fn ct() -> Vec<(String, Vec<u8>)> {
    vec![(
        "Content-Type".into(),
        b"application/x-git-receive-pack-advertisement".to_vec(),
    )]
}

fn observer(book: &Arc<Mutex<AdvertBook>>) -> AdvertObserver {
    AdvertObserver::new(
        book.clone(),
        repo_from_url("https://github.com/o/r.git").unwrap(),
        &["refs/heads/main".to_string()],
    )
}

fn record(book: &Arc<Mutex<AdvertBook>>) -> Option<Vec<AdvertisedRef>> {
    book.lock()
        .unwrap()
        .get(&repo_from_url("https://github.com/o/r").unwrap())
        .map(|r| r.to_vec())
}

fn main_at(o: &str) -> Vec<AdvertisedRef> {
    vec![AdvertisedRef {
        refname: "refs/heads/main".into(),
        oid: o.into(),
    }]
}

// @spec GATE-PUSH-025
#[test]
fn advertobs_records_at_the_lists_flush() {
    let book = Arc::new(Mutex::new(AdvertBook::default()));
    let mut o = observer(&book);
    assert_eq!(o.limit(), ADVERT_DECODED_LIMIT);
    assert_eq!(o.head(200, &ct()), Flow::More);
    let b = advert();
    assert_eq!(o.body(&b[..b.len() - 4]), Flow::More);
    assert_eq!(record(&book), None, "not before the list ends");
    // The list's flush: recorded at once, before git sees the bytes, and done.
    assert_eq!(o.body(&b[b.len() - 4..]), Flow::Done);
    assert_eq!(record(&book), Some(main_at(B)));
}

// @spec GATE-PUSH-025
#[test]
fn advertobs_cut_off_keeps_what_was_read() {
    let book = Arc::new(Mutex::new(AdvertBook::default()));
    book.lock().unwrap().record(
        &repo_from_url("https://github.com/o/r").unwrap(),
        main_at(A),
    );
    let mut o = observer(&book);
    o.head(200, &ct());
    let b = advert();
    // Cut inside main's packet: nothing protected read, so the record becomes empty.
    o.body(&b[..b.len() - 10]);
    o.end(Ended::CutOff);
    assert_eq!(record(&book), Some(vec![]));
    // Cut after main's packet: main.
    let mut o = observer(&book);
    o.head(200, &ct());
    o.body(&b[..b.len() - 4]);
    o.end(Ended::Complete);
    assert_eq!(record(&book), Some(main_at(B)));
}

// @spec GATE-PUSH-025
#[test]
fn advertobs_other_answers_leave_the_record() {
    let book = Arc::new(Mutex::new(AdvertBook::default()));
    book.lock().unwrap().record(
        &repo_from_url("https://github.com/o/r").unwrap(),
        main_at(A),
    );
    for st in [401, 403, 404, 500] {
        let mut o = observer(&book);
        assert_eq!(o.head(st, &ct()), Flow::Done, "{st}");
        o.end(Ended::Complete);
        assert_eq!(record(&book), Some(main_at(A)), "{st}");
    }
    let mut o = observer(&book);
    assert_eq!(
        o.head(200, &[("content-type".into(), b"text/html".to_vec())]),
        Flow::Done
    );
    o.end(Ended::Complete);
    assert_eq!(record(&book), Some(main_at(A)));
    // No Content-Type at all.
    let mut o = observer(&book);
    assert_eq!(o.head(200, &[]), Flow::Done);
    o.end(Ended::CutOff);
    assert_eq!(record(&book), Some(main_at(A)));
}
