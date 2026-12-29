//! The session's receive-pack advertisement observer: GATE's advertisement reader feeding the
//! session's record of the host's protected refs (GATE-PUSH-025, through EGR-RESP).

use std::sync::{Arc, Mutex};

use egress::observe::{Ended, Flow, ResponseObserver};
use sandbox_core::gate::ci::{ADVERT_DECODED_LIMIT, AdvertBook, AdvertReader, AdvertStep};
use sandbox_core::gate::push::RepoId;

/// Records the protected refs a `git-receive-pack` advertisement lists for `repo`.
pub struct AdvertObserver {
    book: Arc<Mutex<AdvertBook>>,
    repo: RepoId,
    reader: Option<AdvertReader>,
}

impl AdvertObserver {
    pub fn new(book: Arc<Mutex<AdvertBook>>, repo: RepoId, protected: &[String]) -> AdvertObserver {
        AdvertObserver {
            book,
            repo,
            reader: Some(AdvertReader::new(protected)),
        }
    }

    /// Replace the record with what was read, once; an answer that isn't an advertisement
    /// leaves it.
    fn record(&mut self) {
        if let Some(refs) = self.reader.take().and_then(AdvertReader::finish) {
            self.book
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record(&self.repo, refs);
        }
    }

    fn step(&mut self, s: AdvertStep) -> Flow {
        match s {
            AdvertStep::More => Flow::More,
            AdvertStep::Done => {
                self.record();
                Flow::Done
            }
        }
    }
}

// @spec GATE-PUSH-025
impl ResponseObserver for AdvertObserver {
    fn limit(&self) -> usize {
        ADVERT_DECODED_LIMIT
    }
    fn head(&mut self, status: u16, headers: &[(String, Vec<u8>)]) -> Flow {
        let ct = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_slice());
        let Some(r) = self.reader.as_mut() else {
            return Flow::Done;
        };
        let s = r.head(status, ct);
        self.step(s)
    }
    fn body(&mut self, decoded: &[u8]) -> Flow {
        let Some(r) = self.reader.as_mut() else {
            return Flow::Done;
        };
        let s = r.body(decoded);
        self.step(s)
    }
    /// Cut off, at the limit or ended early: what was read before stands.
    fn end(&mut self, _: Ended) {
        self.record();
    }
}
