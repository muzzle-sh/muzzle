//! The session's push response observer: GATE's report reader feeding the push record
//! (GATE-PUSH-014, GATE-PUSH-019 to -021, through EGR-RESP).

use std::sync::{Arc, Mutex};

use egress::observe::{Ended, Flow, ResponseObserver};
use sandbox_core::gate::push::{
    Command, PushLedger, REPORT_DECODED_LIMIT, RepoId, ReportReader, ReportStep,
};

/// Records a forwarded push's accepted refs into the session's ledger.
pub struct PushObserver {
    ledger: Arc<Mutex<PushLedger>>,
    repo: RepoId,
    commands: Vec<Command>,
    reader: ReportReader,
}

impl PushObserver {
    /// For the push to `repo` with `commands`, whose decoded request body starts with
    /// `request_body`.
    pub fn new(
        ledger: Arc<Mutex<PushLedger>>,
        repo: RepoId,
        commands: Vec<Command>,
        request_body: &[u8],
    ) -> PushObserver {
        PushObserver {
            ledger,
            repo,
            commands,
            reader: ReportReader::new(request_body),
        }
    }

    /// Record at the report's flush (GATE-PUSH-020); say Done once decided (GATE-PUSH-021).
    fn step(&mut self, s: ReportStep) -> Flow {
        match s {
            ReportStep::More => Flow::More,
            ReportStep::Done(None) => Flow::Done,
            ReportStep::Done(Some(accepted)) => {
                self.ledger
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record(&self.repo, false, &self.commands, &accepted);
                Flow::Done
            }
        }
    }
}

// @spec GATE-PUSH-014, GATE-PUSH-019, GATE-PUSH-020, GATE-PUSH-021
impl ResponseObserver for PushObserver {
    fn limit(&self) -> usize {
        REPORT_DECODED_LIMIT
    }
    fn head(&mut self, status: u16, headers: &[(String, Vec<u8>)]) -> Flow {
        let ct = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_slice());
        let s = self.reader.head(status, ct);
        self.step(s)
    }
    fn body(&mut self, decoded: &[u8]) -> Flow {
        let s = self.reader.body(decoded);
        self.step(s)
    }
    /// Ended before the report's flush: nothing is recorded (GATE-PUSH-019).
    fn end(&mut self, _: Ended) {}
}
