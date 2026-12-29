//! Response observers (EGR-RESP): GATE reads a host's answer to a request it allowed.

/// The most decoded bytes passed to an observer in one call (EGR-RESP-004).
pub const MAX_RUN: usize = 64 * 1024;

/// What an observer wants next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    More,
    /// Pass nothing more.
    Done,
}

/// How an observed response ended (EGR-RESP-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Complete,
    CutOff,
}

/// Reads one response. It can't change the bytes or refuse the response.
pub trait ResponseObserver: Send {
    /// Decoded bytes past which the observer is cut off (EGR-RESP-004).
    fn limit(&self) -> usize;
    /// The final response's status and headers, once.
    fn head(&mut self, status: u16, headers: &[(String, Vec<u8>)]) -> Flow;
    /// The next run of decoded body bytes, at most [`MAX_RUN`].
    fn body(&mut self, decoded: &[u8]) -> Flow;
    /// How the response ended, once, unless the observer said [`Flow::Done`] first.
    fn end(&mut self, how: Ended);
}

use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The observer, behind the decoder: takes decoded output in runs of at most [`MAX_RUN`].
struct Sink {
    obs: Box<dyn ResponseObserver>,
    limit: usize,
    passed: usize,
    /// No more calls: the observer said Done, was cut off, or panicked.
    stopped: bool,
}

impl Sink {
    /// Call the observer; a panic stops it without a further call (EGR-RESP-002).
    fn call(&mut self, f: impl FnOnce(&mut dyn ResponseObserver) -> Flow) {
        if self.stopped {
            return;
        }
        match catch_unwind(AssertUnwindSafe(|| f(&mut *self.obs))) {
            Ok(Flow::More) => {}
            Ok(Flow::Done) | Err(_) => self.stopped = true,
        }
    }
    fn cut_off(&mut self) {
        if !self.stopped {
            self.stopped = true;
            let _ = catch_unwind(AssertUnwindSafe(|| self.obs.end(Ended::CutOff)));
        }
    }
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.stopped {
            return Err(std::io::Error::other("observer stopped"));
        }
        let n = buf.len().min(MAX_RUN);
        if self.passed + n > self.limit {
            self.cut_off();
            return Err(std::io::Error::other("observer limit"));
        }
        self.passed += n;
        self.call(|o| o.body(&buf[..n]));
        if self.stopped {
            return Err(std::io::Error::other("observer stopped"));
        }
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum Dec {
    Identity(Sink),
    Gzip(flate2::write::GzDecoder<Sink>),
    /// `deflate`: zlib-wrapped or raw, told apart by the first two bytes.
    DeflateHead(Sink, Vec<u8>),
    Zlib(flate2::write::ZlibDecoder<Sink>),
    Raw(flate2::write::DeflateDecoder<Sink>),
    Brotli(Box<brotli::DecompressorWriter<Sink>>),
    /// An encoding the observer can't be given: cut off at the first body byte.
    Unknown(Sink),
}

impl Dec {
    fn sink(&mut self) -> &mut Sink {
        match self {
            Dec::Identity(s) | Dec::DeflateHead(s, _) | Dec::Unknown(s) => s,
            Dec::Gzip(d) => d.get_mut(),
            Dec::Zlib(d) => d.get_mut(),
            Dec::Raw(d) => d.get_mut(),
            Dec::Brotli(d) => d.get_mut(),
        }
    }
}

/// Feeds one response to its observer (EGR-RESP-001 to -004). Dropped before [`Feed::end`],
/// it reports the response cut off.
pub(crate) struct Feed {
    dec: Option<Dec>,
}

impl Feed {
    /// `encoding` is the response's `Content-Encoding`, if any.
    // @spec EGR-RESP-001, EGR-RESP-002, EGR-RESP-004
    pub(crate) fn new(
        obs: Box<dyn ResponseObserver>,
        status: u16,
        headers: &[(String, Vec<u8>)],
    ) -> Feed {
        let limit = obs.limit();
        let mut sink = Sink {
            obs,
            limit,
            passed: 0,
            stopped: false,
        };
        sink.call(|o| o.head(status, headers));
        let enc: Vec<String> = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
            .flat_map(|(_, v)| {
                String::from_utf8_lossy(v)
                    .split(',')
                    .map(|e| e.trim().to_ascii_lowercase())
                    .filter(|e| !e.is_empty() && e != "identity")
                    .collect::<Vec<_>>()
            })
            .collect();
        let dec = match enc.as_slice() {
            [] => Dec::Identity(sink),
            [e] if e == "gzip" || e == "x-gzip" => Dec::Gzip(flate2::write::GzDecoder::new(sink)),
            [e] if e == "deflate" => Dec::DeflateHead(sink, Vec::new()),
            [e] if e == "br" => Dec::Brotli(Box::new(brotli::DecompressorWriter::new(sink, 4096))),
            _ => Dec::Unknown(sink),
        };
        Feed { dec: Some(dec) }
    }

    fn stopped(&mut self) -> bool {
        self.dec.as_mut().is_none_or(|d| d.sink().stopped)
    }

    /// The next de-chunked body bytes, as the upstream sent them.
    pub(crate) fn body(&mut self, raw: &[u8]) {
        if raw.is_empty() || self.stopped() {
            return;
        }
        let Some(dec) = self.dec.as_mut() else { return };
        let r = match dec {
            Dec::Identity(s) => {
                let mut rest = raw;
                let mut r = Ok(());
                while !rest.is_empty() {
                    match s.write(rest) {
                        Ok(n) => rest = &rest[n..],
                        Err(e) => {
                            r = Err(e);
                            break;
                        }
                    }
                }
                r
            }
            Dec::Gzip(d) => d.write_all(raw),
            Dec::Zlib(d) => d.write_all(raw),
            Dec::Raw(d) => d.write_all(raw),
            Dec::Brotli(d) => d.write_all(raw),
            Dec::Unknown(_) => Err(std::io::Error::other("unknown encoding")),
            Dec::DeflateHead(_, head) => {
                head.extend_from_slice(raw);
                if head.len() < 2 {
                    return;
                }
                let zlib =
                    head[0] & 0x0f == 8 && (u16::from(head[0]) << 8 | u16::from(head[1])) % 31 == 0;
                let Some(Dec::DeflateHead(sink, head)) = self.dec.take() else {
                    return;
                };
                let (next, r) = if zlib {
                    let mut d = flate2::write::ZlibDecoder::new(sink);
                    let r = d.write_all(&head);
                    (Dec::Zlib(d), r)
                } else {
                    let mut d = flate2::write::DeflateDecoder::new(sink);
                    let r = d.write_all(&head);
                    (Dec::Raw(d), r)
                };
                self.dec = Some(next);
                r
            }
        };
        if r.is_err() {
            // Corrupt input, the limit, Done, or a panic: the sink knows which.
            if let Some(d) = self.dec.as_mut() {
                d.sink().cut_off();
            }
        }
    }

    /// The body ended by its framing.
    pub(crate) fn end(mut self) {
        let Some(mut dec) = self.dec.take() else {
            return;
        };
        let finished = match &mut dec {
            Dec::Identity(_) => Ok(()),
            Dec::Gzip(d) => d.try_finish(),
            Dec::Zlib(d) => d.try_finish(),
            Dec::Raw(d) => d.try_finish(),
            Dec::Brotli(d) => d.flush(),
            // Too short to tell zlib from raw: not a deflate stream, unless it was empty.
            Dec::DeflateHead(_, h) if h.is_empty() => Ok(()),
            Dec::DeflateHead(..) | Dec::Unknown(_) => Err(std::io::Error::other("undecodable")),
        };
        let mut sink = match dec {
            Dec::Brotli(d) if finished.is_ok() => match d.into_inner() {
                Ok(s) => s,
                Err(mut s) => {
                    s.cut_off();
                    return;
                }
            },
            mut d => {
                if finished.is_err() {
                    d.sink().cut_off();
                    return;
                }
                match d {
                    Dec::Identity(s) | Dec::DeflateHead(s, _) | Dec::Unknown(s) => s,
                    Dec::Gzip(d) => match d.finish() {
                        Ok(s) => s,
                        Err(_) => return,
                    },
                    Dec::Zlib(d) => match d.finish() {
                        Ok(s) => s,
                        Err(_) => return,
                    },
                    Dec::Raw(d) => match d.finish() {
                        Ok(s) => s,
                        Err(_) => return,
                    },
                    Dec::Brotli(mut d) => {
                        d.get_mut().cut_off();
                        return;
                    }
                }
            }
        };
        if !sink.stopped {
            sink.stopped = true;
            let _ = catch_unwind(AssertUnwindSafe(|| sink.obs.end(Ended::Complete)));
        }
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        if let Some(d) = self.dec.as_mut() {
            d.sink().cut_off();
        }
    }
}
