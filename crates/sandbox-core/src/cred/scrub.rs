//! Response scrubbing on hosts with a bound credential (CRED-SCR).

use std::sync::LazyLock;

use aho_corasick::{AhoCorasick, MatchKind};

/// The longest token-pattern run held back while it may still grow (CRED-SCR-004).
const TOKEN_RUN_CAP: usize = 512;

/// A token pattern's literal lead and the bytes its run may continue with.
struct Lead {
    lead: &'static [u8],
    run: fn(u8) -> bool,
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}
fn alnum_us(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
fn alnum_us_dash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}
fn upper_digit(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}
fn alnum_dash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}
fn jwt(b: u8) -> bool {
    alnum_us_dash(b) || b == b'.'
}
fn path(b: u8) -> bool {
    alnum_us_dash(b) || b == b'/'
}
fn telegram(b: u8) -> bool {
    alnum_us_dash(b) || b == b':'
}
fn any(_: u8) -> bool {
    true
}

const LEADS: &[Lead] = &[
    Lead {
        lead: b"ghp_",
        run: alnum,
    },
    Lead {
        lead: b"gho_",
        run: alnum,
    },
    Lead {
        lead: b"ghu_",
        run: alnum,
    },
    Lead {
        lead: b"ghs_",
        run: alnum,
    },
    Lead {
        lead: b"ghr_",
        run: alnum,
    },
    Lead {
        lead: b"github_pat_",
        run: alnum_us,
    },
    Lead {
        lead: b"sk-",
        run: alnum_us_dash,
    },
    Lead {
        lead: b"AKIA",
        run: upper_digit,
    },
    Lead {
        lead: b"ASIA",
        run: upper_digit,
    },
    Lead {
        lead: b"xoxa-",
        run: alnum_dash,
    },
    Lead {
        lead: b"xoxb-",
        run: alnum_dash,
    },
    Lead {
        lead: b"xoxp-",
        run: alnum_dash,
    },
    Lead {
        lead: b"xoxr-",
        run: alnum_dash,
    },
    Lead {
        lead: b"eyJ",
        run: jwt,
    },
    Lead {
        lead: b"hooks.slack.com/services/",
        run: path,
    },
    Lead {
        lead: b"api.telegram.org/bot",
        run: telegram,
    },
    Lead {
        lead: b"-----BEGIN ",
        run: any,
    },
];

static TOKEN_RES: LazyLock<Vec<(&'static str, regex::bytes::Regex)>> = LazyLock::new(|| {
    crate::audit::scrub::TOKEN_PATTERNS
        .iter()
        .map(|(k, r)| (*k, regex::bytes::Regex::new(r).expect("pattern compiles")))
        .collect()
});

/// A streaming scrubber over one body or one WebSocket message stream.
pub struct StreamScrubber {
    ac: Option<AhoCorasick>,
    /// Replacement per literal pattern index.
    repl: Vec<Vec<u8>>,
    literals: Vec<Vec<u8>>,
    longest: usize,
    pending: Vec<u8>,
}

struct Hit {
    start: usize,
    end: usize,
    repl: Vec<u8>,
}

impl StreamScrubber {
    /// `values` are (real value, placeholder) pairs; token patterns are always matched.
    // @spec CRED-SCR-001, CRED-SCR-002, CRED-SCR-004
    pub fn new(values: &[(Vec<u8>, String)]) -> StreamScrubber {
        let mut literals = Vec::new();
        let mut repl = Vec::new();
        for (v, ph) in values {
            if v.len() < crate::audit::scrub::MIN_SECRET_LEN {
                continue;
            }
            for var in crate::audit::scrub::literal_variants(v) {
                if !literals.contains(&var) {
                    literals.push(var);
                    repl.push(ph.as_bytes().to_vec());
                }
            }
        }
        let ac = (!literals.is_empty()).then(|| {
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&literals)
                .expect("literal patterns build")
        });
        let longest = literals.iter().map(Vec::len).max().unwrap_or(0);
        StreamScrubber {
            ac,
            repl,
            literals,
            longest,
            pending: Vec::new(),
        }
    }

    /// Complete matches in `buf`. With `eof` false, a token match reaching the end of `buf` is
    /// still growing and returned separately as the start of a hold.
    fn hits(&self, buf: &[u8], eof: bool) -> (Vec<Hit>, Option<usize>) {
        let mut hits: Vec<Hit> = Vec::new();
        if let Some(ac) = &self.ac {
            for m in ac.find_iter(buf) {
                hits.push(Hit {
                    start: m.start(),
                    end: m.end(),
                    repl: self.repl[m.pattern().as_usize()].clone(),
                });
            }
        }
        // Token patterns in the gaps between literal hits.
        let mut tokens: Vec<(usize, usize, usize)> = Vec::new();
        for (i, (_, re)) in TOKEN_RES.iter().enumerate() {
            for m in re.find_iter(buf) {
                if !hits.iter().any(|h| m.start() < h.end && h.start < m.end()) {
                    tokens.push((m.start(), m.end(), i));
                }
            }
        }
        tokens.sort();
        let mut growing = None;
        let mut last = 0;
        for (st, en, i) in tokens {
            if st < last {
                continue;
            }
            if !eof && en == buf.len() {
                growing = Some(st);
                break;
            }
            hits.push(Hit {
                start: st,
                end: en,
                repl: format!("muzzle_redacted_{}", TOKEN_RES[i].0).into_bytes(),
            });
            last = en;
        }
        hits.sort_by_key(|h| h.start);
        if let Some(g) = growing {
            hits.retain(|h| h.end <= g);
        }
        (hits, growing)
    }

    /// Where the held-back tail of `buf` starts: the earliest position at or after `from` whose
    /// suffix could still become a match.
    fn hold_start(&self, buf: &[u8], from: usize) -> usize {
        let n = buf.len();
        let window = self.max_holdback().min(n - from);
        for i in n - window..n {
            let tail = &buf[i..];
            if self
                .literals
                .iter()
                .any(|l| l.len() > tail.len() && l.starts_with(tail))
            {
                return i;
            }
            let lead_prefix = LEADS.iter().any(|l| {
                if l.lead.len() > tail.len() {
                    l.lead.starts_with(tail)
                } else {
                    tail.starts_with(l.lead) && tail[l.lead.len()..].iter().all(|b| (l.run)(*b))
                }
            });
            if lead_prefix {
                return i;
            }
        }
        n
    }

    fn emit(buf: &[u8], hits: &[Hit], upto: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(upto);
        let mut at = 0;
        for h in hits.iter().filter(|h| h.end <= upto) {
            out.extend_from_slice(&buf[at..h.start]);
            out.extend_from_slice(&h.repl);
            at = h.end;
        }
        out.extend_from_slice(&buf[at..upto]);
        out
    }

    /// Feed a chunk; returns the bytes that can be forwarded now.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(chunk);
        let (hits, growing) = self.hits(&buf, false);
        let after = hits.last().map(|h| h.end).unwrap_or(0);
        let mut hold = match growing {
            Some(g) => g,
            None => self.hold_start(&buf, after),
        };
        if buf.len() - hold > self.max_holdback() {
            // A run longer than the bound: finalize what's there.
            let (hits, _) = self.hits(&buf, true);
            let out = Self::emit(&buf, &hits, buf.len());
            return out;
        }
        hold = hold.max(after);
        let out = Self::emit(&buf, &hits, hold);
        self.pending = buf[hold..].to_vec();
        out
    }
    /// End of stream: the rest.
    pub fn finish(&mut self) -> Vec<u8> {
        let buf = std::mem::take(&mut self.pending);
        let (hits, _) = self.hits(&buf, true);
        Self::emit(&buf, &hits, buf.len())
    }
    /// Bytes currently held back.
    pub fn held(&self) -> usize {
        self.pending.len()
    }
    /// The longest pattern length (the holdback bound).
    pub fn max_holdback(&self) -> usize {
        self.longest.max(TOKEN_RUN_CAP)
    }
}

/// Scrub one header value.
pub fn scrub_header_value(values: &[(Vec<u8>, String)], value: &[u8]) -> Vec<u8> {
    let mut s = StreamScrubber::new(values);
    let mut out = s.push(value);
    out.extend(s.finish());
    out
}

/// The client's HTTP version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientVersion {
    Http10,
    Http11,
    Http2,
}

/// How a scrubbed response body is framed toward the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Unchanged: `HEAD`, `204`, `304`, or no body.
    Untouched,
    Chunked,
    CloseDelimited,
    /// HTTP/2: no length.
    NoLength,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoding {
    Identity,
    Gzip,
    Deflate,
    Brotli,
}

/// The response plan: framing, decoding, and headers to drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponsePlan {
    pub framing: Framing,
    pub decoding: Decoding,
    /// Header names to remove (`Content-Length`, `Content-Encoding`).
    pub remove: Vec<String>,
}

/// Plan the scrubbed response, or refuse it with `unscrubbable_encoding` (CRED-SCR-005/006).
// @spec CRED-SCR-005, CRED-SCR-006
pub fn plan_response(
    method: &str,
    status: u16,
    headers: &[(String, Vec<u8>)],
    client: ClientVersion,
) -> Result<ResponsePlan, &'static str> {
    if method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status)
    {
        return Ok(ResponsePlan {
            framing: Framing::Untouched,
            decoding: Decoding::Identity,
            remove: vec![],
        });
    }
    let encodings: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|(_, v)| {
            String::from_utf8_lossy(v)
                .split(',')
                .map(|e| e.trim().to_ascii_lowercase())
                .filter(|e| !e.is_empty())
                .collect::<Vec<_>>()
        })
        .collect();
    let decoding = match encodings.as_slice() {
        [] => Decoding::Identity,
        [e] => match e.as_str() {
            "identity" => Decoding::Identity,
            "gzip" | "x-gzip" => Decoding::Gzip,
            "deflate" => Decoding::Deflate,
            "br" => Decoding::Brotli,
            _ => return Err("unscrubbable_encoding"),
        },
        _ => return Err("unscrubbable_encoding"),
    };
    let mut remove = vec!["Content-Length".to_string()];
    if !encodings.is_empty() {
        remove.push("Content-Encoding".to_string());
    }
    let framing = match client {
        ClientVersion::Http10 => Framing::CloseDelimited,
        ClientVersion::Http11 => Framing::Chunked,
        ClientVersion::Http2 => Framing::NoLength,
    };
    Ok(ResponsePlan {
        framing,
        decoding,
        remove,
    })
}

enum Inner {
    Identity,
    Gzip(flate2::write::GzDecoder<Vec<u8>>),
    /// zlib-wrapped or raw deflate, decided by the first two bytes.
    Deflate(Option<DeflateKind>, Vec<u8>),
    Brotli(Box<brotli::DecompressorWriter<Vec<u8>>>),
}

enum DeflateKind {
    Zlib(flate2::write::ZlibDecoder<Vec<u8>>),
    Raw(flate2::write::DeflateDecoder<Vec<u8>>),
}

/// A streaming decoder for `gzip`, `deflate` and `br` (Brotli limited to a 16 MiB window).
pub struct Decoder {
    inner: Inner,
    started: bool,
}

const BAD: &str = "unscrubbable_encoding";

impl Decoder {
    pub fn new(d: Decoding) -> Decoder {
        let inner = match d {
            Decoding::Identity => Inner::Identity,
            Decoding::Gzip => Inner::Gzip(flate2::write::GzDecoder::new(Vec::new())),
            Decoding::Deflate => Inner::Deflate(None, Vec::new()),
            // The standard decoder rejects large-window streams.
            Decoding::Brotli => {
                Inner::Brotli(Box::new(brotli::DecompressorWriter::new(Vec::new(), 4096)))
            }
        };
        Decoder {
            inner,
            started: false,
        }
    }
    /// Decode a chunk; `Err("unscrubbable_encoding")` on corrupt input or an oversized window.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<u8>, &'static str> {
        use std::io::Write;
        match &mut self.inner {
            Inner::Identity => Ok(chunk.to_vec()),
            Inner::Gzip(d) => {
                d.write_all(chunk).map_err(|_| BAD)?;
                Ok(std::mem::take(d.get_mut()))
            }
            Inner::Deflate(kind, head) => {
                if kind.is_none() {
                    head.extend_from_slice(chunk);
                    if head.len() < 2 {
                        return Ok(vec![]);
                    }
                    let zlib = head[0] & 0x0f == 8
                        && (u16::from(head[0]) << 8 | u16::from(head[1])) % 31 == 0;
                    *kind = Some(if zlib {
                        DeflateKind::Zlib(flate2::write::ZlibDecoder::new(Vec::new()))
                    } else {
                        DeflateKind::Raw(flate2::write::DeflateDecoder::new(Vec::new()))
                    });
                    let data = std::mem::take(head);
                    return self.push_deflate(&data);
                }
                self.push_deflate(chunk)
            }
            Inner::Brotli(d) => {
                // A large-window stream announces itself in the first byte's WBITS field
                // (0x11 in the low 7 bits); only the standard 16 MiB window is accepted.
                if d.get_ref().is_empty()
                    && !self.started
                    && chunk.first().is_some_and(|b| b & 0x7f == 0x11)
                {
                    return Err(BAD);
                }
                self.started |= !chunk.is_empty();
                d.write_all(chunk).map_err(|_| BAD)?;
                Ok(std::mem::take(d.get_mut()))
            }
        }
    }
    fn push_deflate(&mut self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        use std::io::Write;
        match &mut self.inner {
            Inner::Deflate(Some(DeflateKind::Zlib(d)), _) => {
                d.write_all(data).map_err(|_| BAD)?;
                Ok(std::mem::take(d.get_mut()))
            }
            Inner::Deflate(Some(DeflateKind::Raw(d)), _) => {
                d.write_all(data).map_err(|_| BAD)?;
                Ok(std::mem::take(d.get_mut()))
            }
            _ => Ok(vec![]),
        }
    }
    pub fn finish(&mut self) -> Result<Vec<u8>, &'static str> {
        match std::mem::replace(&mut self.inner, Inner::Identity) {
            Inner::Identity => Ok(vec![]),
            Inner::Gzip(d) => d.finish().map_err(|_| BAD),
            Inner::Deflate(None, head) if head.is_empty() => Ok(vec![]),
            Inner::Deflate(None, _) => Err(BAD),
            Inner::Deflate(Some(DeflateKind::Zlib(d)), _) => d.finish().map_err(|_| BAD),
            Inner::Deflate(Some(DeflateKind::Raw(d)), _) => d.finish().map_err(|_| BAD),
            Inner::Brotli(d) => d.into_inner().map_err(|_| BAD),
        }
    }
}

/// The largest WebSocket message scrubbed whole.
const WS_MAX_MESSAGE: usize = 16 << 20;

/// WebSocket scrubbing: server-to-client data messages are scrubbed whole and re-framed;
/// client-to-server frames pass unchanged (CRED-SCR-003, CRED-SCR-007).
pub struct WsScrubber {
    values: Vec<(Vec<u8>, String)>,
    buf: Vec<u8>,
    /// The opcode and payload of a data message being assembled.
    message: Option<(u8, Vec<u8>)>,
}

fn ws_header(fin: bool, opcode: u8, len: usize) -> Vec<u8> {
    let mut f = vec![(if fin { 0x80 } else { 0 }) | opcode];
    match len {
        n if n < 126 => f.push(n as u8),
        n if n < 65536 => {
            f.push(126);
            f.extend((n as u16).to_be_bytes());
        }
        n => {
            f.push(127);
            f.extend((n as u64).to_be_bytes());
        }
    }
    f
}

impl WsScrubber {
    // @spec CRED-SCR-003, CRED-SCR-007
    pub fn new(values: &[(Vec<u8>, String)]) -> WsScrubber {
        WsScrubber {
            values: values.to_vec(),
            buf: Vec::new(),
            message: None,
        }
    }
    /// Bytes from the server; returns re-framed bytes for the client.
    pub fn from_server(&mut self, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            let b = &self.buf;
            if b.len() < 2 {
                break;
            }
            let (fin, rsv, opcode, masked) =
                (b[0] & 0x80 != 0, b[0] & 0x70, b[0] & 0x0f, b[1] & 0x80 != 0);
            if rsv != 0 {
                return Err("websocket_extension");
            }
            let (len, mut hdr) = match b[1] & 0x7f {
                126 if b.len() >= 4 => (u16::from_be_bytes([b[2], b[3]]) as usize, 4),
                127 if b.len() >= 10 => (
                    u64::from_be_bytes(b[2..10].try_into().expect("8 bytes")) as usize,
                    10,
                ),
                126 | 127 => break,
                n => (n as usize, 2),
            };
            if len > WS_MAX_MESSAGE {
                return Err("websocket_message_too_large");
            }
            let mask = if masked {
                if b.len() < hdr + 4 {
                    break;
                }
                hdr += 4;
                Some([b[hdr - 4], b[hdr - 3], b[hdr - 2], b[hdr - 1]])
            } else {
                None
            };
            if b.len() < hdr + len {
                break;
            }
            let mut payload = b[hdr..hdr + len].to_vec();
            if let Some(m) = mask {
                for (i, x) in payload.iter_mut().enumerate() {
                    *x ^= m[i % 4];
                }
            }
            self.buf.drain(..hdr + len);
            if opcode >= 8 {
                // Control frames pass, possibly between fragments.
                out.extend(ws_header(fin, opcode, payload.len()));
                out.extend(payload);
                continue;
            }
            match (&mut self.message, opcode) {
                (None, 1 | 2) => self.message = Some((opcode, payload)),
                (Some((_, m)), 0) => m.extend(payload),
                _ => return Err("websocket_protocol"),
            }
            if self
                .message
                .as_ref()
                .is_some_and(|(_, m)| m.len() > WS_MAX_MESSAGE)
            {
                return Err("websocket_message_too_large");
            }
            if fin {
                let (op, m) = self.message.take().expect("message in progress");
                let scrubbed = scrub_header_value(&self.values, &m);
                out.extend(ws_header(true, op, scrubbed.len()));
                out.extend(scrubbed);
            }
        }
        Ok(out)
    }
    /// Bytes from the client; returned unchanged.
    pub fn from_client(&mut self, bytes: &[u8]) -> Vec<u8> {
        bytes.to_vec()
    }
}
