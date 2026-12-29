//! The screen model of a detached session's pty (DASH-ATT-001, -006): what an attaching
//! terminal is shown at once.
//!
//! One `vt100` parser sees every byte and is the agent's terminal. The main screen doesn't change
//! while the agent is in the alternate screen (vim, less), so the bytes that draw it are taken
//! once, as the agent enters it, and a repaint taken meanwhile puts them beneath the alternate
//! screen (DASH-ATT-001); a second parser would cost a full grid (DASH-PERF-007). Output is fed
//! in segments that start at an escape; a sequence still incomplete at the end of a feed is held
//! until the next one, so a split stream behaves as the whole stream.
//!
//! History (DASH-ATT-017, -018, -020): the parser has no scrollback of its own; each row that
//! leaves the top of the main screen reaches [`Hist::on_scroll`], which re-encodes it as text
//! and SGR only and numbers it. `IND` and `NEL`, which `vt100` ignores, are applied as the line
//! feed (and carriage return) they are; `CSI 3 J` is seen at the start of its segment.

use std::collections::VecDeque;
use std::num::NonZeroU16;

use super::proto::{HistRange, History};

/// The pty sizes an attach may set (DASH-ATT-001).
pub const MIN_SIZE: (u16, u16) = (2, 1);
pub const MAX_SIZE: (u16, u16) = (500, 200);

/// History kept (DASH-ATT-018): the newest lines, and at most this many bytes of them.
pub const HISTORY_LINES: usize = 1000;
pub const HISTORY_BYTES: usize = 1 << 20;
/// The longest history line kept (DASH-ATT-017); attributes are dropped past it.
pub const LINE_CAP: usize = 32 * 1024;

/// The longest incomplete sequence held back between feeds; a longer one is passed on as is.
const HOLD_MAX: usize = 256;

/// Clamp a requested pty size to [`MIN_SIZE`]..=[`MAX_SIZE`] (DASH-ATT-001).
// @spec DASH-ATT-001
pub fn clamp_size(cols: u16, rows: u16) -> (u16, u16) {
    (
        cols.clamp(MIN_SIZE.0, MAX_SIZE.0),
        rows.clamp(MIN_SIZE.1, MAX_SIZE.1),
    )
}

fn nz(n: u16) -> NonZeroU16 {
    NonZeroU16::new(n.max(1)).expect("at least 1")
}

/// The agent's terminal: its screen, cursor and modes, fed every byte it writes.
pub struct Screen {
    cur: vt100::Parser<Hist>,
    /// While the agent is in the alternate screen: the main screen beneath it, as bytes.
    main: Option<Vec<u8>>,
    held: Vec<u8>,
    /// What `complete` held back for the relay's next read.
    relay_held: Vec<u8>,
}

impl Screen {
    pub fn new(cols: u16, rows: u16) -> Screen {
        Screen {
            cur: vt100::Parser::new_with_callbacks(nz(rows), nz(cols), 0, Hist::default()),
            main: None,
            held: Vec::new(),
            relay_held: Vec::new(),
        }
    }

    /// Every byte the agent writes to the pty (DASH-ATT-006).
    // @spec DASH-ATT-006
    /// `bytes` after what an earlier call held back, minus a trailing escape sequence or UTF-8
    /// character still incomplete, which is held for the next call. What a relay sends on from
    /// here never ends in the middle of a sequence, so a `CSI 3 J` split between two reads is
    /// seen whole and no relayed piece starts with a sequence's tail (DASH-ATT-020).
    pub fn complete(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.relay_held);
        buf.extend_from_slice(bytes);
        let keep = incomplete_tail(&buf);
        self.relay_held = buf.split_off(buf.len() - keep);
        buf
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        let mut buf = std::mem::take(&mut self.held);
        buf.extend_from_slice(bytes);
        let keep = incomplete_tail(&buf);
        let (now, later) = buf.split_at(buf.len() - keep);
        let mut start = 0;
        for i in 1..=now.len() {
            if i == now.len() || now[i] == 0x1b {
                self.segment(&now[start..i]);
                start = i;
            }
        }
        self.held = later.to_vec();
    }

    /// One segment: an escape sequence and the text after it (or text alone).
    fn segment(&mut self, seg: &[u8]) {
        if seg.is_empty() {
            return;
        }
        let was = self.cur.screen().alternate_screen();
        // Only a private mode set (`CSI ? … h`) enters the alternate screen: the main screen
        // is taken just before one, and kept if it did.
        let before = (!was && seg.starts_with(b"\x1b[?") && enters(seg))
            .then(|| self.cur.screen().contents_formatted().into_bytes());
        if erases_scrollback(seg) {
            self.cur.callbacks_mut().clear();
        }
        let aliased = alias_1047(seg);
        if aliased.as_ref().is_some_and(|(_, leaves)| *leaves) && was {
            // xterm clears the alternate screen as 1047 leaves it.
            self.cur.process(b"\x1b[2J");
        }
        let seg = aliased.as_ref().map_or(seg, |(a, _)| a.as_slice());
        match (seg[0], seg.get(1)) {
            // IND and NEL, which the parser ignores: the escape ends any string the parser is
            // in, then the line feed (after a carriage return for NEL) does what they do.
            (0x1b, Some(b'D')) => {
                self.cur.process(&seg[..2]);
                self.cur.process(b"\n");
                self.cur.process(&seg[2..]);
            }
            (0x1b, Some(b'E')) => {
                self.cur.process(&seg[..2]);
                self.cur.process(b"\r\n");
                self.cur.process(&seg[2..]);
            }
            _ => self.cur.process(seg),
        }
        if self.cur.screen().alternate_screen() {
            if !was {
                self.main = before;
            }
        } else {
            self.main = None;
            self.forget_scrolled();
        }
    }

    /// The parser counts the rows scrolled off the main screen and, when the screen grows,
    /// pulls that many blank rows back in at its top; history is kept here, so it has none.
    fn forget_scrolled(&mut self) {
        if !self.cur.screen().alternate_screen() {
            self.cur.screen_mut().clear_scrollback();
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        // The main screen beneath follows the resize as the agent's own main grid does.
        if let Some(m) = self.main.take() {
            let (r, c) = self.cur.screen().size();
            let mut p = vt100::Parser::new(r, c, 0);
            p.process(&m);
            p.screen_mut().set_size(nz(rows), nz(cols));
            self.main = Some(p.screen().contents_formatted().into_bytes());
        }
        // Rows a shrink pushes off the top of the main screen become history (DASH-ATT-017).
        self.cur.set_size(nz(rows), nz(cols));
        self.forget_scrolled();
    }

    pub fn size(&self) -> (u16, u16) {
        let (r, c) = self.cur.screen().size();
        (c.get(), r.get())
    }

    /// Bytes that make a terminal of this size, showing only them, show this screen: its
    /// contents (and the main screen beneath an alternate screen), cursor position and
    /// visibility, and the agent's modes (DASH-ATT-001).
    // @spec DASH-ATT-001
    pub fn repaint(&self) -> Vec<u8> {
        let s = self.cur.screen();
        let state = s.state_formatted();
        // One copy of the bytes at most, sized exactly: a 500 × 200 repaint is ~600 KB
        // (DASH-PERF-011).
        let Some(m) = self.main.as_ref().filter(|_| s.alternate_screen()) else {
            let mut out = state.into_bytes();
            out.shrink_to_fit();
            return out;
        };
        let mut out = Vec::with_capacity(m.len() + 8 + state.len());
        out.extend_from_slice(m);
        out.extend_from_slice(b"\x1b[?1049h");
        out.extend_from_slice(state.as_bytes());
        out
    }

    /// The kept history's range (DASH-ATT-018, -019).
    // @spec DASH-ATT-017, DASH-ATT-018
    pub fn history_range(&self) -> HistRange {
        let h = self.cur.callbacks();
        HistRange {
            oldest: h.oldest(),
            next: h.next,
        }
    }

    /// The kept lines numbered from `max(from, oldest)` (from `oldest` when `from` is past
    /// `next`), and the first one's number (DASH-ATT-019).
    // @spec DASH-ATT-019
    pub fn history_since(&self, from: u64) -> (u64, Vec<Vec<u8>>) {
        let h = self.cur.callbacks();
        let oldest = h.oldest();
        let first = if from > h.next {
            oldest
        } else {
            from.max(oldest)
        };
        let skip = (first - oldest) as usize;
        (
            first,
            h.kept.iter().skip(skip).map(|l| l.to_vec()).collect(),
        )
    }

    /// What history changed since the last call, in stream order: lines kept and erasures
    /// (DASH-ATT-020). Consecutive lines are one batch. What is never taken stays bounded: the
    /// oldest lines go first, erasures are never dropped.
    // @spec DASH-ATT-020
    pub fn take_history(&mut self) -> Vec<History> {
        let h = self.cur.callbacks_mut();
        h.pend_lines = 0;
        h.pend_bytes = 0;
        let mut out: Vec<History> = Vec::new();
        for p in h.pending.drain(..) {
            match p {
                Pend::Cleared => out.push(History::Cleared),
                Pend::Line(n, l) => {
                    if let Some(History::Lines { from, lines }) = out.last_mut()
                        && *from + lines.len() as u64 == n
                    {
                        lines.push(l.into_vec());
                        continue;
                    }
                    out.push(History::Lines {
                        from: n,
                        lines: vec![l.into_vec()],
                    });
                }
            }
        }
        h.pending.shrink_to(64);
        out
    }

    /// `next` as it was at the agent's last `CSI 3 J`, if it wrote one (DASH-ATT-019: a client
    /// whose lines were erased since gets `cleared` first).
    pub fn last_clear(&self) -> Option<u64> {
        self.cur.callbacks().last_clear
    }

    /// How many `CSI 3 J` the agent has written (DASH-ATT-020: an overflow that dropped one).
    pub fn clears(&self) -> u64 {
        self.cur.callbacks().clears
    }

    /// The visible rows as text, for status and tests.
    pub fn rows(&self) -> Vec<String> {
        let (_, cols) = self.cur.screen().size();
        self.cur.screen().rows(0, cols.get()).collect()
    }
}

/// One history event not yet taken.
enum Pend {
    Line(u64, Box<[u8]>),
    Cleared,
}

/// The kept history and the events not yet taken (DASH-ATT-017, -018, -020). Memory only.
#[derive(Default)]
struct Hist {
    kept: VecDeque<Box<[u8]>>,
    /// Bytes in `kept`.
    bytes: usize,
    /// The number the next kept line gets.
    next: u64,
    clears: u64,
    last_clear: Option<u64>,
    /// No two `Cleared` next to each other; at most [`HISTORY_LINES`] lines and
    /// [`HISTORY_BYTES`] bytes of them.
    pending: VecDeque<Pend>,
    pend_lines: usize,
    pend_bytes: usize,
    /// An erasure came after the last line kept: another erases nothing more and is no event.
    cleared_last: bool,
    /// Scratch for a row's formatted contents.
    buf: String,
}

impl Hist {
    fn oldest(&self) -> u64 {
        self.next - self.kept.len() as u64
    }

    /// The agent's `CSI 3 J`: every kept line goes, numbering continues (DASH-ATT-018).
    fn clear(&mut self) {
        self.clears += 1;
        self.last_clear = Some(self.next);
        self.kept.clear();
        self.kept.shrink_to(64);
        self.bytes = 0;
        if !std::mem::replace(&mut self.cleared_last, true) {
            self.pending.push_back(Pend::Cleared);
        }
    }

    fn keep(&mut self, line: Box<[u8]>) {
        let n = self.next;
        self.next += 1;
        self.cleared_last = false;
        self.bytes += line.len();
        self.kept.push_back(line.clone());
        while self.kept.len() > HISTORY_LINES || self.bytes > HISTORY_BYTES {
            let Some(l) = self.kept.pop_front() else {
                break;
            };
            self.bytes -= l.len();
        }
        self.pend_lines += 1;
        self.pend_bytes += line.len();
        self.pending.push_back(Pend::Line(n, line));
        while self.pend_lines > HISTORY_LINES || self.pend_bytes > HISTORY_BYTES {
            self.drop_oldest_pending_line();
        }
    }

    /// Drops the oldest line not yet taken; an erasure is kept, and two that meet are one.
    fn drop_oldest_pending_line(&mut self) {
        let Some(i) = self
            .pending
            .iter()
            .position(|p| matches!(p, Pend::Line(..)))
        else {
            return;
        };
        if let Some(Pend::Line(_, l)) = self.pending.remove(i) {
            self.pend_lines -= 1;
            self.pend_bytes -= l.len();
        }
        if i > 0
            && matches!(self.pending.get(i - 1), Some(Pend::Cleared))
            && matches!(self.pending.get(i), Some(Pend::Cleared))
        {
            self.pending.remove(i);
        }
    }
}

impl vt100::Callbacks for Hist {
    /// A row leaving the top of a screen: kept if it is the main screen's (DASH-ATT-017).
    // @spec DASH-ATT-017
    fn on_scroll(&mut self, row: vt100::capture::RowContents<'_>, alternate_screen: bool) {
        if alternate_screen {
            return;
        }
        self.buf.clear();
        let _ = row.write_formatted_basic(
            &mut self.buf,
            &mut vt100::capture::BasicFormattedCaptureState::new(),
        );
        let line = inert_line(&self.buf);
        if self.buf.capacity() > 4 * LINE_CAP {
            self.buf = String::new();
        }
        self.keep(line);
    }
}

/// A row's formatted contents as a history line: its text and SGR only (any other control or
/// escape is dropped), at most [`LINE_CAP`] bytes, attributes dropped from the latest point
/// that keeps all the text within the cap (DASH-ATT-017).
fn inert_line(row: &str) -> Box<[u8]> {
    // Each SGR kept: where it starts in `out`, the SGR bytes before it, and whether the
    // attributes before it are not the default.
    let mut sgrs: Vec<(usize, usize, bool)> = Vec::new();
    let mut out = String::with_capacity(row.len());
    let mut sgr_bytes = 0;
    let mut attributed = false;
    let b = row.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x1b {
            let mut j = i + 1;
            if b.get(j) == Some(&b'[') {
                j += 1;
                while j < b.len() && (b[j].is_ascii_digit() || b[j] == b';' || b[j] == b':') {
                    j += 1;
                }
                if b.get(j) == Some(&b'm') {
                    sgrs.push((out.len(), sgr_bytes, attributed));
                    let seq = &row[i..=j];
                    out.push_str(seq);
                    sgr_bytes += seq.len();
                    attributed = seq != "\x1b[m" && seq != "\x1b[0m";
                    i = j + 1;
                    continue;
                }
            }
            // Not an SGR: the escape goes; what follows it is text.
            i += 1;
            continue;
        }
        let c = row[i..].chars().next().expect("a char at a boundary");
        if !(c < ' ' || ('\u{7f}'..='\u{9f}').contains(&c)) {
            out.push(c);
        }
        i += c.len_utf8();
    }
    if out.len() <= LINE_CAP {
        return out.into_bytes().into_boxed_slice();
    }
    let text = out.len() - sgr_bytes;
    // Cutting before SGR j keeps the bytes before it, a reset if needed, and the text after it.
    let cut = sgrs
        .iter()
        .rev()
        .find(|(_, before, attr)| text + before + if *attr { 3 } else { 0 } <= LINE_CAP);
    let mut line = String::with_capacity(LINE_CAP);
    let rest = match cut {
        Some(&(at, _, attr)) => {
            line.push_str(&out[..at]);
            if attr {
                line.push_str("\x1b[m");
            }
            &out[at..]
        }
        None => &out[..],
    };
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for d in chars.by_ref() {
                if d == 'm' {
                    break;
                }
            }
            continue;
        }
        if line.len() + c.len_utf8() > LINE_CAP {
            break;
        }
        line.push(c);
    }
    line.into_bytes().into_boxed_slice()
}

/// `vt100` doesn't know mode 1047 (the alternate screen without the cursor save of 1049):
/// a `CSI ? … h/l` setting it is given 47 in its place, so the alternate screen is entered and
/// left (and keeps no history, DASH-ATT-017); the caller clears it as 1047 leaves, as xterm does.
fn alias_1047(seg: &[u8]) -> Option<(Vec<u8>, bool)> {
    if !seg.starts_with(b"\x1b[?") {
        return None;
    }
    let n = sequence_len(seg)?;
    if !matches!(seg[n - 1], b'h' | b'l') {
        return None;
    }
    let params = &seg[3..n - 1];
    if !params.split(|b| *b == b';').any(|p| p == b"1047") {
        return None;
    }
    let mut out = b"\x1b[?".to_vec();
    for (i, p) in params.split(|b| *b == b';').enumerate() {
        if i > 0 {
            out.push(b';');
        }
        out.extend_from_slice(if p == b"1047" { b"47" } else { p });
    }
    out.extend_from_slice(&seg[n - 1..]);
    Some((out, seg[n - 1] == b'l'))
}

/// Whether `seg` starts with `CSI 3 J`: the parameter 3 alone, leading zeros allowed, no
/// private marker or intermediate (DASH-ATT-018).
fn erases_scrollback(seg: &[u8]) -> bool {
    let Some(rest) = seg.strip_prefix(b"\x1b[") else {
        return false;
    };
    let Some(n) = rest.iter().position(|b| (0x40..=0x7e).contains(b)) else {
        return false;
    };
    let p = &rest[..n];
    rest[n] == b'J' && p.last() == Some(&b'3') && p[..p.len() - 1].iter().all(|b| *b == b'0')
}

/// Whether the `CSI ? … h` at the start of `seg` sets an alternate-screen mode.
fn enters(seg: &[u8]) -> bool {
    let Some(n) = sequence_len(seg) else {
        return false;
    };
    let body = &seg[..n];
    body.last() == Some(&b'h')
        && body[3..n - 1]
            .split(|b| *b == b';')
            .any(|p| matches!(p, b"47" | b"1047" | b"1049"))
}

/// How many bytes at the end of `buf` are an escape sequence or a UTF-8 character not yet
/// complete. (The parser loses the character after one completed across two feeds.)
fn incomplete_tail(buf: &[u8]) -> usize {
    if let Some(esc) = buf.iter().rposition(|b| *b == 0x1b)
        && buf.len() - esc <= HOLD_MAX
        && sequence_len(&buf[esc..]).is_none()
    {
        return buf.len() - esc;
    }
    incomplete_utf8(buf)
}

/// How many bytes at the end of `buf` start a UTF-8 character that needs more.
fn incomplete_utf8(buf: &[u8]) -> usize {
    for back in 1..=3.min(buf.len()) {
        let b = buf[buf.len() - back];
        if (0x80..0xc0).contains(&b) {
            continue;
        }
        let need = match b {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => return 0,
        };
        return if back < need { back } else { 0 };
    }
    0
}

/// The length of the escape sequence at the start of `s`, or `None` if it isn't complete.
fn sequence_len(s: &[u8]) -> Option<usize> {
    if s.first() != Some(&0x1b) {
        return Some(0);
    }
    match s.get(1)? {
        b'[' => s[2..]
            .iter()
            .position(|b| (0x40..=0x7e).contains(b))
            .map(|i| i + 3),
        // OSC, DCS, APC, PM, SOS: up to BEL or ST.
        b']' | b'P' | b'_' | b'^' | b'X' => {
            let body = &s[2..];
            for (i, b) in body.iter().enumerate() {
                if *b == 0x07 {
                    return Some(i + 3);
                }
                if *b == 0x1b {
                    // ST is ESC \; any other ESC ends the string too.
                    return if body.get(i + 1).is_some() {
                        Some(i + 2 + if body[i + 1] == b'\\' { 2 } else { 0 })
                    } else {
                        None
                    };
                }
            }
            None
        }
        // ESC ( B and friends take one more byte.
        b'(' | b')' | b'*' | b'+' | b'#' | b'%' | b' ' => s.get(2).map(|_| 3),
        _ => Some(2),
    }
}
