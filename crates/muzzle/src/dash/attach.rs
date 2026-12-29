//! The attaching client's side (DASH-ATT-010..016), shared by the dash and `muzzle attach`:
//! the client's screen model and status line, the detach key, target matching, and the new
//! session form's word splitting (DASH-DET-004).

use sandbox_core::dash::proto::Facts;
use sandbox_core::dash::screen::clamp_size;
use sandbox_core::gate::ui::sanitize;
use unicode_width::UnicodeWidthChar;

/// A `[dash] detach_key` value that isn't one of the allowed keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadKey;

/// The detach key (DASH-ATT-013): one control byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetachKey(u8);

impl Default for DetachKey {
    fn default() -> Self {
        DetachKey(0x1d)
    }
}

/// Letters whose control byte the terminal or the agent needs: ^C ^D ^H(backspace) ^I(tab)
/// ^J ^M(newlines) ^Q ^S(flow control) ^Z.
const RESERVED: &str = "cdhijmqsz";

impl DetachKey {
    /// `[dash] detach_key`: `ctrl-]`, `ctrl-\`, `ctrl-^`, `ctrl-_`, or `ctrl-` and a letter
    /// other than c, d, h, i, j, m, q, s, z.
    // @spec DASH-ATT-013
    pub fn parse(s: &str) -> Result<DetachKey, BadKey> {
        let rest = s.strip_prefix("ctrl-").ok_or(BadKey)?;
        let mut cs = rest.chars();
        let (Some(c), None) = (cs.next(), cs.next()) else {
            return Err(BadKey);
        };
        match c {
            ']' => Ok(DetachKey(0x1d)),
            '\\' => Ok(DetachKey(0x1c)),
            '^' => Ok(DetachKey(0x1e)),
            '_' => Ok(DetachKey(0x1f)),
            'a'..='z' if !RESERVED.contains(c) => Ok(DetachKey(c as u8 - b'a' + 1)),
            _ => Err(BadKey),
        }
    }
    /// The configured key, or the default and the one notice naming the setting.
    pub fn from_config(value: Option<&str>) -> (DetachKey, Option<String>) {
        match value.map(DetachKey::parse) {
            None => (DetachKey::default(), None),
            Some(Ok(k)) => (k, None),
            Some(Err(BadKey)) => (
                DetachKey::default(),
                Some(format!(
                    "muzzle: [dash] detach_key = \"{}\" isn't a key muzzle can use (ctrl-] ctrl-\\ ctrl-^ ctrl-_ or ctrl-<letter> except c d h i j m q s z); using {}",
                    sanitize(value.unwrap_or_default(), 32),
                    DetachKey::default().label()
                )),
            ),
        }
    }
    pub fn byte(self) -> u8 {
        self.0
    }
    /// For the status line: `Ctrl-]`.
    pub fn label(self) -> String {
        let c = match self.0 {
            0x1c => '\\',
            0x1d => ']',
            0x1e => '^',
            0x1f => '_',
            b => (b - 1 + b'A') as char,
        };
        format!("Ctrl-{c}")
    }
}

/// Watches the client's input for the detach key (DASH-ATT-013).
pub struct KeyFilter {
    key: DetachKey,
}

impl KeyFilter {
    pub fn new(key: DetachKey) -> KeyFilter {
        KeyFilter { key }
    }
    /// The bytes to forward, and whether the detach key was pressed (bytes after it are
    /// not forwarded).
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, bool) {
        match input.iter().position(|b| *b == self.key.0) {
            Some(i) => (input[..i].to_vec(), true),
            None => (input.to_vec(), false),
        }
    }
}

/// The longest prefix of `s` that fits in `width` columns; a wide character is never cut.
fn fit(s: &str, width: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for c in s.chars() {
        let w = c.width().unwrap_or(0);
        if used + w > width {
            break;
        }
        used += w;
        out.push(c);
    }
    out
}

/// The status line's text (DASH-ATT-011). `waiting` holds the other live sessions with open
/// prompts: their name and prompt count.
// @spec DASH-ATT-011
pub fn status_line(
    name: &str,
    sigil: &str,
    waiting: &[(String, usize)],
    key: DetachKey,
    width: usize,
) -> String {
    let clean = |s: &str| sanitize(s, usize::MAX / 2);
    let mut parts = vec![format!("{}·{}", clean(name), clean(sigil))];
    let total: usize = waiting.iter().map(|w| w.1).sum();
    if total > 0 {
        let what = if total == 1 { "prompt" } else { "prompts" };
        let wher = match waiting {
            [(n, _)] => clean(n),
            _ => format!("{} sessions", waiting.len()),
        };
        parts.push(format!("{total} {what} waiting in {wher}"));
    }
    parts.push(format!("{} detach", key.label()));
    fit(&parts.join(" · "), width)
}

#[derive(Default)]
struct Cb {
    title: Option<Vec<u8>>,
    bells: usize,
}

impl vt100::Callbacks for Cb {
    fn set_window_title(&mut self, _: &mut vt100::Screen, title: &[u8]) {
        self.title = Some(title.to_vec());
    }
    fn audible_bell(&mut self, _: &mut vt100::Screen) {
        self.bells += 1;
    }
}

/// The client's view of an attached session (DASH-ATT-010, -012): its own screen model of the
/// agent's terminal, drawn above the status line. Only what the model renders reaches the
/// terminal, plus input modes, cursor visibility, the bell and a sanitized title: no agent
/// sequence is passed through (DASH-ATT-012).
pub struct View {
    cols: u16,
    rows: u16,
    p: vt100::Parser<Cb>,
    /// The screen as last drawn; `None` until the first frame and after a resize.
    prev: Option<vt100::Screen>,
    status: Option<String>,
    title: Option<Vec<u8>>,
    /// History events not yet written to the terminal, in arrival order (DASH-ATT-021).
    pending: Vec<Pending>,
    /// The next history line number expected: asked for, then one past the last got.
    hist_next: u64,
    /// A `cleared` came after the last batch: the next batch's gap was erased, not dropped.
    after_clear: bool,
    /// The start of a mode sequence cut off at the end of the last `out`.
    held: Vec<u8>,
}

/// A history event waiting for the next frame.
enum Pending {
    Line(Vec<u8>),
    /// A dim line of the client's own (a separator or a gap note).
    Note(String),
    Cleared,
}

fn nz(n: u16) -> std::num::NonZeroU16 {
    std::num::NonZeroU16::new(n.max(1)).expect("at least 1")
}

fn pty_of(cols: u16, rows: u16) -> (u16, u16) {
    clamp_size(cols, rows.saturating_sub(1))
}

impl View {
    /// A view for a terminal of `cols` × `rows`.
    pub fn new(cols: u16, rows: u16) -> View {
        let (pc, pr) = pty_of(cols, rows);
        View {
            cols,
            rows,
            p: vt100::Parser::new_with_callbacks(nz(pr), nz(pc), 0, Cb::default()),
            prev: None,
            status: None,
            title: None,
            pending: vec![],
            hist_next: 0,
            after_clear: false,
            held: vec![],
        }
    }
    /// The pty size to ask for: one row shorter than the terminal.
    // @spec DASH-ATT-010
    pub fn pty_size(&self) -> (u16, u16) {
        pty_of(self.cols, self.rows)
    }
    /// The terminal was resized; returns the pty size to send in `resize`.
    pub fn resize(&mut self, cols: u16, rows: u16) -> (u16, u16) {
        self.cols = cols;
        self.rows = rows;
        let (pc, pr) = pty_of(cols, rows);
        self.p.screen_mut().set_size(nz(pr), nz(pc));
        self.prev = None;
        (pc, pr)
    }
    /// A `history` message (DASH-ATT-021): written into the terminal's scrollback by the
    /// next frame, before any later output. A batch from above the number expected is preceded
    /// by a note of the lines not kept, unless a `cleared` came first.
    // @spec DASH-ATT-021, DASH-ATT-023
    pub fn history(&mut self, h: &sandbox_core::dash::proto::History) {
        use sandbox_core::dash::proto::History;
        match h {
            History::Lines { lines, .. } if lines.is_empty() => {}
            History::Lines { from, lines } => {
                if *from > self.hist_next && !self.after_clear {
                    let n = from - self.hist_next;
                    let what = if n == 1 { "line" } else { "lines" };
                    self.pending
                        .push(Pending::Note(format!("… {n} earlier {what} not kept")));
                }
                self.pending
                    .extend(lines.iter().map(|l| Pending::Line(l.clone())));
                self.hist_next = from.saturating_add(lines.len() as u64);
                self.after_clear = false;
            }
            History::Cleared => {
                if !matches!(self.pending.last(), Some(Pending::Cleared)) {
                    self.pending.push(Pending::Cleared);
                }
                self.after_clear = true;
            }
        }
    }
    /// The history line number the client asked for (DASH-ATT-021: a batch from above it
    /// writes `… N earlier lines not kept`).
    pub fn expect_history(&mut self, from: u64) {
        self.hist_next = from;
        self.after_clear = false;
    }
    /// The next history line number not yet written (DASH-ATT-023): the number asked for
    /// until a batch comes.
    pub fn history_next(&self) -> u64 {
        self.hist_next
    }
    /// A dim line written into the scrollback by the next frame (DASH-ATT-023's separator).
    pub fn note(&mut self, text: &str) {
        self.pending.push(Pending::Note(text.to_string()));
    }
    /// Write the pending history into the terminal's scrollback (DASH-ATT-021, -022): lines
    /// drawn on the top rows, at most a screenful at a time, then scrolled off the top by as
    /// many line feeds at the bottom row of a full-screen scroll region; `CSI 3 J` in place of
    /// each `cleared`. The caller redraws the whole screen after it. Never `CSI 2 J`, never
    /// the alternate screen.
    // @spec DASH-ATT-021, DASH-ATT-022
    fn write_history(&mut self, out: &mut Vec<u8>) {
        use std::io::Write as _;
        let rows = self.rows.max(1) as usize;
        let cols = self.cols.max(1);
        out.extend_from_slice(b"\x1b[?25l\x1b[0m\x1b[r");
        let mut k = 0usize;
        let flush = |out: &mut Vec<u8>, k: &mut usize| {
            if *k > 0 {
                let _ = write!(out, "\x1b[{rows};1H");
                out.resize(out.len() + *k, b'\n');
                *k = 0;
            }
        };
        for ev in std::mem::take(&mut self.pending) {
            if let Pending::Cleared = ev {
                flush(out, &mut k);
                out.extend_from_slice(b"\x1b[3J");
                continue;
            }
            let _ = write!(out, "\x1b[{};1H\x1b[0m\x1b[2K", k + 1);
            match ev {
                Pending::Line(l) => render(&l, cols, None, out),
                Pending::Note(n) => render(n.as_bytes(), cols, Some(DIM), out),
                Pending::Cleared => {}
            }
            out.extend_from_slice(b"\x1b[0m");
            k += 1;
            if k == rows {
                flush(out, &mut k);
            }
        }
        flush(out, &mut k);
    }
    /// An `out` message's bytes. The model learns `CSI ? 1047 h/l` (which `vt100` ignores) as
    /// the alternate screen too, clearing it on the way out as xterm does, so the agent's
    /// alternate screen stays in the model (DASH-ATT-022).
    pub fn out(&mut self, bytes: &[u8]) {
        let mut held = std::mem::take(&mut self.held);
        let buf: &[u8] = if held.is_empty() {
            bytes
        } else {
            held.extend_from_slice(bytes);
            &held
        };
        let mut done = 0;
        let mut i = 0;
        while let Some(k) = buf[i..].windows(3).position(|w| w == b"\x1b[?") {
            let start = i + k;
            let mut end = start + 3;
            while end < buf.len() && (buf[end].is_ascii_digit() || buf[end] == b';') {
                end += 1;
            }
            if end == buf.len() {
                if end - start <= 64 {
                    self.p.process(&buf[done..start]);
                    self.held = buf[start..].to_vec();
                    return;
                }
                break;
            }
            i = start + 1;
            let fin = buf[end];
            let params = &buf[start + 3..end];
            if !matches!(fin, b'h' | b'l') || !params.split(|b| *b == b';').any(|p| p == b"1047") {
                continue;
            }
            self.p.process(&buf[done..start]);
            for p in params.split(|b| *b == b';') {
                if p == b"1047" {
                    if fin == b'l' && self.p.screen().alternate_screen() {
                        self.p.process(b"\x1b[2J\x1b[?47l");
                    } else {
                        self.p.process(&[b"\x1b[?47".as_slice(), &[fin]].concat());
                    }
                } else {
                    self.p.process(&[b"\x1b[?".as_slice(), p, &[fin]].concat());
                }
            }
            done = end + 1;
            i = done;
        }
        // A trailing ESC or `ESC [` may start one: hold it.
        let tail = match &buf[done..] {
            [.., 0x1b] => 1,
            [.., 0x1b, b'['] => 2,
            _ => 0,
        };
        self.p.process(&buf[done..buf.len() - tail]);
        self.held = buf[buf.len() - tail..].to_vec();
    }
    /// What to write to the terminal now: the changes since the last frame (the whole screen
    /// the first time), the passed-through modes, bell and title, and the status line.
    // @spec DASH-ATT-010, DASH-ATT-011, DASH-ATT-012
    pub fn frame(&mut self, status: &str) -> Vec<u8> {
        let mut hist = vec![];
        if !self.pending.is_empty() {
            self.write_history(&mut hist);
            self.prev = None;
            self.status = None;
        }
        let mut out = String::new();
        let first = self.prev.is_none();
        let s = self.p.screen();
        match &self.prev {
            None => out.push_str(&s.state_formatted()),
            Some(prev) => out.push_str(&s.state_diff(prev)),
        }
        let status = fit(status, self.cols as usize);
        if first || self.status.as_deref() != Some(status.as_str()) {
            out.push_str(&format!(
                "\x1b[{};1H\x1b[0m\x1b[2K{status}",
                self.rows.max(1)
            ));
            out.push_str(&s.attributes_formatted());
            out.push_str(&s.cursor_state_formatted());
            self.status = Some(status);
        }
        self.prev = Some(s.clone());
        hist.extend_from_slice(out.as_bytes());
        let mut bytes = hist;
        let cb = self.p.callbacks_mut();
        if let Some(t) = cb.title.take()
            && self.title.as_ref() != Some(&t)
        {
            let clean = sanitize(&String::from_utf8_lossy(&t), 256);
            bytes.extend(format!("\x1b]2;{clean}\x07").into_bytes());
            self.title = Some(t);
        }
        let bells = std::mem::take(&mut cb.bells);
        bytes.resize(bytes.len() + bells, 0x07);
        bytes
    }
}

/// A note's attributes: dim only.
const DIM: Attrs = Attrs {
    fg: vt100::Color::Default,
    bg: vt100::Color::Default,
    intensity: 2,
    italic: false,
    underline: false,
    inverse: false,
};

/// A cell's attributes as the agent's terminal keeps them (vt100's model).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct Attrs {
    fg: vt100::Color,
    bg: vt100::Color,
    /// 0 normal, 1 bold, 2 dim.
    intensity: u8,
    italic: bool,
    underline: bool,
    inverse: bool,
}

impl Attrs {
    /// An absolute SGR for these attributes.
    fn write(&self, out: &mut Vec<u8>) {
        use std::io::Write as _;
        out.extend_from_slice(b"\x1b[0");
        match self.intensity {
            1 => out.extend_from_slice(b";1"),
            2 => out.extend_from_slice(b";2"),
            _ => {}
        }
        for (on, code) in [(self.italic, 3), (self.underline, 4), (self.inverse, 7)] {
            if on {
                let _ = write!(out, ";{code}");
            }
        }
        for (c, base) in [(self.fg, 30u16), (self.bg, 40)] {
            let _ = match c {
                vt100::Color::Default => Ok(()),
                vt100::Color::Idx(n) if n < 8 => write!(out, ";{}", base + n as u16),
                vt100::Color::Idx(n) if n < 16 => write!(out, ";{}", base + 60 + n as u16 - 8),
                vt100::Color::Idx(n) => write!(out, ";{};5;{n}", base + 8),
                vt100::Color::Rgb(r, g, b) => write!(out, ";{};2;{r};{g};{b}", base + 8),
            };
        }
        out.push(b'm');
    }

    /// Apply an SGR's parameters as vt100 does (`params` between `CSI` and `m`).
    fn sgr(&mut self, params: &str) {
        use vt100::Color;
        if params.is_empty() {
            *self = Attrs::default();
            return;
        }
        // Parameters and their `:` sub-parameters, on the stack (at most 32 of 8, as `vte`
        // keeps a bounded number too).
        let mut store = [[0u16; 8]; 32];
        let mut lens = [0usize; 32];
        let mut n = 0;
        for p in params.split(';').take(32) {
            for (j, v) in p.split(':').take(8).enumerate() {
                store[n][j] = if v.is_empty() {
                    0
                } else {
                    v.parse::<u32>()
                        .map_or(u16::MAX, |v| v.min(u16::MAX as u32) as u16)
                };
                lens[n] = j + 1;
            }
            n += 1;
        }
        let ps = (0..n).map(|k| &store[k][..lens[k]]);
        let u8_of = |n: u16| u8::try_from(n).ok();
        let mut it = ps;
        while let Some(p) = it.next() {
            match p {
                [0] => *self = Attrs::default(),
                [1] => self.intensity = 1,
                [2] => self.intensity = 2,
                [3] => self.italic = true,
                [4] => self.underline = true,
                [7] => self.inverse = true,
                [22] => self.intensity = 0,
                [23] => self.italic = false,
                [24] => self.underline = false,
                [27] => self.inverse = false,
                [n @ 30..=37] => self.fg = Color::Idx((n - 30) as u8),
                [n @ 40..=47] => self.bg = Color::Idx((n - 40) as u8),
                [n @ 90..=97] => self.fg = Color::Idx((n - 82) as u8),
                [n @ 100..=107] => self.bg = Color::Idx((n - 92) as u8),
                [39] => self.fg = Color::Default,
                [49] => self.bg = Color::Default,
                [k @ (38 | 48), rest @ ..] => {
                    let color = match rest {
                        [2, r, g, b] => match (u8_of(*r), u8_of(*g), u8_of(*b)) {
                            (Some(r), Some(g), Some(b)) => Color::Rgb(r, g, b),
                            _ => return,
                        },
                        [5, i] => match u8_of(*i) {
                            Some(i) => Color::Idx(i),
                            None => return,
                        },
                        [] => {
                            let kind = it.next();
                            let mut one = || match it.next() {
                                Some(&[n]) => u8_of(n),
                                _ => None,
                            };
                            match kind {
                                Some([2]) => match (one(), one(), one()) {
                                    (Some(r), Some(g), Some(b)) => Color::Rgb(r, g, b),
                                    _ => return,
                                },
                                Some([5]) => match one() {
                                    Some(i) => Color::Idx(i),
                                    None => return,
                                },
                                _ => return,
                            }
                        }
                        _ => continue,
                    };
                    if *k == 38 {
                        self.fg = color;
                    } else {
                        self.bg = color;
                    }
                }
                _ => {}
            }
        }
    }
}

/// Skip a control string (OSC, DCS, SOS, PM, APC) from `i` up to its terminator; an ESC ends
/// it and is left for the caller (`ESC \` is then skipped as a two-character escape).
fn skip_string(b: &[u8], mut i: usize) -> usize {
    while i < b.len() {
        match b[i] {
            0x1b => return i,
            0x07 => return i + 1,
            0xc2 if b.get(i + 1) == Some(&0x9c) => return i + 2,
            _ => i += 1,
        }
    }
    i
}

/// A control sequence from `i` (just past its introducer): where it ends, and its parameters
/// when it's an SGR with plain parameters. A control inside is dropped; an ESC cuts it off.
fn csi(b: &[u8], mut i: usize) -> (usize, Option<(usize, usize)>) {
    let start = i;
    let mut plain = true;
    while i < b.len() {
        match b[i] {
            0x1b => return (i, None),
            b'0'..=b'9' | b';' | b':' => {}
            0x20..=0x3f => plain = false,
            0x40..=0x7e => {
                let sgr = (plain && b[i] == b'm').then_some((start, i));
                return (i + 1, sgr);
            }
            _ => {}
        }
        i += 1;
    }
    (i, None)
}

/// One history line re-parsed at `cols` and written cell-exact (DASH-ATT-021): only text and
/// SGR; cut at the width, a double-width character the cut splits dropped, combining
/// characters kept with their base. Every other sequence and control is dropped.
/// With `fixed`, every cell has those attributes and the line's SGR is dropped too (a note).
fn render(line: &[u8], cols: u16, fixed: Option<Attrs>, out: &mut Vec<u8>) {
    let text = String::from_utf8_lossy(line);
    let b = text.as_bytes();
    let mut cur = fixed.unwrap_or_default();
    let mut shown = Attrs::default();
    let mut col: u16 = 0;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == 0x1b {
            i += 1;
            match b.get(i) {
                Some(b'[') => {
                    let (end, sgr) = csi(b, i + 1);
                    if let (Some((s, e)), None) = (sgr, fixed) {
                        cur.sgr(&text[s..e]);
                    }
                    i = end;
                }
                Some(b']' | b'P' | b'X' | b'^' | b'_') => i = skip_string(b, i + 1),
                Some(0x20..=0x2f) => {
                    while i < b.len() && (0x20..=0x2f).contains(&b[i]) {
                        i += 1;
                    }
                    if i < b.len() && b[i] != 0x1b {
                        i += 1;
                    }
                }
                Some(0x1b) | None => {}
                Some(_) => i += text[i..].chars().next().map_or(1, char::len_utf8),
            }
            continue;
        }
        if c < 0x80 {
            i += 1;
            if c < 0x20 || c == 0x7f {
                continue;
            }
            if col >= cols {
                break;
            }
            if cur != shown {
                cur.write(out);
                shown = cur;
            }
            out.push(c);
            col += 1;
            continue;
        }
        let ch = text[i..].chars().next().expect("a char at a char boundary");
        let len = ch.len_utf8();
        match ch {
            '\u{9b}' => {
                let (end, sgr) = csi(b, i + len);
                if let (Some((s, e)), None) = (sgr, fixed) {
                    cur.sgr(&text[s..e]);
                }
                i = end;
                continue;
            }
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => {
                i = skip_string(b, i + len);
                continue;
            }
            _ => i += len,
        }
        if ch.is_control() {
            continue;
        }
        let w = ch.width().unwrap_or(1).min(2) as u16;
        if w == 0 {
            if col > 0 {
                out.extend_from_slice(&b[i - len..i]);
            }
            continue;
        }
        if col + w > cols {
            break;
        }
        if cur != shown {
            cur.write(out);
            shown = cur;
        }
        out.extend_from_slice(&b[i - len..i]);
        col += w;
    }
}

/// Which form field a completion is for (DASH-DET-007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompleteIn {
    /// The whole field is the word; names are inserted as they are.
    Directory,
    /// The last word, split as the command is; inserted names are escaped.
    Command,
}

/// Complete `text`'s last word as a file path under `base` (DASH-DET-007). Returns the new
/// field text: `text` itself when there's nothing to complete.
// @spec DASH-DET-007
pub fn complete(base: &std::path::Path, text: &str, field: CompleteIn) -> String {
    match field {
        CompleteIn::Directory => {
            if text.contains(['\'', '"']) {
                return text.to_string();
            }
            match complete_word(base, text) {
                Some(w) => format!("{text}{}", &w[text.len()..]),
                None => text.to_string(),
            }
        }
        CompleteIn::Command => {
            let Some((mut word, lone)) = last_word(text) else {
                return text.to_string();
            };
            let Some(w) = complete_word(base, &word) else {
                return text.to_string();
            };
            // A trailing lone backslash is a literal one: re-insert it escaped.
            let mut keep = text;
            if lone {
                keep = &text[..text.len() - 1];
                word.pop();
            }
            let mut out = keep.to_string();
            for c in w[word.len()..].chars() {
                if matches!(c, ' ' | '\'' | '"' | '\\') {
                    out.push('\\');
                }
                out.push(c);
            }
            out
        }
    }
}

/// The command's last word, unescaped, and whether it ends in a lone
/// backslash; `None` when it has a quote in it or the command has an unbalanced quote.
fn last_word(text: &str) -> Option<(String, bool)> {
    let mut word = String::new();
    let mut quoted = false;
    let mut lone = false;
    let mut it = text.chars();
    while let Some(c) = it.next() {
        match c {
            ' ' | '\t' | '\n' => {
                word.clear();
                quoted = false;
            }
            '\\' => match it.next() {
                Some(n) => word.push(n),
                None => {
                    word.push('\\');
                    lone = true;
                }
            },
            '\'' => {
                quoted = true;
                while it.next()? != '\'' {}
            }
            '"' => {
                quoted = true;
                loop {
                    match it.next()? {
                        '"' => break,
                        '\\' => {
                            it.next()?;
                        }
                        _ => {}
                    }
                }
            }
            _ => word.push(c),
        }
    }
    (!quoted).then_some((word, lone))
}

/// Complete the unescaped path `w` under `base`: the longer word, or `None` when there's
/// nothing to add. Reads only the listing and file types, never a file's contents.
fn complete_word(base: &std::path::Path, w: &str) -> Option<String> {
    let (parent, prefix) = match w.rfind('/') {
        Some(i) => (&w[..=i], &w[i + 1..]),
        None => ("", w),
    };
    let dir = if parent.is_empty() {
        base.to_path_buf()
    } else {
        base.join(parent)
    };
    let mut hits: Vec<(String, bool)> = vec![];
    for e in std::fs::read_dir(&dir).ok()?.flatten() {
        let Some(name) = e.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !name.starts_with(prefix)
            || name.chars().any(char::is_control)
            || (name.starts_with('.') && !prefix.starts_with('.'))
        {
            continue;
        }
        let is_dir = match e.file_type() {
            Ok(t) if t.is_symlink() => std::fs::metadata(e.path()).is_ok_and(|m| m.is_dir()),
            Ok(t) => t.is_dir(),
            Err(_) => false,
        };
        hits.push((name, is_dir));
    }
    let done = match hits.as_slice() {
        [] => return None,
        [(name, is_dir)] => format!("{name}{}", if *is_dir { "/" } else { "" }),
        [(first, _), rest @ ..] => {
            let mut n = first.chars().count();
            for (h, _) in rest {
                n = n.min(
                    first
                        .chars()
                        .zip(h.chars())
                        .take_while(|(a, b)| a == b)
                        .count(),
                );
            }
            first.chars().take(n).collect()
        }
    };
    (done.len() > prefix.len()).then(|| format!("{parent}{done}"))
}

/// Why the form's command line was refused (DASH-DET-004).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WordsError {
    Empty,
    UnbalancedQuote,
}

/// Split a command line as a POSIX shell does with quotes and backslashes only, with no
/// expansion (DASH-DET-004).
// @spec DASH-DET-004
pub fn split_words(line: &str) -> Result<Vec<String>, WordsError> {
    let mut words = vec![];
    let mut cur = String::new();
    let mut in_word = false;
    let mut cs = line.chars().peekable();
    while let Some(c) = cs.next() {
        match c {
            ' ' | '\t' | '\n' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\\' => {
                in_word = true;
                match cs.next() {
                    Some(n) => cur.push(n),
                    None => cur.push('\\'),
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match cs.next() {
                        Some('\'') => break,
                        Some(n) => cur.push(n),
                        None => return Err(WordsError::UnbalancedQuote),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match cs.next() {
                        Some('"') => break,
                        Some('\\') => match cs.next() {
                            Some(n @ ('$' | '`' | '"' | '\\')) => cur.push(n),
                            Some(n) => {
                                cur.push('\\');
                                cur.push(n);
                            }
                            None => return Err(WordsError::UnbalancedQuote),
                        },
                        Some(n) => cur.push(n),
                        None => return Err(WordsError::UnbalancedQuote),
                    }
                }
            }
            _ => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    if words.is_empty() {
        return Err(WordsError::Empty);
    }
    Ok(words)
}

/// What `muzzle attach <target>` found (DASH-ATT-014).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    One(Facts),
    Many(Vec<Facts>),
    None,
}

/// Match `target` against live sessions: exact name, then sigil ignoring case, then ID prefix;
/// the first step with a match decides.
// @spec DASH-ATT-014
pub fn resolve(target: &str, live: &[Facts]) -> Target {
    let steps: [&dyn Fn(&Facts) -> bool; 3] = [
        &|f| f.name == target,
        &|f| f.sigil.eq_ignore_ascii_case(target),
        &|f| !target.is_empty() && f.session.starts_with(target),
    ];
    for step in steps {
        let mut hit: Vec<Facts> = live.iter().filter(|f| step(f)).cloned().collect();
        match hit.len() {
            0 => continue,
            1 => return Target::One(hit.remove(0)),
            _ => return Target::Many(hit),
        }
    }
    Target::None
}
