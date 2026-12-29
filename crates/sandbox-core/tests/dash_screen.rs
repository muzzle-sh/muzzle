//! DASH-ATT-001, -005, -006, -017, -018: the detached session's screen model, its repaint and
//! its history. "A terminal
//! of that size showing only the repaint shows the model's screen" is checked against an
//! independent terminal emulator (the `vt100` crate as a stand-in for the developer's terminal),
//! and against hand-written expected screens, never against the model's own output alone.

use std::num::NonZeroU16;

use sandbox_core::dash::proto::{HistRange, History};
use sandbox_core::dash::screen::{
    HISTORY_BYTES, HISTORY_LINES, LINE_CAP, MAX_SIZE, MIN_SIZE, Screen, clamp_size,
};

fn nz(n: u16) -> NonZeroU16 {
    NonZeroU16::new(n).unwrap()
}

/// A fresh terminal of `cols` × `rows` that has been shown `bytes`.
fn term(cols: u16, rows: u16, bytes: &[u8]) -> vt100::Parser {
    let mut p = vt100::Parser::new(nz(rows), nz(cols), 0);
    p.process(bytes);
    p
}

/// A terminal shown only the model's repaint.
fn shown(s: &Screen) -> vt100::Parser {
    let (c, r) = s.size();
    term(c, r, &s.repaint())
}

/// Rows as text, trailing spaces trimmed.
fn rows(p: &vt100::Parser) -> Vec<String> {
    let (_, cols) = p.screen().size();
    p.screen()
        .rows(0, cols.get())
        .map(|r| r.trim_end().to_string())
        .collect()
}

/// A cell: text, colours, bold, italic, underline, inverse, wide.
type Cell = (
    String,
    vt100::Color,
    vt100::Color,
    bool,
    bool,
    bool,
    bool,
    bool,
);

/// Everything a developer can see or that changes what their keys send: every cell's text and
/// attributes, the cursor and its visibility, and the passed-through modes.
#[derive(Debug, PartialEq)]
struct Seen {
    cells: Vec<Cell>,
    cursor: (u16, u16),
    hide_cursor: bool,
    alternate: bool,
    bracketed_paste: bool,
    app_cursor: bool,
    mouse: vt100::MouseProtocolMode,
    mouse_enc: vt100::MouseProtocolEncoding,
}

fn seen(p: &vt100::Parser) -> Seen {
    let s = p.screen();
    let (rows, cols) = s.size();
    let mut cells = vec![];
    for r in 0..rows.get() {
        for c in 0..cols.get() {
            let x = s.cell(r, c).unwrap();
            cells.push((
                x.contents().to_string(),
                x.fgcolor(),
                x.bgcolor(),
                x.bold(),
                x.italic(),
                x.underline(),
                x.inverse(),
                x.is_wide(),
            ));
        }
    }
    Seen {
        cells,
        cursor: s.cursor_position(),
        hide_cursor: s.hide_cursor(),
        alternate: s.alternate_screen(),
        bracketed_paste: s.bracketed_paste(),
        app_cursor: s.application_cursor(),
        mouse: s.mouse_protocol_mode(),
        mouse_enc: s.mouse_protocol_encoding(),
    }
}

fn model(cols: u16, rows: u16, bytes: &[u8]) -> Screen {
    let mut s = Screen::new(cols, rows);
    s.feed(bytes);
    s
}

/// The core property: a terminal shown only the repaint equals one shown everything.
fn assert_repaints(cols: u16, rows: u16, bytes: &[u8]) {
    let s = model(cols, rows, bytes);
    assert_eq!(s.size(), (cols, rows));
    assert_eq!(
        seen(&shown(&s)),
        seen(&term(cols, rows, bytes)),
        "repaint differs from the terminal that saw everything; bytes {:?}",
        String::from_utf8_lossy(bytes)
    );
}

// ---------------------------------------------------------------------------------------------
// clamp_size (DASH-ATT-001)

// @spec DASH-ATT-001
#[test]
fn att_001_size_limits_are_2x1_and_500x200() {
    assert_eq!(MIN_SIZE, (2, 1));
    assert_eq!(MAX_SIZE, (500, 200));
}

#[test]
fn att_001_clamps_each_dimension_on_its_own() {
    for (req, want) in [
        ((80, 24), (80, 24)),
        ((2, 1), (2, 1)),
        ((500, 200), (500, 200)),
        ((0, 0), (2, 1)),
        ((1, 0), (2, 1)),
        ((0, 24), (2, 24)),
        ((80, 0), (80, 1)),
        ((501, 201), (500, 200)),
        ((65535, 65535), (500, 200)),
        ((3, 500), (3, 200)),
        ((1000, 1), (500, 1)),
        ((499, 199), (499, 199)),
    ] {
        assert_eq!(clamp_size(req.0, req.1), want, "{req:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// The model's size

#[test]
fn att_001_model_takes_its_size_and_resizes() {
    let mut s = Screen::new(120, 40);
    assert_eq!(s.size(), (120, 40));
    s.resize(80, 23);
    assert_eq!(s.size(), (80, 23));
    s.resize(500, 200);
    assert_eq!(s.size(), (500, 200));
}

// ---------------------------------------------------------------------------------------------
// The repaint, against hand-written screens

// @spec DASH-ATT-001, DASH-ATT-006
#[test]
fn att_001_repaint_of_plain_lines() {
    let s = model(20, 4, b"hello\r\nworld");
    let p = shown(&s);
    assert_eq!(rows(&p), vec!["hello", "world", "", ""]);
    assert_eq!(p.screen().cursor_position(), (1, 5));
}

#[test]
fn att_001_repaint_of_an_empty_screen_is_blank_with_the_cursor_home() {
    let s = Screen::new(10, 3);
    let p = shown(&s);
    assert_eq!(rows(&p), vec!["", "", ""]);
    assert_eq!(p.screen().cursor_position(), (0, 0));
    assert!(!p.screen().hide_cursor());
}

#[test]
fn att_001_repaint_shows_only_the_last_rows_after_scrolling() {
    let s = model(10, 3, b"1\r\n2\r\n3\r\n4\r\n5");
    assert_eq!(rows(&shown(&s)), vec!["3", "4", "5"]);
}

#[test]
fn att_001_repaint_after_a_clear_shows_only_what_followed() {
    let s = model(10, 3, b"old\r\nstuff\x1b[2J\x1b[Hnew");
    let p = shown(&s);
    assert_eq!(rows(&p), vec!["new", "", ""]);
    assert_eq!(p.screen().cursor_position(), (0, 3));
}

#[test]
fn att_001_repaint_puts_the_cursor_where_the_agent_left_it() {
    let s = model(30, 10, b"abc\x1b[6;12H");
    assert_eq!(shown(&s).screen().cursor_position(), (5, 11));
    // The last column and row.
    let s = model(30, 10, b"\x1b[10;30H");
    assert_eq!(shown(&s).screen().cursor_position(), (9, 29));
}

#[test]
fn att_001_repaint_carries_cursor_visibility_both_ways() {
    assert!(shown(&model(10, 2, b"\x1b[?25l")).screen().hide_cursor());
    assert!(
        !shown(&model(10, 2, b"\x1b[?25l\x1b[?25h"))
            .screen()
            .hide_cursor()
    );
}

#[test]
fn att_001_repaint_carries_colours_and_attributes() {
    let s = model(
        20,
        2,
        b"\x1b[1;31mred\x1b[0m \x1b[4;44mblue\x1b[0m \x1b[7mrev\x1b[0m \x1b[3mit\x1b[0m",
    );
    let p = shown(&s);
    let sc = p.screen();
    let c = sc.cell(0, 0).unwrap();
    assert_eq!(
        (c.contents(), c.bold(), c.fgcolor()),
        ("r", true, vt100::Color::Idx(1))
    );
    let c = sc.cell(0, 4).unwrap();
    assert_eq!(
        (c.contents(), c.underline(), c.bgcolor()),
        ("b", true, vt100::Color::Idx(4))
    );
    let c = sc.cell(0, 9).unwrap();
    assert_eq!((c.contents(), c.inverse()), ("r", true));
    let c = sc.cell(0, 13).unwrap();
    assert_eq!((c.contents(), c.italic()), ("i", true));
    // A space between runs has no attributes.
    let c = sc.cell(0, 3).unwrap();
    assert_eq!((c.bold(), c.fgcolor()), (false, vt100::Color::Default));
    assert_repaints(20, 2, b"\x1b[38;2;10;20;30mrgb\x1b[48;5;200mx");
}

#[test]
fn att_001_repaint_of_wide_and_combining_characters() {
    let s = model(10, 2, "日本e\u{301}🙂".as_bytes());
    let p = shown(&s);
    let sc = p.screen();
    assert_eq!(sc.cell(0, 0).unwrap().contents(), "日");
    assert!(sc.cell(0, 0).unwrap().is_wide());
    assert_eq!(sc.cell(0, 2).unwrap().contents(), "本");
    assert_eq!(sc.cell(0, 4).unwrap().contents(), "e\u{301}");
    assert_eq!(sc.cell(0, 5).unwrap().contents(), "🙂");
    assert_eq!(sc.cursor_position(), (0, 7));
}

#[test]
fn att_001_repaint_of_wrapped_lines() {
    let s = model(5, 3, b"abcdefgh");
    let p = shown(&s);
    assert_eq!(rows(&p), vec!["abcde", "fgh", ""]);
    assert_eq!(p.screen().cursor_position(), (1, 3));
}

#[test]
fn att_001_repaint_of_a_full_screen_in_the_last_cell() {
    // Writing the bottom-right cell leaves the terminal in its pending-wrap state; the next
    // character after the repaint must land where it would have.
    let mut all = Vec::new();
    for r in 0..3 {
        all.extend_from_slice(if r == 0 { b"aaaa" } else { b"\r\nbbbb" });
    }
    let s = model(4, 3, &all);
    let mut p = shown(&s);
    p.process(b"Z");
    let mut q = term(4, 3, &all);
    q.process(b"Z");
    assert_eq!(rows(&p), rows(&q));
}

// ---------------------------------------------------------------------------------------------
// Modes (DASH-ATT-001: alternate screen, bracketed paste, mouse, application cursor keys)

#[test]
fn att_001_repaint_carries_the_alternate_screen() {
    let s = model(20, 3, b"main\x1b[?1049h\x1b[Hfull screen app");
    let p = shown(&s);
    assert!(p.screen().alternate_screen());
    assert_eq!(rows(&p), vec!["full screen app", "", ""]);
    // Leaving the alternate screen afterwards shows the main screen again, as it would have.
    let mut p = shown(&s);
    p.process(b"\x1b[?1049l");
    let mut q = term(20, 3, b"main\x1b[?1049h\x1b[Hfull screen app");
    q.process(b"\x1b[?1049l");
    assert_eq!(rows(&p), rows(&q));
    assert_eq!(rows(&p)[0], "main");
}

#[test]
fn att_001_repaint_after_leaving_the_alternate_screen() {
    let s = model(20, 3, b"main\x1b[?1049happ\x1b[?1049l");
    let p = shown(&s);
    assert!(!p.screen().alternate_screen());
    assert_eq!(rows(&p), vec!["main", "", ""]);
}

#[test]
fn att_001_repaint_carries_input_modes() {
    let s = model(10, 2, b"\x1b[?2004h\x1b[?1h\x1b[?1002h\x1b[?1006h");
    let sc = shown(&s);
    let sc = sc.screen();
    assert!(sc.bracketed_paste());
    assert!(sc.application_cursor());
    assert_eq!(
        sc.mouse_protocol_mode(),
        vt100::MouseProtocolMode::ButtonMotion
    );
    assert_eq!(
        sc.mouse_protocol_encoding(),
        vt100::MouseProtocolEncoding::Sgr
    );
    for m in [
        &b"\x1b[?1000h"[..],
        b"\x1b[?1003h",
        b"\x1b[?9h",
        b"\x1b[?1000h\x1b[?1005h",
    ] {
        assert_repaints(10, 2, m);
    }
}

#[test]
fn att_001_modes_turned_off_are_off_in_the_repaint() {
    let s = model(
        10,
        2,
        b"\x1b[?2004h\x1b[?1h\x1b[?1000h\x1b[?2004l\x1b[?1l\x1b[?1000l",
    );
    let p = shown(&s);
    let sc = p.screen();
    assert!(!sc.bracketed_paste());
    assert!(!sc.application_cursor());
    assert_eq!(sc.mouse_protocol_mode(), vt100::MouseProtocolMode::None);
}

#[test]
fn att_001_a_full_reset_is_carried() {
    assert_repaints(10, 3, b"x\x1b[?2004h\x1b[?25l\x1b[1;31m\x1bcy");
    let p = shown(&model(10, 3, b"x\x1b[?2004h\x1b[?25l\x1bcy"));
    assert_eq!(rows(&p), vec!["y", "", ""]);
    assert!(!p.screen().bracketed_paste());
    assert!(!p.screen().hide_cursor());
}

// ---------------------------------------------------------------------------------------------
// Feeding (DASH-ATT-006)

#[test]
fn att_006_split_sequences_and_utf8_across_feeds_are_one_stream() {
    // Every split point of a stream mixing escapes and multi-byte characters gives the same
    // screen as feeding it whole.
    let stream = "a\x1b[1;31mé日\x1b[2;3H\x1b[?1049hz🙂\x1b]0;t\x07q".as_bytes();
    let whole = seen(&shown(&model(12, 4, stream)));
    for cut in 0..=stream.len() {
        let mut s = Screen::new(12, 4);
        s.feed(&stream[..cut]);
        s.feed(&stream[cut..]);
        assert_eq!(seen(&shown(&s)), whole, "cut at {cut}");
    }
    // One byte at a time.
    let mut s = Screen::new(12, 4);
    for b in stream {
        s.feed(std::slice::from_ref(b));
    }
    assert_eq!(seen(&shown(&s)), whole);
}

#[test]
fn att_006_invalid_utf8_and_stray_controls_do_not_break_the_model() {
    let junk = b"\xff\xfe\xc3\x28a\x00\x07\x7f\x1b[999;999H\x1b[99999m\x1b]\x1b\\b\x1bPq\x1b\\c";
    let s = model(10, 3, junk);
    assert_eq!(s.size(), (10, 3));
    assert_repaints(10, 3, junk);
}

#[test]
fn att_006_an_unterminated_sequence_at_the_end_is_held_not_drawn() {
    // The agent was cut off mid-escape: the repaint shows no fragment of it.
    let s = model(10, 2, b"ok\x1b[3");
    assert_eq!(rows(&shown(&s)), vec!["ok", ""]);
}

#[test]
fn att_006_property_random_streams_repaint_exactly() {
    // 400 random streams of text, controls and escape sequences, at random sizes inside the
    // clamp range: the repaint equals the terminal that saw everything.
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for case in 0..400 {
        let cols = 2 + (rng.next() % 120) as u16;
        let rows = 1 + (rng.next() % 50) as u16;
        let n = 1 + (rng.next() % 3000) as usize;
        let bytes = rng.stream(n);
        let s = model(cols, rows, &bytes);
        assert_eq!(
            seen(&shown(&s)),
            seen(&term(cols, rows, &bytes)),
            "case {case}: {cols}x{rows} {:?}",
            String::from_utf8_lossy(&bytes)
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Resize (DASH-ATT-001, -003)

#[test]
fn att_001_resize_then_repaint_matches_a_resized_terminal() {
    let bytes = b"line one is long\r\nline two\r\n\x1b[?2004hthree";
    for (c, r) in [(8, 2), (40, 10), (2, 1), (16, 3), (500, 200)] {
        let mut s = model(20, 5, bytes);
        s.resize(c, r);
        assert_eq!(s.size(), (c, r));
        let mut q = term(20, 5, bytes);
        q.set_size(nz(r), nz(c));
        assert_eq!(seen(&shown(&s)), seen(&q), "{c}x{r}");
    }
}

#[test]
fn att_001_output_after_a_resize_draws_at_the_new_size() {
    let mut s = Screen::new(20, 5);
    s.resize(5, 2);
    s.feed(b"abcdefg");
    assert_eq!(rows(&shown(&s)), vec!["abcde", "fg"]);
}

#[test]
fn att_001_repaint_at_the_largest_size() {
    let mut bytes = Vec::new();
    for r in 0..200 {
        bytes.extend(format!("\x1b[{};1H{}", r + 1, "x".repeat(500)).as_bytes());
    }
    let s = model(500, 200, &bytes);
    let p = shown(&s);
    assert!(rows(&p).iter().all(|r| r == &"x".repeat(500)));
    // A plain full screen's repaint is far under the 1 MiB attach buffer (DASH-ATT-005).
    assert!(s.repaint().len() < 256 * 1024, "{}", s.repaint().len());
}

#[test]
fn att_001_repaint_is_repeatable_and_does_not_change_the_model() {
    let s = model(20, 4, b"one\r\n\x1b[1mtwo\x1b[?1049hthree");
    let a = s.repaint();
    let b = s.repaint();
    assert_eq!(a, b);
}

// ---------------------------------------------------------------------------------------------

/// xorshift64*: a small deterministic generator (no proptest in the tree).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn pick<'a>(&mut self, xs: &[&'a [u8]]) -> &'a [u8] {
        xs[(self.next() % xs.len() as u64) as usize]
    }
    /// Roughly `n` bytes of terminal output: text, newlines, cursor moves, erases, SGR, scroll
    /// regions, modes, OSC titles, wide characters, and the occasional random byte.
    fn stream(&mut self, n: usize) -> Vec<u8> {
        const PIECES: &[&[u8]] = &[
            b"hello",
            b" ",
            b"\r\n",
            b"\n",
            b"\r",
            b"\t",
            b"\x08",
            "日".as_bytes(),
            "é".as_bytes(),
            "🙂".as_bytes(),
            b"\x1b[K",
            b"\x1b[2K",
            b"\x1b[J",
            b"\x1b[2J",
            b"\x1b[H",
            b"\x1b[A",
            b"\x1b[3B",
            b"\x1b[10C",
            b"\x1b[2D",
            b"\x1b[1;31m",
            b"\x1b[0m",
            b"\x1b[7m",
            b"\x1b[48;5;33m",
            b"\x1b[2;5r",
            b"\x1b[r",
            b"\x1bM",
            b"\x1b7",
            b"\x1b8",
            b"\x1b[?25l",
            b"\x1b[?25h",
            b"\x1b[?1049h",
            b"\x1b[?1049l",
            b"\x1b[?47h",
            b"\x1b[?47l",
            b"\x1b[?2004h",
            b"\x1b[?2004l",
            b"\x1b[?1h",
            b"\x1b[?1l",
            b"\x1b[?1000h",
            b"\x1b[?1006h",
            b"\x1b[?1000l",
            b"\x1b[3L",
            b"\x1b[2M",
            b"\x1b[4@",
            b"\x1b[3P",
            b"\x1b[5X",
            b"\x1b[2S",
            b"\x1b[T",
            b"\x1b]0;title\x07",
            b"\x1b[?7l",
            b"\x1b[?7h",
            b"\x1b[6n",
            b"\x1b[4h",
            b"\x1b[4l",
        ];
        let mut out = Vec::with_capacity(n + 16);
        while out.len() < n {
            if self.next().is_multiple_of(20) {
                out.push((self.next() & 0xff) as u8);
            } else if self.next().is_multiple_of(6) {
                let r = 1 + self.next() % 60;
                let c = 1 + self.next() % 130;
                out.extend(format!("\x1b[{r};{c}H").as_bytes());
            } else {
                out.extend_from_slice(self.pick(PIECES));
            }
        }
        out
    }
}

// =============================================================================================
// History (DASH-ATT-017, -018, and the model's side of -019, -020)
//
// Expected lines are written by hand, or taken from an independent terminal (the `vt100` crate
// as a stand-in for the developer's) that was shown the same output on a screen tall enough
// that nothing scrolled: its row i is what history line i must look like.

/// Counts the heap bytes live on each thread, for the memory estimate (DASH-PERF-011).
mod heap {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static LIVE: Cell<isize> = const { Cell::new(0) };
    }

    fn add(n: isize) {
        let _ = LIVE.try_with(|c| c.set(c.get() + n));
    }

    /// Heap bytes live on this thread (allocated here and not freed).
    pub fn live() -> isize {
        LIVE.with(|c| c.get())
    }

    pub struct Counting;

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let p = unsafe { System.alloc(l) };
            if !p.is_null() {
                add(l.size() as isize);
            }
            p
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            let p = unsafe { System.alloc_zeroed(l) };
            if !p.is_null() {
                add(l.size() as isize);
            }
            p
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { System.dealloc(p, l) };
            add(-(l.size() as isize));
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
            let q = unsafe { System.realloc(p, l, new) };
            if !q.is_null() {
                add(new as isize - l.size() as isize);
            }
            q
        }
    }
}

#[global_allocator]
static HEAP: heap::Counting = heap::Counting;

fn hr(oldest: u64, next: u64) -> HistRange {
    HistRange { oldest, next }
}

/// A history line as text (it must be UTF-8).
fn text(l: &[u8]) -> String {
    String::from_utf8(l.to_vec())
        .unwrap_or_else(|_| panic!("a history line is UTF-8: {:?}", String::from_utf8_lossy(l)))
}

/// The whole kept history as (first number, lines as text).
fn kept(s: &Screen) -> (u64, Vec<String>) {
    let (f, l) = s.history_since(0);
    (f, l.iter().map(|x| text(x)).collect())
}

fn strs(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|x| x.to_string()).collect()
}

/// Screen rows, trailing spaces trimmed.
fn srows(s: &Screen) -> Vec<String> {
    s.rows().iter().map(|r| r.trim_end().to_string()).collect()
}

/// A line is text and SGR only: valid UTF-8, no control character (C0, DEL, C1), and every
/// ESC starts `ESC [ <digits ; :> m`.
fn assert_inert(line: &[u8]) {
    let t = std::str::from_utf8(line).unwrap_or_else(|_| {
        panic!(
            "a history line is UTF-8: {:?}",
            String::from_utf8_lossy(line)
        )
    });
    let b = t.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x1b {
            assert_eq!(
                b.get(i + 1),
                Some(&b'['),
                "only CSI may start at ESC: {t:?}"
            );
            let mut j = i + 2;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b';' || b[j] == b':') {
                j += 1;
            }
            assert_eq!(b.get(j), Some(&b'm'), "only SGR may appear: {t:?}");
            i = j + 1;
        } else {
            let c = t[i..].chars().next().unwrap();
            assert!(
                !(c < ' ' || ('\u{7f}'..='\u{9f}').contains(&c)),
                "control character {c:?} in a history line: {t:?}"
            );
            i += c.len_utf8();
        }
    }
}

/// A line's text without its SGR sequences (after checking it is inert).
fn plain(line: &[u8]) -> String {
    assert_inert(line);
    let t = text(line);
    let mut out = String::new();
    let mut it = t.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            for d in it.by_ref() {
                if d == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A cell as seen: text (an empty cell reads as a space), colours, bold, dim, italic,
/// underline, inverse, wide.
type HCell = (
    String,
    vt100::Color,
    vt100::Color,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
);

fn hcells(p: &vt100::Parser, row: u16) -> Vec<HCell> {
    let s = p.screen();
    let (_, cols) = s.size();
    (0..cols.get())
        .map(|c| {
            let x = s.cell(row, c).unwrap();
            let t = if x.has_contents() {
                x.contents().to_string()
            } else {
                " ".to_string()
            };
            (
                t,
                x.fgcolor(),
                x.bgcolor(),
                x.bold(),
                x.dim(),
                x.italic(),
                x.underline(),
                x.inverse(),
                x.is_wide(),
            )
        })
        .collect()
}

/// How a history line looks drawn alone on a fresh row `cols` wide.
fn drawn(line: &[u8], cols: u16) -> Vec<HCell> {
    assert_inert(line);
    hcells(&term(cols, 1, line), 0)
}

/// One event of `take_history`, one line at a time.
#[derive(Debug, Clone, PartialEq)]
enum Ev {
    Line(u64, String),
    Cleared,
}

fn flat(evs: &[History]) -> Vec<Ev> {
    let mut out = vec![];
    for e in evs {
        match e {
            History::Lines { from, lines } => {
                assert!(
                    !lines.is_empty(),
                    "take_history never yields an empty batch"
                );
                for (i, l) in lines.iter().enumerate() {
                    out.push(Ev::Line(from + i as u64, text(l)));
                }
            }
            History::Cleared => out.push(Ev::Cleared),
        }
    }
    out
}

fn line_evs(from: u64, xs: &[&str]) -> Vec<Ev> {
    xs.iter()
        .enumerate()
        .map(|(i, x)| Ev::Line(from + i as u64, x.to_string()))
        .collect()
}

/// `n` lines, each `f(i)` then CR LF.
fn numbered(n: usize, f: impl Fn(usize) -> String) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..n {
        out.extend(f(i).as_bytes());
        out.extend(b"\r\n");
    }
    out
}

fn ls(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|n| format!("L{n}")).collect()
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-017: which rows become history

// @spec DASH-ATT-017
#[test]
fn att_017_a_fresh_model_has_no_history() {
    let mut s = Screen::new(80, 24);
    assert_eq!(s.history_range(), hr(0, 0));
    assert_eq!(s.history_since(0), (0, vec![]));
    assert_eq!(s.take_history(), vec![]);
    assert_eq!(s.clears(), 0);
    // Output that never scrolls keeps none.
    s.feed(b"one\r\ntwo\r\n\x1b[5;1Hthree\x1b[24;1Hlast");
    assert_eq!(s.history_range(), hr(0, 0));
    assert_eq!(s.take_history(), vec![]);
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_line_feed_at_the_bottom_keeps_the_top_row() {
    let s = model(10, 3, b"one\r\ntwo\r\nthree\r\nfour");
    assert_eq!(kept(&s), (0, strs(&["one"])));
    assert_eq!(s.history_range(), hr(0, 1));
    assert_eq!(srows(&s), strs(&["two", "three", "four"]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_lines_are_numbered_from_0_one_more_each() {
    let s = model(10, 2, &numbered(10, |i| format!("L{i}")));
    // Ten lines on two rows: L0..L8 left the top; L9 and a blank row are on screen.
    assert_eq!(kept(&s), (0, ls(0..9)));
    assert_eq!(s.history_range(), hr(0, 9));
    assert_eq!(srows(&s), strs(&["L9", ""]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_bare_line_feed_scrolls_like_cr_lf_and_keeps_the_column() {
    // LF alone keeps the column: the row kept is exactly what the screen showed.
    let s = model(10, 2, b"a\nb\nc\n");
    assert_eq!(kept(&s), (0, strs(&["a", " b"])));
    assert_eq!(srows(&s), strs(&["  c", ""]));
    let s = model(10, 2, b"a\r\nb\r\nc\r\n");
    assert_eq!(kept(&s), (0, strs(&["a", "b"])));
    // VT and FF are line feeds.
    let s = model(10, 2, b"a\x0bb\x0cc\r\n");
    assert_eq!(kept(&s), (0, strs(&["a", " b"])));
}

// @spec DASH-ATT-017
#[test]
fn att_017_ind_at_the_bottom_scrolls_and_keeps_the_top_row() {
    // ESC D: down one row, scrolling at the bottom, the column kept.
    let s = model(10, 2, b"a\r\nb\x1bDc");
    assert_eq!(kept(&s), (0, strs(&["a"])));
    assert_eq!(srows(&s), strs(&["b", " c"]));
    // Above the bottom it only moves down.
    let s = model(10, 3, b"a\x1bDb");
    assert_eq!(kept(&s), (0, vec![]));
    assert_eq!(srows(&s), strs(&["a", " b", ""]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_nel_at_the_bottom_scrolls_and_keeps_the_top_row() {
    // ESC E: CR then IND.
    let s = model(10, 2, b"a\r\nb\x1bEc");
    assert_eq!(kept(&s), (0, strs(&["a"])));
    assert_eq!(srows(&s), strs(&["b", "c"]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_csi_s_keeps_the_rows_it_scrolls_off() {
    let s = model(10, 4, b"1\r\n2\r\n3\r\n4\x1b[2S");
    assert_eq!(kept(&s), (0, strs(&["1", "2"])));
    assert_eq!(srows(&s), strs(&["3", "4", "", ""]));
    // No count and a count of 0 scroll one, as in xterm.
    let mut s = model(10, 3, b"a\r\nb\r\nc\x1b[S");
    assert_eq!(kept(&s), (0, strs(&["a"])));
    s.feed(b"\x1b[0S");
    assert_eq!(kept(&s), (0, strs(&["a", "b"])));
    assert_eq!(srows(&s), strs(&["c", "", ""]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_csi_s_beyond_the_row_count_keeps_each_row_once() {
    let mut s = model(10, 3, b"a\r\nb\r\nc\x1b[10S");
    assert_eq!(kept(&s), (0, strs(&["a", "b", "c"])));
    assert_eq!(srows(&s), strs(&["", "", ""]));
    // The blank screen scrolled off: three blank lines.
    s.feed(b"\x1b[65535S");
    assert_eq!(kept(&s), (0, strs(&["a", "b", "c", "", "", ""])));
    assert_eq!(s.history_range(), hr(0, 6));
}

// @spec DASH-ATT-017
#[test]
fn att_017_blank_rows_that_leave_the_top_are_kept_as_empty_lines() {
    let s = model(10, 2, b"a\r\n\r\n\r\nb\r\n");
    assert_eq!(kept(&s), (0, strs(&["a", "", ""])));
    let (_, l) = s.history_since(0);
    assert_eq!(l[1], b"".to_vec());
    assert_eq!(srows(&s), strs(&["b", ""]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_csi_l_at_the_first_row_pushes_rows_off_the_bottom_and_keeps_none() {
    // Insert-line moves rows down: they leave the bottom, not the top, so none is history
    // (xterm and vt100 keep none either).
    let s = model(10, 3, b"a\r\nb\r\nc\x1b[H\x1b[2L");
    assert_eq!(srows(&s), strs(&["", "", "a"]));
    assert_eq!(kept(&s), (0, vec![]));
    let s = model(10, 3, b"a\r\nb\r\nc\x1b[H\x1b[9L");
    assert_eq!(srows(&s), strs(&["", "", ""]));
    assert_eq!(kept(&s), (0, vec![]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_scrolling_down_keeps_none() {
    // CSI T and reverse index at the top move rows down and off the bottom.
    let s = model(10, 3, b"a\r\nb\r\nc\x1b[2T");
    assert_eq!(srows(&s), strs(&["", "", "a"]));
    assert_eq!(kept(&s), (0, vec![]));
    let s = model(10, 3, b"a\r\nb\r\nc\x1b[H\x1bM\x1bM");
    assert_eq!(srows(&s), strs(&["", "", "a"]));
    assert_eq!(kept(&s), (0, vec![]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_region_from_the_first_row_up_to_a_lower_bottom_keeps_its_top_row() {
    // Rows 1-3 of 5 scroll; 4 and 5 stay. The first row leaves the screen's top.
    let mut s = model(10, 5, b"a\r\nb\r\nc\r\nd\r\ne\x1b[1;3r\x1b[3;1H\n");
    assert_eq!(kept(&s), (0, strs(&["a"])));
    assert_eq!(srows(&s), strs(&["b", "c", "", "d", "e"]));
    // CSI S inside it scrolls only the region: all three of its rows, once each.
    s.feed(b"\x1b[5S");
    assert_eq!(kept(&s), (0, strs(&["a", "b", "c", ""])));
    assert_eq!(srows(&s), strs(&["", "", "", "d", "e"]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_region_starting_below_the_first_row_keeps_none() {
    let mut s = model(10, 5, b"a\r\nb\r\nc\r\nd\r\ne\x1b[2;5r\x1b[5;1H\n\n\x1b[2S");
    // The region scrolled (the screen changed) but nothing left the top of the screen.
    assert_eq!(srows(&s), strs(&["a", "", "", "", ""]));
    assert_eq!(kept(&s), (0, vec![]));
    assert_eq!(s.history_range(), hr(0, 0));
    // A region from row 2 to 3 (not reaching the bottom) keeps none either.
    s.feed(b"\x1b[2;3r\x1b[3;1Hx\n\n\x1b[4S");
    assert_eq!(kept(&s), (0, vec![]));
    // Reset to the full screen: scrolling keeps again, numbered from 0.
    s.feed(b"\x1b[r\x1b[5;1Hz\n");
    assert_eq!(kept(&s), (0, strs(&["a"])));
}

// @spec DASH-ATT-017
#[test]
fn att_017_the_alternate_screen_keeps_none_in_each_of_its_modes() {
    for mode in ["47", "1047", "1049"] {
        let mut s = model(10, 2, b"m0\r\nm1\r\n");
        assert_eq!(kept(&s), (0, strs(&["m0"])), "mode {mode}");
        s.feed(format!("\x1b[?{mode}h").as_bytes());
        s.feed(&numbered(20, |i| format!("alt{i}")));
        s.feed(b"\x1b[5S\x1b[1;2r\x1b[2;1H\n\n\x1b[r");
        assert_eq!(
            kept(&s),
            (0, strs(&["m0"])),
            "mode {mode}: nothing from alt"
        );
        assert_eq!(s.history_range(), hr(0, 1), "mode {mode}");
        s.feed(format!("\x1b[?{mode}l").as_bytes());
        // Back on the main screen, scrolling keeps again with the numbering continued.
        s.feed(b"x\r\ny\r\n");
        assert_eq!(kept(&s), (0, strs(&["m0", "m1", "x"])), "mode {mode}");
        assert_eq!(s.history_range(), hr(0, 3), "mode {mode}");
        assert_eq!(
            flat(&s.take_history()),
            line_evs(0, &["m0", "m1", "x"]),
            "mode {mode}"
        );
    }
}

// @spec DASH-ATT-017
#[test]
fn att_017_entering_and_leaving_the_alternate_screen_keeps_nothing() {
    let s = model(
        10,
        3,
        b"a\r\nb\r\nc\x1b[?1049h\x1b[?1049l\x1b[?47h\x1b[?47l",
    );
    assert_eq!(kept(&s), (0, vec![]));
    assert_eq!(srows(&s), strs(&["a", "b", "c"]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_shrinking_resize_keeps_the_rows_pushed_off_the_top() {
    let mut s = model(10, 5, b"a\r\nb\r\nc\r\nd\r\ne");
    s.resize(10, 3);
    assert_eq!(kept(&s), (0, strs(&["a", "b"])));
    assert_eq!(srows(&s), strs(&["c", "d", "e"]));
    assert_eq!(s.history_range(), hr(0, 2));
    // Lines scrolled after it are numbered on.
    s.feed(b"\r\n");
    assert_eq!(kept(&s), (0, strs(&["a", "b", "c"])));
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_shrinking_resize_with_the_cursor_high_cuts_the_bottom_and_keeps_none() {
    let mut s = model(10, 5, b"a\r\nb");
    s.resize(10, 3);
    assert_eq!(kept(&s), (0, vec![]));
    assert_eq!(srows(&s), strs(&["a", "b", ""]));
    // Shrinking further than the room below: only the excess leaves the top.
    let mut s = model(10, 5, b"a\r\nb\r\nc");
    s.resize(10, 2);
    assert_eq!(kept(&s), (0, strs(&["a"])));
    assert_eq!(srows(&s), strs(&["b", "c"]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_growing_resize_keeps_the_history_and_pulls_nothing_back() {
    let mut s = model(10, 5, b"a\r\nb\r\nc\r\nd\r\ne");
    s.resize(10, 3);
    s.resize(10, 6);
    assert_eq!(kept(&s), (0, strs(&["a", "b"])));
    assert_eq!(s.history_range(), hr(0, 2));
    assert_eq!(srows(&s), strs(&["c", "d", "e", "", "", ""]));
    // Width changes alone keep none.
    let mut s = model(10, 2, b"abcdefghij\r\nxyz");
    s.resize(5, 2);
    s.resize(40, 2);
    assert_eq!(kept(&s), (0, vec![]));
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_resize_on_the_alternate_screen_keeps_none() {
    let mut s = model(10, 4, b"m\x1b[?1049h1\r\n2\r\n3\r\n4");
    s.resize(10, 2);
    assert_eq!(kept(&s), (0, vec![]));
    s.feed(b"\x1b[?1049l");
    assert_eq!(kept(&s), (0, vec![]));
    assert_eq!(s.history_range(), hr(0, 0));
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_wrapped_row_is_its_own_line() {
    let s = model(5, 2, b"abcdefghij\r\n\r\n");
    assert_eq!(kept(&s), (0, strs(&["abcde", "fghij"])));
    // A row filled to the last cell without wrapping is one line too.
    let s = model(5, 2, b"abcde\r\nfg\r\n\r\n");
    assert_eq!(kept(&s), (0, strs(&["abcde", "fg"])));
}

// @spec DASH-ATT-017
#[test]
fn att_017_wide_characters_are_kept_whole() {
    let s = model(6, 2, "日本語\r\n\r\n".as_bytes());
    assert_eq!(kept(&s), (0, strs(&["日本語"])));
    // A wide character that doesn't fit the last cell wraps; the row keeps what it showed.
    let s = model(5, 2, "ab日日\r\n\r\n".as_bytes());
    assert_eq!(kept(&s), (0, strs(&["ab日", "日"])));
    let s = model(10, 2, "🙂x\r\n\r\n".as_bytes());
    assert_eq!(kept(&s), (0, strs(&["🙂x"])));
}

// @spec DASH-ATT-017
#[test]
fn att_017_combining_characters_are_kept_with_their_base() {
    let s = model(10, 2, "e\u{301}x\u{308}!\r\n\r\n".as_bytes());
    let (_, l) = s.history_since(0);
    assert_eq!(l, vec!["e\u{301}x\u{308}!".as_bytes().to_vec()]);
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_line_without_attributes_is_its_text_exactly() {
    // Interior cells never written (a tab) are spaces; trailing blank cells are no part of it.
    let s = model(20, 2, b"ab\tc\r\nx\r\n");
    let (_, l) = s.history_since(0);
    assert_eq!(l, vec![b"ab      c".to_vec()]);
}

// @spec DASH-ATT-017
#[test]
fn att_017_sgr_attributes_are_kept_exactly() {
    let rows: [&[u8]; 9] = [
        b"\x1b[31mred\x1b[0m plain",
        b"\x1b[38;5;196mA\x1b[48;2;1;2;3mB\x1b[1;7mC\x1b[0m D",
        b"\x1b[38;2;255;128;0;48;5;17mtrue\x1b[0m",
        b"\x1b[1mb\x1b[2md\x1b[3mi\x1b[4mu\x1b[7mv\x1b[0mn",
        b"\x1b[91;104mbright\x1b[39;49m def",
        b"\x1b[7m   \x1b[0m|",
        b"\x1b[32;1m\xe6\x97\xa5\x1b[22m\xe6\x9c\xac\x1b[0m",
        b"\x1b[38;5;0mk\x1b[38;5;15mw\x1b[38;5;255mg\x1b[48;5;232mz\x1b[0m",
        b"\x1b[44m\x1b[K\x1b[0m",
    ];
    let mut out = Vec::new();
    for r in rows {
        out.extend_from_slice(r);
        out.extend_from_slice(b"\r\n");
    }
    // The terminal that saw it all without scrolling.
    let reference = term(40, 20, &out);
    out.extend_from_slice(b"\r\n");
    let s = model(40, 2, &out);
    let (first, lines) = s.history_since(0);
    assert_eq!(first, 0);
    // Ten line feeds on two rows: the first only moves down, nine scroll the rows off.
    assert_eq!(lines.len(), rows.len(), "each row once");
    for (i, l) in lines.iter().take(rows.len()).enumerate() {
        assert_eq!(
            drawn(l, 40),
            hcells(&reference, i as u16),
            "line {i}: {:?}",
            String::from_utf8_lossy(l)
        );
    }
    // Truecolor stays truecolor and 256-colour stays 256-colour.
    let d = drawn(&lines[2], 40);
    assert_eq!(d[0].1, vt100::Color::Rgb(255, 128, 0));
    assert_eq!(d[0].2, vt100::Color::Idx(17));
    let d = drawn(&lines[1], 40);
    assert_eq!(d[0].1, vt100::Color::Idx(196));
    assert_eq!(d[1].2, vt100::Color::Rgb(1, 2, 3));
    // The erased row's background is kept across the whole row.
    let d = drawn(&lines[8], 40);
    assert!(d.iter().all(|c| c.2 == vt100::Color::Idx(4)), "{d:?}");
}

// @spec DASH-ATT-017
#[test]
fn att_017_each_line_carries_its_own_attributes_and_inherits_none() {
    let s = model(
        10,
        2,
        b"\x1b[31mred\r\nstill\x1b[0m\r\nplain\r\n\x1b[1mbo\x1b[0mx\r\n",
    );
    let (_, l) = s.history_since(0);
    assert_eq!(l.len(), 3);
    let red = vt100::Color::Idx(1);
    // Drawn alone after a reset, a line shows its own attributes: the second line is red
    // although its SGR was written on the line before.
    assert!(drawn(&l[0], 10)[..3].iter().all(|c| c.1 == red));
    assert!(drawn(&l[1], 10)[..5].iter().all(|c| c.1 == red));
    // A line of default cells after an attributed one is its plain text: no SGR at all.
    assert_eq!(l[2], b"plain".to_vec());
    // Concatenated with resets between them (as a client writes them), each looks the same.
    let mut cat = Vec::new();
    for x in &l {
        cat.extend(b"\x1b[m");
        cat.extend(x);
        cat.extend(b"\x1b[m\r\n");
    }
    let p = term(10, 4, &cat);
    for (i, x) in l.iter().enumerate() {
        assert_eq!(hcells(&p, i as u16), drawn(x, 10), "line {i}");
    }
}

// @spec DASH-ATT-017
#[test]
fn att_017_strings_and_non_sgr_sequences_never_reach_a_line() {
    let row: &[u8] = b"safe\x1b]52;c;aGVsbG8=\x07\x1b]0;evil\x07\x1b]2;evil2\x1b\\\
\x1b]8;;http://x/\x07link\x1b]8;;\x07\x1bP+q544e\x1b\\\x1b_apc\x1b\\\x1b^pm\x1b\\\x1bXsos\x1b\\ \
end\x1b[6n\x1b[c\x1b[?2004h\x1b[?1h\x1b=\x1b[4h\x1b[4l";
    // Setup check: a terminal shows only the text.
    assert_eq!(rows(&term(60, 2, row)), vec!["safelink end", ""]);
    let mut out = row.to_vec();
    out.extend(b"\r\n\r\n");
    let s = model(60, 2, &out);
    let (_, l) = s.history_since(0);
    assert_eq!(l, vec![b"safelink end".to_vec()]);
}

// @spec DASH-ATT-017
#[test]
fn att_017_controls_are_obeyed_or_dropped_never_stored() {
    // BEL, SO, SI, DEL are not drawn; TAB and BS move; the row is what a terminal shows.
    let row: &[u8] = b"A\x07B\x0eC\x0fD\x7fE\tF\x08G";
    assert_eq!(rows(&term(20, 2, row)), vec!["ABCDE   G", ""]);
    let mut out = row.to_vec();
    out.extend(b"\r\n\r\n");
    let s = model(20, 2, &out);
    let (_, l) = s.history_since(0);
    assert_eq!(l, vec![b"ABCDE   G".to_vec()]);
    // C1 controls, as raw bytes and as UTF-8 code points, and stray bytes: whatever the
    // model makes of them, a line holds text and SGR only, and the letters around them stay.
    let row = "A\u{9b}31mB\u{9d}0;t\u{7}C\u{90}q\u{9c}"
        .as_bytes()
        .iter()
        .copied()
        .chain(*b"D\x9b31mE\x84F\x85G\x8e\x9bH\x00\x01\x1b\x1b[0mI")
        .chain(*b"\r\n\r\n")
        .collect::<Vec<u8>>();
    let s = model(60, 2, &row);
    let (_, l) = s.history_since(0);
    assert_eq!(l.len(), 1);
    let p = plain(&l[0]);
    let letters: String = p.chars().filter(|c| "ABDEFGHI".contains(*c)).collect();
    assert_eq!(letters, "ABDEFGHI", "{p:?}");
}

// @spec DASH-ATT-017
#[test]
fn att_017_every_line_of_a_random_stream_is_text_and_sgr_only() {
    // Random output with every kind of sequence and stray bytes, scrolled a lot: every kept
    // line is inert, and the history is non-empty.
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut total = 0;
    for _ in 0..200 {
        let cols = 2 + (rng.next() % 80) as u16;
        let rows = 1 + (rng.next() % 10) as u16;
        let mut bytes = rng.stream(2000);
        bytes.extend(numbered(rows as usize, |_| String::new()));
        let s = model(cols, rows, &bytes);
        let (_, l) = s.history_since(0);
        for x in &l {
            assert_inert(x);
        }
        total += l.len();
    }
    assert!(total > 1000, "the streams scrolled: {total} lines");
}

// @spec DASH-ATT-017
#[test]
fn att_017_a_line_over_32_kib_keeps_its_text_and_drops_attributes_past_the_cap() {
    assert_eq!(LINE_CAP, 32 * 1024);
    // 1 200 cells, each with its own truecolor foreground and background: at least 36 bytes
    // of SGR a cell however it is encoded, so the full line is over 43 KiB.
    let mut row = Vec::new();
    let mut want_text = String::new();
    for i in 0..1200usize {
        let c = (b'a' + (i % 26) as u8) as char;
        row.extend(
            format!(
                "\x1b[38;2;{};{};200;48;2;{};{};201m{c}",
                100 + i % 150,
                100 + (i / 150) % 150,
                250 - i % 150,
                250 - (i / 150) % 150
            )
            .as_bytes(),
        );
        want_text.push(c);
    }
    row.extend(b"\x1b[0m");
    let reference = term(1200, 2, &row);
    let want = hcells(&reference, 0);
    let mut out = row.clone();
    out.extend(b"\r\n\r\n");
    let s = model(1200, 2, &out);
    let (_, l) = s.history_since(0);
    assert_eq!(l.len(), 1);
    let line = &l[0];
    assert!(line.len() <= LINE_CAP, "{} bytes", line.len());
    assert!(
        line.len() > LINE_CAP - 128,
        "attributes are kept up to the cap: {} bytes",
        line.len()
    );
    // All the text, in order.
    assert_eq!(plain(line), want_text);
    // A prefix of the cells keeps its attributes exactly; from some cell on they are dropped.
    let got = drawn(line, 1200);
    let k = (0..1200).find(|&i| got[i] != want[i]).unwrap_or(1200);
    assert!(k > 0, "the first cells keep their attributes");
    assert!(k < 1200, "some attributes were dropped");
    for i in k..1200 {
        assert_eq!(got[i].0, want[i].0, "cell {i} text");
    }
    // Every cell from the cap point on has default attributes: no colour, no flag.
    for (i, c) in got.iter().enumerate().skip(k) {
        let c = c.clone();
        assert_eq!(
            c,
            (
                want[i].0.clone(),
                vt100::Color::Default,
                vt100::Color::Default,
                false,
                false,
                false,
                false,
                false,
                false
            ),
            "cell {i} past the cap has default attributes"
        );
    }
    // The line re-parses with no dangling or partial escape: a character written right after
    // it lands in the next cell, drawn plainly (a partial escape would swallow it or colour it).
    let mut after = line.clone();
    after.push(b'Z');
    let p = term(1201, 1, &after);
    let cells = hcells(&p, 0);
    assert_eq!(
        cells[..1200].to_vec(),
        got,
        "the line draws the same with Z after it"
    );
    assert_eq!(
        cells[1200],
        (
            "Z".to_string(),
            vt100::Color::Default,
            vt100::Color::Default,
            false,
            false,
            false,
            false,
            false,
            false
        )
    );
    // The cap is used maximally: keeping cell k's attributes too needs at least its own
    // foreground and background (the shortest SGR for them), which would pass the cap.
    let next_sgr = format!(
        "\x1b[38;2;{};{};200;48;2;{};{};201m",
        100 + k % 150,
        100 + (k / 150) % 150,
        250 - k % 150,
        250 - (k / 150) % 150
    );
    assert!(
        line.len() + next_sgr.len() > LINE_CAP,
        "cell {k}'s attributes ({} bytes) would have fit: the line is {} bytes",
        next_sgr.len(),
        line.len()
    );
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-018: limits and erasure

// @spec DASH-ATT-018
#[test]
fn att_018_keeps_the_newest_1000_lines() {
    assert_eq!(HISTORY_LINES, 1000);
    // 1 500 lines on two rows: 1 499 left the top; the newest 1 000 are kept.
    let s = model(20, 2, &numbered(1500, |i| format!("L{i}")));
    assert_eq!(s.history_range(), hr(499, 1499));
    assert_eq!(kept(&s), (499, ls(499..1499)));
    // Exactly 1 000 keeps them all; 1 001 drops the first.
    let s = model(20, 2, &numbered(1001, |i| format!("L{i}")));
    assert_eq!(s.history_range(), hr(0, 1000));
    assert_eq!(kept(&s), (0, ls(0..1000)));
    let s = model(20, 2, &numbered(1002, |i| format!("L{i}")));
    assert_eq!(s.history_range(), hr(1, 1001));
    assert_eq!(kept(&s), (1, ls(1..1001)));
}

// @spec DASH-ATT-018
#[test]
fn att_018_keeps_at_most_1_mib_dropping_the_oldest_first() {
    assert_eq!(HISTORY_BYTES, 1 << 20);
    // Each line: a 4-digit number and 496 four-byte narrow characters, 500 cells and
    // 1 988 bytes. 1 MiB holds 527 of them (528 would be 1 049 664 bytes).
    let line = |n: usize| format!("{n:04}{}", "𝐀".repeat(496));
    assert_eq!(line(0).len(), 1988);
    assert_eq!(rows(&term(500, 1, line(7).as_bytes())), vec![line(7)]);
    let s = model(500, 2, &numbered(800, line));
    // 799 left the top (0..=798); the newest 527 are kept.
    assert_eq!(s.history_range(), hr(272, 799));
    let (first, l) = s.history_since(0);
    assert_eq!(first, 272);
    let want: Vec<Vec<u8>> = (272..799).map(|n| line(n).into_bytes()).collect();
    assert_eq!(l, want);
    assert!(l.iter().map(Vec::len).sum::<usize>() <= HISTORY_BYTES);
}

// @spec DASH-ATT-018
#[test]
fn att_018_csi_3j_drops_every_kept_line_and_numbering_continues() {
    let mut s = model(10, 2, b"a\r\nb\r\nc\r\nd\r\ne\r\nf");
    assert_eq!(kept(&s), (0, strs(&["a", "b", "c", "d"])));
    s.feed(b"\x1b[3J");
    assert_eq!(s.history_range(), hr(4, 4));
    assert_eq!(s.history_since(0), (4, vec![]));
    assert_eq!(s.clears(), 1);
    // It erases scrollback only: the screen is untouched.
    assert_eq!(srows(&s), strs(&["e", "f"]));
    s.feed(b"\r\ng\r\n");
    assert_eq!(kept(&s), (4, strs(&["e", "f"])));
    assert_eq!(s.history_range(), hr(4, 6));
}

// @spec DASH-ATT-018
#[test]
fn att_018_csi_3j_on_the_alternate_screen_drops_them_too() {
    for mode in ["47", "1047", "1049"] {
        let mut s = model(10, 2, b"a\r\nb\r\nc\r\n");
        assert_eq!(kept(&s), (0, strs(&["a", "b"])), "mode {mode}");
        s.feed(format!("\x1b[?{mode}h\x1b[3J\x1b[?{mode}l").as_bytes());
        assert_eq!(s.history_range(), hr(2, 2), "mode {mode}");
        assert_eq!(s.history_since(0), (2, vec![]), "mode {mode}");
        assert_eq!(s.clears(), 1, "mode {mode}");
        s.feed(b"x\r\n");
        assert_eq!(kept(&s), (2, strs(&["c"])), "mode {mode}");
    }
}

// @spec DASH-ATT-018
#[test]
fn att_018_csi_3j_with_a_leading_zero_is_still_3j() {
    let mut s = model(10, 2, b"a\r\nb\r\n");
    s.feed(b"\x1b[03J");
    assert_eq!(s.history_range(), hr(1, 1));
    assert_eq!(s.clears(), 1);
}

// @spec DASH-ATT-018
#[test]
fn att_018_other_erases_drop_nothing() {
    let mut s = model(10, 2, b"a\r\nb\r\nc\r\nd\r\ne\r\nf");
    s.take_history();
    s.feed(b"\x1b[J\x1b[0J\x1b[1J\x1b[2J\x1b[K\x1b[1K\x1b[2K\x1b[3K\x1b[4J\x1b[X\x1b[2;3J");
    assert_eq!(kept(&s), (0, strs(&["a", "b", "c", "d"])));
    assert_eq!(s.history_range(), hr(0, 4));
    assert_eq!(s.clears(), 0);
    assert_eq!(s.take_history(), vec![]);
    // CSI 2 J clears the screen without pushing it into history.
    assert_eq!(srows(&s), strs(&["", ""]));
}

// @spec DASH-ATT-018
#[test]
fn att_018_a_full_reset_drops_nothing_and_numbering_continues() {
    let mut s = model(10, 2, b"a\r\nb\r\nc\r\nd\r\ne\r\nf");
    s.take_history();
    s.feed(b"\x1bc");
    assert_eq!(kept(&s), (0, strs(&["a", "b", "c", "d"])));
    assert_eq!(s.clears(), 0);
    assert_eq!(s.take_history(), vec![]);
    assert_eq!(srows(&s), strs(&["", ""]));
    s.feed(b"x\r\ny\r\n");
    assert_eq!(kept(&s), (0, strs(&["a", "b", "c", "d", "x"])));
    assert_eq!(flat(&s.take_history()), line_evs(4, &["x"]));
}

// @spec DASH-ATT-018, DASH-ATT-020
#[test]
fn att_018_numbering_is_monotonic_across_caps_and_clears() {
    let mut s = Screen::new(20, 2);
    let mut evs = vec![];
    // 1 200 lines in feeds of 100, taken after each.
    for chunk in 0..12 {
        s.feed(&numbered(100, |i| format!("L{}", chunk * 100 + i)));
        evs.extend(flat(&s.take_history()));
    }
    assert_eq!(s.history_range(), hr(199, 1199));
    s.feed(b"\x1b[3J");
    evs.extend(flat(&s.take_history()));
    s.feed(&numbered(50, |i| format!("M{i}")));
    evs.extend(flat(&s.take_history()));
    s.feed(b"\x1b[3J");
    s.feed(b"\x1b[3J");
    s.feed(&numbered(10, |i| format!("N{i}")));
    evs.extend(flat(&s.take_history()));
    let mut want = vec![];
    for n in 0..1199u64 {
        want.push(Ev::Line(n, format!("L{n}")));
    }
    want.push(Ev::Cleared);
    want.push(Ev::Line(1199, "L1199".into()));
    for i in 0..49u64 {
        want.push(Ev::Line(1200 + i, format!("M{i}")));
    }
    // Two 3Js with no line between them are one event.
    want.push(Ev::Cleared);
    want.push(Ev::Line(1249, "M49".into()));
    for i in 0..9u64 {
        want.push(Ev::Line(1250 + i, format!("N{i}")));
    }
    assert_eq!(evs, want);
    assert_eq!(s.history_range(), hr(1249, 1259));
    let mut tail = vec!["M49".to_string()];
    tail.extend((0..9).map(|i| format!("N{i}")));
    assert_eq!(kept(&s), (1249, tail));
    assert_eq!(s.clears(), 3);
}

// @spec DASH-ATT-018, DASH-ATT-020
#[test]
fn att_018_clears_counts_every_3j_on_either_screen() {
    let mut s = Screen::new(10, 3);
    s.feed(b"\x1b[3J");
    assert_eq!(s.clears(), 1);
    s.feed(b"\x1b[3J\x1b[3J");
    assert_eq!(s.clears(), 3);
    s.feed(b"\x1b[?1049h\x1b[3J\x1b[?1049l");
    assert_eq!(s.clears(), 4);
    // Split across feeds, it is one.
    s.feed(b"\x1b[");
    s.feed(b"3");
    assert_eq!(s.clears(), 4);
    s.feed(b"J");
    assert_eq!(s.clears(), 5);
    // Other erases and a reset don't count.
    s.feed(b"\x1b[2J\x1b[J\x1bc\x1b[3K");
    assert_eq!(s.clears(), 5);
    // Draining events doesn't reset it.
    s.take_history();
    assert_eq!(s.clears(), 5);
}

// ---------------------------------------------------------------------------------------------
// take_history (DASH-ATT-020's stream order)

// @spec DASH-ATT-020
#[test]
fn att_020_take_history_reports_lines_and_clears_in_stream_order() {
    let mut s = model(10, 2, b"a\r\nb\r\n\x1b[3Jc\r\n");
    assert_eq!(
        s.take_history(),
        vec![
            History::Lines {
                from: 0,
                lines: vec![b"a".to_vec()]
            },
            History::Cleared,
            History::Lines {
                from: 1,
                lines: vec![b"b".to_vec()]
            },
        ]
    );
    assert_eq!(s.history_since(0), (1, vec![b"b".to_vec()]));
    assert_eq!(s.history_range(), hr(1, 2));
    assert_eq!(s.clears(), 1);
    assert_eq!(s.take_history(), vec![]);
}

// @spec DASH-ATT-020
#[test]
fn att_020_take_history_batches_consecutive_lines_across_feeds_then_empties() {
    let mut s = Screen::new(10, 2);
    s.feed(b"a\r\nb\r\n");
    s.feed(b"c\r\n");
    assert_eq!(
        s.take_history(),
        vec![History::Lines {
            from: 0,
            lines: vec![b"a".to_vec(), b"b".to_vec()]
        }]
    );
    assert_eq!(s.take_history(), vec![]);
    s.feed(b"d\r\n");
    assert_eq!(
        s.take_history(),
        vec![History::Lines {
            from: 2,
            lines: vec![b"c".to_vec()]
        }]
    );
}

// @spec DASH-ATT-020
#[test]
fn att_020_consecutive_3js_are_one_cleared_event() {
    let mut s = Screen::new(10, 2);
    s.feed(b"\x1b[3J");
    assert_eq!(s.take_history(), vec![History::Cleared]);
    assert_eq!(s.history_range(), hr(0, 0));
    // More with no line kept since the last one erase the same (empty) history: no event,
    // whether or not the last one's event was taken (the stream decides, not the takes).
    s.feed(b"\x1b[3J\x1b[3J");
    assert_eq!(s.take_history(), vec![]);
    // Split across feeds and with other output between that keeps no line: still none.
    s.feed(b"\x1b[3J");
    s.feed(b"x\x1b[2J\x1b[Hy\x1b[3J\x1b[?3J\x1b[3J");
    assert_eq!(s.take_history(), vec![]);
    assert_eq!(s.clears(), 6);
    // A kept line between two separates them.
    s.feed(b"\x1b[3J\r\n\r\n\x1b[3J");
    assert_eq!(
        flat(&s.take_history()),
        vec![Ev::Line(0, "y".into()), Ev::Cleared]
    );
    // After a kept line, two (split, with output between that keeps no line) are one.
    s.feed(b"\r\n\x1b[3J");
    s.feed(b"x\x1b[3");
    s.feed(b"J");
    assert_eq!(
        flat(&s.take_history()),
        vec![Ev::Line(1, "".into()), Ev::Cleared]
    );
    // On the alternate screen too.
    s.feed(b"\r\n\x1b[?1049h\x1b[3J\x1b[3J\x1b[?1049l");
    assert_eq!(
        flat(&s.take_history()),
        vec![Ev::Line(2, "".into()), Ev::Cleared]
    );
    assert_eq!(s.clears(), 12);
}

// @spec DASH-ATT-020
#[test]
fn att_020_take_history_does_not_change_the_kept_history() {
    let mut s = model(10, 2, &numbered(30, |i| format!("L{i}")));
    let before = s.history_since(0);
    assert_eq!(
        before,
        (0, ls(0..29).into_iter().map(String::into_bytes).collect())
    );
    s.take_history();
    assert_eq!(s.history_since(0), before);
    assert_eq!(s.history_range(), hr(0, 29));
}

// @spec DASH-ATT-020, DASH-ATT-017
#[test]
fn att_020_a_resize_reports_its_lines_in_order_with_the_output() {
    let mut s = model(10, 5, b"a\r\nb\r\nc\r\nd\r\ne");
    s.resize(10, 3);
    s.feed(b"\x1b[3J\r\n");
    assert_eq!(
        flat(&s.take_history()),
        vec![
            Ev::Line(0, "a".into()),
            Ev::Line(1, "b".into()),
            Ev::Cleared,
            Ev::Line(2, "c".into())
        ]
    );
}

/// The model's whole history state: events, kept lines, range, clears.
type HistState = (Vec<Ev>, (u64, Vec<Vec<u8>>), HistRange, u64);

/// The model's whole history state, for comparing two models.
fn history_state(s: &mut Screen) -> HistState {
    (
        flat(&s.take_history()),
        s.history_since(0),
        s.history_range(),
        s.clears(),
    )
}

const SPLIT_STREAM: &[u8] =
    b"\x1b[1;31mred\x1b[0m\r\nb\xe6\x97\xa5\r\n\x1b[3Jc\r\n\x1b[2Sd\x1b[1;2r\x1b[2;1H\ne\r\n";

// @spec DASH-ATT-017, DASH-ATT-020
#[test]
fn att_020_a_hand_written_stream_gives_exact_history() {
    let mut s = model(10, 3, SPLIT_STREAM);
    let (evs, (first, lines), range, clears) = history_state(&mut s);
    let texts: Vec<Ev> = evs
        .iter()
        .map(|e| match e {
            Ev::Line(n, t) => Ev::Line(*n, plain(t.as_bytes())),
            Ev::Cleared => Ev::Cleared,
        })
        .collect();
    assert_eq!(
        texts,
        vec![
            Ev::Cleared,
            Ev::Line(0, "red".into()),
            Ev::Line(1, "b日".into()),
            Ev::Line(2, "c".into()),
            Ev::Line(3, "".into()),
            Ev::Line(4, "".into()),
        ]
    );
    assert_eq!(first, 0);
    assert_eq!(lines.len(), 5);
    let d = drawn(&lines[0], 10);
    assert!(d[..3].iter().all(|c| c.1 == vt100::Color::Idx(1) && c.3));
    assert_eq!(lines[1], "b日".as_bytes().to_vec());
    assert_eq!(range, hr(0, 5));
    assert_eq!(clears, 1);
}

// @spec DASH-ATT-017, DASH-ATT-020, DASH-ATT-006
#[test]
fn att_020_a_stream_split_anywhere_gives_the_same_history_as_whole() {
    let mut whole = model(10, 3, SPLIT_STREAM);
    let want = history_state(&mut whole);
    assert!(want.0.len() >= 5, "the stream makes history: {:?}", want.0);
    // Byte by byte.
    let mut s = Screen::new(10, 3);
    for b in SPLIT_STREAM {
        s.feed(&[*b]);
    }
    assert_eq!(history_state(&mut s), want, "byte by byte");
    // Every two-way split.
    for cut in 0..=SPLIT_STREAM.len() {
        let mut s = Screen::new(10, 3);
        s.feed(&SPLIT_STREAM[..cut]);
        s.feed(&SPLIT_STREAM[cut..]);
        assert_eq!(history_state(&mut s), want, "cut at {cut}");
    }
    // Taking events between the parts changes nothing but where they are reported.
    for cut in 0..=SPLIT_STREAM.len() {
        let mut s = Screen::new(10, 3);
        s.feed(&SPLIT_STREAM[..cut]);
        let mut evs = flat(&s.take_history());
        s.feed(&SPLIT_STREAM[cut..]);
        let (rest, since, range, clears) = history_state(&mut s);
        evs.extend(rest);
        assert_eq!((evs, since, range, clears), want, "taken at {cut}");
    }
}

// @spec DASH-ATT-017, DASH-ATT-020, DASH-ATT-006
#[test]
fn att_020_property_random_streams_split_randomly_give_the_same_history() {
    const PIECES: &[&[u8]] = &[
        b"word ",
        b"\r\n",
        b"\n",
        b"\x1b[3J",
        b"\x1b[2S",
        b"\x1b[S",
        b"\x1bD",
        b"\x1bE",
        b"\x1b[1;31m",
        b"\x1b[38;2;10;200;30m",
        b"\x1b[0m",
        b"\x1b[1;3r",
        b"\x1b[2;4r",
        b"\x1b[r",
        b"\x1b[?1049h",
        b"\x1b[?1049l",
        b"\x1b[?47h",
        b"\x1b[?47l",
        b"\x1b[2L",
        b"\x1b[M",
        b"\x1bc",
        b"\x1b[2J",
        "日本".as_bytes(),
        "e\u{301}".as_bytes(),
        b"\x1b]0;t\x07",
        b"\x1b[H",
        b"\x1b[9;1H",
    ];
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let mut lines_seen = 0;
    for case in 0..150 {
        let cols = 2 + (rng.next() % 30) as u16;
        let rows = 1 + (rng.next() % 8) as u16;
        let mut bytes = vec![];
        while bytes.len() < 1500 {
            bytes.extend_from_slice(rng.pick(PIECES));
        }
        let mut whole = model(cols, rows, &bytes);
        let want = history_state(&mut whole);
        // Every line the stream kept, erased later or not (a 3J piece every few lines leaves
        // few kept at the end).
        lines_seen += want.0.iter().filter(|e| matches!(e, Ev::Line(..))).count();
        let mut s = Screen::new(cols, rows);
        let mut evs = vec![];
        let mut i = 0;
        while i < bytes.len() {
            let n = 1 + (rng.next() % 7) as usize;
            let j = (i + n).min(bytes.len());
            s.feed(&bytes[i..j]);
            if rng.next().is_multiple_of(3) {
                evs.extend(flat(&s.take_history()));
            }
            i = j;
        }
        let (rest, since, range, clears) = history_state(&mut s);
        evs.extend(rest);
        assert_eq!(
            (evs, since, range, clears),
            want,
            "case {case} {cols}x{rows}"
        );
    }
    assert!(lines_seen > 500, "the streams made history: {lines_seen}");
}

// ---------------------------------------------------------------------------------------------
// history_since boundaries (DASH-ATT-019's model side)

// @spec DASH-ATT-019
#[test]
fn att_019_history_since_boundaries() {
    let s = model(20, 2, &numbered(1500, |i| format!("L{i}")));
    assert_eq!(s.history_range(), hr(499, 1499));
    let b = |r: std::ops::Range<usize>| -> Vec<Vec<u8>> {
        ls(r).into_iter().map(String::into_bytes).collect()
    };
    for (from, want) in [
        (0u64, (499u64, b(499..1499))),
        (498, (499, b(499..1499))),
        (499, (499, b(499..1499))),
        (500, (500, b(500..1499))),
        (1000, (1000, b(1000..1499))),
        (1498, (1498, b(1498..1499))),
        (1499, (1499, vec![])),
        // Past `next`: a counter from another session or before a restart: from oldest.
        (1500, (499, b(499..1499))),
        (u64::MAX, (499, b(499..1499))),
    ] {
        assert_eq!(s.history_since(from), want, "from {from}");
    }
}

// @spec DASH-ATT-019
#[test]
fn att_019_history_since_on_an_empty_or_erased_history() {
    let s = Screen::new(10, 2);
    assert_eq!(s.history_since(0), (0, vec![]));
    assert_eq!(s.history_since(5), (0, vec![]));
    // Six line feeds on two rows: five lines scrolled off, then erased.
    let s = model(10, 2, b"a\r\nb\r\nc\r\nd\r\ne\r\nf\r\n\x1b[3J");
    assert_eq!(s.history_range(), hr(5, 5));
    for from in [0, 3, 4, 5] {
        assert_eq!(s.history_since(from), (5, vec![]), "from {from}");
    }
    assert_eq!(s.history_since(6), (5, vec![]));
}

// ---------------------------------------------------------------------------------------------
// History doesn't change the screen

// @spec DASH-ATT-001, DASH-ATT-017
#[test]
fn att_017_repaint_and_rows_are_unaffected_by_history() {
    let mut bytes = numbered(50, |i| format!("\x1b[3{}mrow{i}\x1b[0m", i % 8));
    bytes.extend(b"tail");
    assert_repaints(20, 3, &bytes);
    let mut s = model(20, 3, &bytes);
    assert_eq!(srows(&s), strs(&["row48", "row49", "tail"]));
    // The repaint holds no history: a terminal with scrollback shown it keeps none.
    let mut p = vt100::Parser::new(nz(3), nz(20), 10_000);
    p.process(&s.repaint());
    assert_eq!(p.screen().scrollback_len(), 0);
    let before = s.repaint();
    s.take_history();
    s.feed(b"\x1b[3J");
    s.take_history();
    assert_eq!(
        s.repaint(),
        before,
        "erasing or taking history leaves the repaint"
    );
    assert_eq!(srows(&s), strs(&["row48", "row49", "tail"]));
}

// ---------------------------------------------------------------------------------------------
// Performance and memory

/// 10 MB of scrolling output (as `take_history` is drained after each 4 KiB read, as the
/// supervisor does) stays within the caps and takes under 3 s in a release build. Ignored by
/// default (debug builds are many times slower): `cargo test --release -p sandbox-core --test
/// dash_screen -- --ignored att_018_perf`.
// @spec DASH-ATT-018
#[test]
#[ignore]
fn att_018_perf_10_mb_of_scrolling_output_stays_within_the_caps() {
    for (cols, rows, label) in [(120u16, 40u16, "attributed"), (500, 50, "wide")] {
        let mut out = Vec::with_capacity(11 << 20);
        let mut n = 0usize;
        while out.len() < 10_000_000 {
            if label == "wide" {
                out.extend(format!("{:06}{}\r\n", n, "𝐀".repeat(494)).as_bytes());
            } else {
                out.extend(
                    format!(
                        "\x1b[38;5;{}m{:06}\x1b[1m {} \x1b[0m{}\r\n",
                        n % 256,
                        n,
                        "x".repeat(40),
                        "y".repeat(50)
                    )
                    .as_bytes(),
                );
            }
            n += 1;
        }
        let mut s = Screen::new(cols, rows);
        let t = std::time::Instant::now();
        let mut taken = 0u64;
        for chunk in out.chunks(4096) {
            s.feed(chunk);
            for e in s.take_history() {
                if let History::Lines { lines, .. } = e {
                    taken += lines.len() as u64;
                }
            }
        }
        let took = t.elapsed();
        let scrolled = (n - (rows as usize - 1)) as u64;
        let r = s.history_range();
        assert_eq!(r.next, scrolled, "{label}");
        assert_eq!(taken, scrolled, "{label}: every line was reported once");
        let (first, l) = s.history_since(0);
        assert_eq!(first, r.oldest);
        assert!(l.len() <= HISTORY_LINES, "{label}: {} lines", l.len());
        assert_eq!(l.len() as u64, r.next - r.oldest, "{label}");
        assert!(
            l.iter().map(Vec::len).sum::<usize>() <= HISTORY_BYTES,
            "{label}"
        );
        assert!(l.iter().all(|x| x.len() <= LINE_CAP), "{label}");
        eprintln!(
            "{label}: {} bytes, {scrolled} lines scrolled, {took:?}",
            out.len()
        );
        assert!(
            took < std::time::Duration::from_secs(3),
            "{label}: {took:?}"
        );
    }
}

/// The heap a 500 × 200 model with a full history holds (DASH-PERF-011's model part): under
/// 8 MiB on the main screen, under 12 MiB with the alternate screen in use, within the HLD's
/// 15 MB idle RSS with the rest of the supervisor.
// @spec DASH-PERF-011, DASH-ATT-018
#[test]
fn perf_011_a_full_model_and_full_history_fit_the_idle_budget() {
    let base = heap::live();
    let mut s = Screen::new(500, 200);
    // 1 200 lines of 996 bytes: the history is 1 000 lines, about 1 MB.
    let line = |n: usize| format!("{n:04}{}", "é".repeat(496));
    for chunk in 0..12 {
        s.feed(&numbered(100, |i| line(chunk * 100 + i)));
        s.take_history();
    }
    // Then a full attributed screen.
    for r in 0..200 {
        s.feed(format!("\x1b[{};1H\x1b[38;2;1;2;{}m{}", r + 1, r, "z".repeat(500)).as_bytes());
    }
    s.take_history();
    let r = s.history_range();
    assert_eq!(r.next - r.oldest, 1000, "{r:?}");
    let (_, l) = s.history_since(0);
    let bytes: usize = l.iter().map(Vec::len).sum();
    assert!(bytes >= 990_000, "a full history: {bytes}");
    drop(l);
    let main = heap::live() - base;
    eprintln!("500x200 model + full history: {main} bytes on the heap");
    assert!(main < 8 << 20, "{main}");
    // In the alternate screen (vim): its grid and the main screen beneath, too.
    s.feed(b"\x1b[?1049h");
    for r in 0..200 {
        s.feed(format!("\x1b[{};1H\x1b[48;5;{}m{}", r + 1, r, "v".repeat(500)).as_bytes());
    }
    s.take_history();
    let alt = heap::live() - base;
    eprintln!("... in the alternate screen: {alt} bytes on the heap");
    assert!(alt < 12 << 20, "{alt}");
    drop(s);
}

// ---------------------------------------------------------------------------------------------
// Gap review additions: CSI 3J's exact form, CSI M, a top-anchored region with the cursor below
// it, bidi and zero-width text, last_clear, and events that are never taken.

// @spec DASH-ATT-018
#[test]
fn att_018_csi_private_3j_drops_nothing() {
    let mut s = model(10, 2, b"a\r\nb\r\nc\r\nd\r\n");
    assert_eq!(kept(&s), (0, strs(&["a", "b", "c"])));
    s.take_history();
    // DEC private `CSI ? 3 J` (selective erase) is not CSI 3 J.
    s.feed(b"\x1b[?3J");
    assert_eq!(s.history_range(), hr(0, 3));
    assert_eq!(kept(&s), (0, strs(&["a", "b", "c"])));
    assert_eq!(s.clears(), 0);
    assert_eq!(s.take_history(), vec![]);
    assert_eq!(s.last_clear(), None);
    // `CSI 3 ; 1 J` is not a plain 3: nothing dropped.
    s.feed(b"\x1b[3;1J");
    assert_eq!(s.history_range(), hr(0, 3));
    assert_eq!(s.clears(), 0);
    assert_eq!(s.take_history(), vec![]);
    assert_eq!(s.last_clear(), None);
    // `CSI 0003 J` is 3 with leading zeros: it clears.
    s.feed(b"\x1b[0003J");
    assert_eq!(s.history_range(), hr(3, 3));
    assert_eq!(s.history_since(0), (3, vec![]));
    assert_eq!(s.clears(), 1);
    assert_eq!(s.take_history(), vec![History::Cleared]);
    assert_eq!(s.last_clear(), Some(3));
}

// @spec DASH-ATT-017
#[test]
fn att_017_csi_m_at_the_first_row_keeps_none() {
    // Delete-line at the first row moves rows up and off, but by CSI M: not kept.
    let s = model(10, 3, b"a\r\nb\r\nc\x1b[H\x1b[2M");
    assert_eq!(srows(&s), strs(&["c", "", ""]));
    assert_eq!(kept(&s), (0, vec![]));
    assert_eq!(s.history_range(), hr(0, 0));
    let s = model(10, 3, b"a\r\nb\r\nc\x1b[H\x1b[9M");
    assert_eq!(srows(&s), strs(&["", "", ""]));
    assert_eq!(kept(&s), (0, vec![]));
    assert_eq!(s.history_range(), hr(0, 0));
}

// @spec DASH-ATT-017
#[test]
fn att_017_lf_at_the_bottom_row_below_a_top_anchored_region_keeps_none() {
    // Region rows 1-3 of 5; the cursor on row 5 (outside the region, at the screen's bottom).
    // xterm: LF there doesn't scroll anything; the screen is unchanged, nothing is kept.
    let mut s = model(10, 5, b"a\r\nb\r\nc\r\nd\r\ne\x1b[1;3r\x1b[5;1H\n");
    assert_eq!(srows(&s), strs(&["a", "b", "c", "d", "e"]));
    assert_eq!(kept(&s), (0, vec![]));
    assert_eq!(s.history_range(), hr(0, 0));
    assert_eq!(s.take_history(), vec![]);
    // Many of them, and IND / NEL there, too.
    s.feed(b"\n\n\n\x1bD\x1bE");
    assert_eq!(srows(&s), strs(&["a", "b", "c", "d", "e"]));
    assert_eq!(kept(&s), (0, vec![]));
    assert_eq!(s.take_history(), vec![]);
}

// @spec DASH-ATT-017
#[test]
fn att_017_bidi_and_zero_width_characters_are_kept_exactly() {
    let row = "a\u{202e}b\u{200b}c\u{2066}d";
    let mut out = row.as_bytes().to_vec();
    out.extend(b"\r\n\r\n");
    let mut s = model(10, 2, &out);
    let (first, l) = s.history_since(0);
    assert_eq!(first, 0);
    assert_eq!(
        l,
        vec![row.as_bytes().to_vec()],
        "the line is those characters exactly"
    );
    assert_eq!(flat(&s.take_history()), vec![Ev::Line(0, row.to_string())]);
}

// @spec DASH-ATT-019
#[test]
fn att_019_last_clear_records_next_at_the_last_3j() {
    let mut s = Screen::new(10, 2);
    assert_eq!(s.last_clear(), None);
    // 5 lines kept, then 3J: next was 5.
    s.feed(&numbered(6, |i| format!("L{i}")));
    assert_eq!(s.history_range(), hr(0, 5));
    assert_eq!(s.last_clear(), None);
    s.feed(b"\x1b[3J");
    assert_eq!(s.last_clear(), Some(5));
    // 3 more, then 3J: next was 8.
    s.feed(&numbered(3, |i| format!("M{i}")));
    assert_eq!(s.history_range(), hr(5, 8));
    assert_eq!(s.last_clear(), Some(5), "lines kept after it don't move it");
    s.feed(b"\x1b[3J");
    assert_eq!(s.last_clear(), Some(8));
    // A full reset, a private 3J, other erases and draining events don't change it.
    s.feed(b"\x1bc\x1b[?3J\x1b[2J\x1b[3;1J");
    s.take_history();
    assert_eq!(s.last_clear(), Some(8));
    // The reset homed the cursor: five lines feed four off the top.
    s.feed(&numbered(5, |i| format!("N{i}")));
    assert_eq!(s.history_range(), hr(8, 12));
    assert_eq!(s.last_clear(), Some(8));
    // On the alternate screen too.
    s.feed(b"\x1b[?1049h\x1b[3J\x1b[?1049l");
    assert_eq!(s.last_clear(), Some(12));
}

/// Output nobody takes events for (nothing attached) must not queue without bound: 30 MB of
/// line feeds and 200 000 CSI 3J with no `take_history` call between them leave the heap under
/// 8 MiB, and the events taken at the end are bounded: their lines at most HISTORY_LINES and
/// ≤ 2 MiB, no two Cleared events in a row, numbers strictly rising, and the newest ones (after
/// the last Cleared) exactly the kept history.
// @spec DASH-ATT-018, DASH-ATT-020, DASH-PERF-011
#[test]
fn att_020_events_never_taken_stay_bounded() {
    let base = heap::live();
    let mut s = Screen::new(10, 3);
    // 200 000 rounds of 150 LFs then 3J (30 000 000 LFs), then 150 LFs more; fed 100 rounds
    // per call.
    let mut round = Vec::new();
    round.extend(std::iter::repeat_n(b'\n', 150));
    round.extend(b"\x1b[3J");
    let chunk = round.repeat(100);
    for _ in 0..2000 {
        s.feed(&chunk);
    }
    s.feed(&[b'\n'; 150]);
    let live = heap::live() - base;
    eprintln!("after 30 MB untaken: {live} bytes on the heap");
    assert!(live < 8 << 20, "{live}");
    assert_eq!(s.clears(), 200_000);
    // The cursor was on row 1: the first 2 LFs only moved it.
    let next = 30_000_150 - 2;
    let r = s.history_range();
    assert_eq!(r, hr(next - 150, next));
    assert_eq!(s.last_clear(), Some(next - 150));
    let evs = s.take_history();
    let mut lines = 0usize;
    let mut bytes = 0usize;
    let mut prev_cleared = false;
    let mut last_no: Option<u64> = None;
    for e in &evs {
        match e {
            History::Cleared => {
                assert!(!prev_cleared, "two Cleared events in a row");
                prev_cleared = true;
            }
            History::Lines { from, lines: l } => {
                assert!(!l.is_empty());
                prev_cleared = false;
                if let Some(n) = last_no {
                    assert!(*from > n, "numbers rise: {from} after {n}");
                }
                last_no = Some(from + l.len() as u64 - 1);
                lines += l.len();
                bytes += l.iter().map(Vec::len).sum::<usize>();
            }
        }
    }
    assert!(lines <= HISTORY_LINES, "{lines} lines queued");
    assert!(bytes <= 2 << 20, "{bytes} bytes queued");
    assert!(evs.len() <= 2 * HISTORY_LINES + 1, "{} events", evs.len());
    assert_eq!(last_no, Some(next - 1), "the newest line is reported");
    // After the last Cleared: exactly the kept history.
    let at = evs.iter().rposition(|e| *e == History::Cleared).unwrap();
    let tail = flat(&evs[at + 1..]);
    let (first, kept_lines) = s.history_since(0);
    let want: Vec<Ev> = kept_lines
        .iter()
        .enumerate()
        .map(|(i, l)| Ev::Line(first + i as u64, text(l)))
        .collect();
    assert_eq!(tail, want);
    assert_eq!(want.len(), 150);
    drop(evs);
    assert_eq!(s.take_history(), vec![], "drained");
    let live = heap::live() - base;
    assert!(live < 8 << 20, "{live}");
}

// A relay's reads can cut a sequence anywhere (Linux's pty hands over 4095 bytes at a time):
// `complete` holds a sequence's or a character's first bytes back until the rest arrives, so
// what is relayed never ends mid-sequence and a split `CSI 3 J` is seen whole.
// @spec DASH-ATT-020
#[test]
fn att_020_complete_holds_a_split_sequence_until_its_rest_arrives() {
    let mut s = Screen::new(40, 10);
    assert_eq!(s.complete(b"ab\x1b["), b"ab".to_vec());
    assert_eq!(s.complete(b"3"), Vec::<u8>::new());
    assert_eq!(s.complete(b"Jcd"), b"\x1b[3Jcd".to_vec());
    // A UTF-8 character split in two.
    assert_eq!(s.complete(b"x\xc3"), b"x".to_vec());
    assert_eq!(s.complete(b"\xa9y"), b"\xc3\xa9y".to_vec());
    // Complete input passes through unchanged, and a lone escape is held.
    assert_eq!(s.complete(b"\x1b[1mz\x1b[m"), b"\x1b[1mz\x1b[m".to_vec());
    assert_eq!(s.complete(b"q\x1b"), b"q".to_vec());
    assert_eq!(s.complete(b"c"), b"\x1bc".to_vec());
}

// What `complete` holds back reaches the screen model once, after the bytes before it.
// @spec DASH-ATT-020
#[test]
fn att_020_complete_then_feed_keeps_the_stream_in_order() {
    let mut s = Screen::new(20, 3);
    let mut relayed = vec![];
    for piece in [&b"ab\x1b[1"[..], b"mcd\x1b[0", b"mef"] {
        let c = s.complete(piece);
        s.feed(&c);
        relayed.extend(c);
    }
    assert_eq!(relayed, b"ab\x1b[1mcd\x1b[0mef".to_vec());
    assert_eq!(s.rows()[0].trim_end(), "abcdef");
}
