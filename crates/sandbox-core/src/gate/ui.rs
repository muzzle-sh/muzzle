//! Prompt presentation: sanitizing, rendering, and key decoding (GATE-UI).

use std::net::IpAddr;

use crate::policy::LayerKind;

/// Escape control, bidi and zero-width characters as `\u{…}` and middle-truncate to `cap`
/// characters (GATE-UI-004).
// @spec GATE-UI-004
pub fn sanitize(s: &str, cap: usize) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    let units: Vec<String> = s
        .chars()
        .map(|c| {
            if hidden(c) {
                format!("\\u{{{:x}}}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect();
    let width = |u: &[String]| u.iter().map(|x| x.chars().count()).sum::<usize>();
    if width(&units) <= cap {
        return units.concat();
    }
    // Middle-truncate on whole units, so an escape is never cut.
    let budget = cap.saturating_sub(1);
    let (mut head, mut tail) = (0, units.len());
    let mut used = 0;
    let mut front = true;
    loop {
        let next = if front { head } else { tail - 1 };
        if head >= tail {
            break;
        }
        let w = units[next].chars().count();
        if used + w > budget {
            break;
        }
        used += w;
        if front {
            head += 1;
        } else {
            tail -= 1;
        }
        front = !front;
    }
    format!("{}…{}", units[..head].concat(), units[tail..].concat())
}

pub const HOST_CAP: usize = 253;
pub const PATH_CAP: usize = 120;
pub const REASON_CAP: usize = 160;
/// A detail line's cap (GATE-UI-004, GATE-CH-008).
pub const DETAIL_CAP: usize = 160;

/// `[builtin]`, `[preset]`, `[managed]`, `[user]` or `[project]` (GATE-UI-005).
// @spec GATE-UI-005
pub fn provenance_tag(layer: LayerKind) -> &'static str {
    match layer {
        LayerKind::Builtin => "[builtin]",
        LayerKind::Preset => "[preset]",
        LayerKind::Managed => "[managed]",
        LayerKind::User => "[user]",
        LayerKind::Project => "[project]",
    }
}

/// What a prompt shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptView {
    pub sigil: String,
    pub process: Option<(String, i32)>,
    pub host: String,
    pub port: u16,
    /// Network-access prompts: `None`. Action prompts: the action details.
    pub action: Option<ActionView>,
    pub private_addr: Option<IpAddr>,
    /// Network-access reason, e.g. "domain not in allowlist", with its layer.
    pub reason: Option<(LayerKind, String)>,
    pub timeout_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionView {
    pub class: super::Class,
    pub method: String,
    pub path: String,
    /// (rule id, layer, reason).
    pub rules: Vec<(String, LayerKind, String)>,
    /// Lines describing the request further, shown after the rules (GATE-CH-008).
    pub details: Vec<String>,
}

/// The box text, one string per line (GATE-UI-002/003).
// @spec GATE-UI-002, GATE-UI-003
pub fn render(view: &PromptView) -> Vec<String> {
    let mut body = body(view);
    if view.action.is_none() {
        body.push("[o] allow once   [s] allow for session   [a] always allow".into());
    } else {
        body.push("[o] allow once   [s] allow for session".into());
    }
    body.push(format!("[d] deny (default in {}s)", view.timeout_secs));
    frame(&view.sigil, &body)
}

/// The box after `a`: the choice line becomes the confirmation (GATE-CH-002).
// @spec GATE-UI-010
pub fn render_confirm(view: &PromptView) -> Vec<String> {
    let mut body = body(view);
    body.push(format!(
        "press Enter to always allow {}, any other key to go back",
        sanitize(&view.host, HOST_CAP)
    ));
    // The prompt's two choice lines become one; keep its height (GATE-UI-010).
    body.push(String::new());
    frame(&view.sigil, &body)
}

fn class_name(c: super::Class) -> &'static str {
    match c {
        super::Class::Read => "read",
        super::Class::Write => "write",
        super::Class::Destructive => "destructive",
    }
}

/// The text lines above the choices.
fn body(view: &PromptView) -> Vec<String> {
    let host = sanitize(&view.host, HOST_CAP);
    let who = match &view.process {
        Some((name, pid)) => format!("{} (pid {pid})", sanitize(name, 64)),
        None => "a process".to_string(),
    };
    let mut body: Vec<String> = Vec::new();
    match &view.action {
        None => body.push(format!("{who} wants to reach  {host}:{}", view.port)),
        Some(a) => {
            body.push(format!("{who} on {host}:{}:", view.port));
            body.push(format!(
                "{}: {} {host}{}",
                class_name(a.class),
                sanitize(&a.method, 16),
                sanitize(&a.path, PATH_CAP)
            ));
            body.push(format!(
                "rules: {}",
                a.rules
                    .iter()
                    .map(|(id, _, _)| sanitize(id, 64))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            for (id, layer, reason) in &a.rules {
                body.push(format!(
                    "  {}: {} {}",
                    sanitize(id, 64),
                    provenance_tag(*layer),
                    sanitize(reason, REASON_CAP)
                ));
            }
            // @spec GATE-CH-008, GATE-UI-004
            for d in &a.details {
                body.push(sanitize(d, DETAIL_CAP));
            }
        }
    }
    if let Some(ip) = view.private_addr {
        body.push(format!("private network address ({ip})"));
    }
    if let Some((layer, reason)) = &view.reason {
        body.push(format!(
            "reason: {} {}",
            provenance_tag(*layer),
            sanitize(reason, REASON_CAP)
        ));
    }
    body.push(String::new());
    body
}

/// A framed box titled with the session sigil.
pub fn frame(sigil: &str, body: &[String]) -> Vec<String> {
    let inner = body
        .iter()
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(0)
        .max(40)
        + 2;
    let title = format!("─ muzzle [{sigil}] ");
    let mut out = vec![format!(
        "┌{title}{}┐",
        "─".repeat(inner.saturating_sub(title.chars().count()))
    )];
    for l in body {
        out.push(format!(
            "│ {l}{} │",
            " ".repeat(inner - 2 - l.chars().count())
        ));
    }
    out.push(format!("└{}┘", "─".repeat(inner)));
    out
}

/// Bytes that draw `lines` at the bottom of the screen.
pub fn draw(lines: &[String]) -> Vec<u8> {
    let mut out =
        format!("\x1b[999;1H\x1b[{}A\r\x1b[J", lines.len().saturating_sub(1)).into_bytes();
    for (i, l) in lines.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b"\x1b[1B\r");
        }
        out.extend_from_slice(l.as_bytes());
    }
    out
}

/// Bytes that clear a box of `n` lines at the bottom and restore the cursor (GATE-UI-007).
pub fn clear(n: usize) -> Vec<u8> {
    format!("\x1b[999;1H\x1b[{}A\r\x1b[J\x1b8", n.saturating_sub(1)).into_bytes()
}

/// Bytes that make room for an `n`-line box below a line-mode agent's output (GATE-UI-009):
/// `n` indexes, which scroll the screen once the cursor reaches the bottom, then the cursor
/// back up `n` rows, column kept. Written before the preamble saves the cursor.
// @spec GATE-UI-009
pub fn make_room(n: usize) -> Vec<u8> {
    let mut out = b"\x1bD".repeat(n);
    out.extend_from_slice(format!("\x1b[{n}A").as_bytes());
    out
}

/// The mode preamble written before drawing (GATE-UI-001): save cursor, reset attributes,
/// disable mouse reporting and bracketed paste, show cursor.
pub fn preamble() -> Vec<u8> {
    b"\x1b7\x1b[0m\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?25h".to_vec()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    CtrlC,
    CtrlZ,
    CtrlD,
}

/// Decodes developer input into single keypresses, discarding whole escape sequences (CSI,
/// SS3, OSC, DCS) and bracketed-paste content (GATE-UI-006).
#[derive(Default)]
pub struct KeyDecoder {
    state: State,
    /// CSI parameter bytes, to spot the bracketed-paste opener.
    params: Vec<u8>,
    /// Bytes of the paste terminator matched so far.
    paste_end: usize,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Esc,
    Csi,
    Ss3,
    Str,
    StrEsc,
    Paste,
}

const PASTE_END: &[u8] = b"\x1b[201~";

impl KeyDecoder {
    // @spec GATE-UI-006
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Key> {
        let mut keys = Vec::new();
        for &b in bytes {
            self.state = match self.state {
                State::Ground => match b {
                    0x1b => State::Esc,
                    b'\r' | b'\n' => {
                        keys.push(Key::Enter);
                        State::Ground
                    }
                    0x03 => {
                        keys.push(Key::CtrlC);
                        State::Ground
                    }
                    0x1a => {
                        keys.push(Key::CtrlZ);
                        State::Ground
                    }
                    0x04 => {
                        keys.push(Key::CtrlD);
                        State::Ground
                    }
                    0x20..=0x7e => {
                        keys.push(Key::Char(b as char));
                        State::Ground
                    }
                    _ => State::Ground,
                },
                State::Esc => match b {
                    b'[' => {
                        self.params.clear();
                        State::Csi
                    }
                    b'O' => State::Ss3,
                    b']' | b'P' | b'X' | b'^' | b'_' => State::Str,
                    // Alt-modified keys and other two-byte sequences are discarded.
                    _ => State::Ground,
                },
                State::Csi => match b {
                    0x40..=0x7e => {
                        if b == b'~' && self.params == b"200" {
                            self.paste_end = 0;
                            State::Paste
                        } else {
                            State::Ground
                        }
                    }
                    _ => {
                        if self.params.len() < 32 {
                            self.params.push(b);
                        }
                        State::Csi
                    }
                },
                State::Ss3 => State::Ground,
                State::Str => match b {
                    0x07 => State::Ground,
                    0x1b => State::StrEsc,
                    _ => State::Str,
                },
                State::StrEsc => match b {
                    b'\\' => State::Ground,
                    0x1b => State::StrEsc,
                    _ => State::Str,
                },
                State::Paste => {
                    if b == PASTE_END[self.paste_end] {
                        self.paste_end += 1;
                    } else {
                        self.paste_end = usize::from(b == PASTE_END[0]);
                    }
                    if self.paste_end == PASTE_END.len() {
                        self.paste_end = 0;
                        State::Ground
                    } else {
                        State::Paste
                    }
                }
            };
        }
        // A lone Esc with nothing after it in the same read is the Esc key.
        if self.state == State::Esc {
            keys.push(Key::Esc);
            self.state = State::Ground;
        }
        keys
    }
}

/// The redraw nudge (GATE-UI-008): set the pty one column narrower, call `signal` (which sends
/// `SIGWINCH` to the agent's foreground process group), wait 50 ms, restore the size, signal
/// again.
// @spec GATE-UI-008
pub fn nudge(pty: std::os::fd::RawFd, signal: &dyn Fn()) -> std::io::Result<()> {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(pty, libc::TIOCGWINSZ, &mut ws) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut narrow = ws;
    narrow.ws_col = ws.ws_col.saturating_sub(1).max(1);
    if unsafe { libc::ioctl(pty, libc::TIOCSWINSZ, &narrow) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    signal();
    std::thread::sleep(std::time::Duration::from_millis(50));
    if unsafe { libc::ioctl(pty, libc::TIOCSWINSZ, &ws) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    signal();
    Ok(())
}
