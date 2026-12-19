//! CLI-SETUP: the first run (Claude sign-in, certificate trust) and `muzzle setup`.

use std::cell::RefCell;
use std::path::PathBuf;

use muzzle_cli::secret::{SecretEnv, SecretState, SecretStore};
use muzzle_cli::setup::{self, Facts, Plan, SetupIo};

const TOKEN: &str = "sk-ant-oat01-AbCdEf0123456789_-AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789abcdefgAA";

#[derive(Default)]
struct Store {
    items: RefCell<Vec<(String, Vec<u8>)>>,
    /// Stored by another build: present but unreadable.
    locked: Vec<String>,
}

impl SecretStore for Store {
    fn available(&self) -> Result<(), String> {
        Ok(())
    }
    fn set(&self, name: &str, value: &[u8]) -> Result<(), String> {
        let mut i = self.items.borrow_mut();
        i.retain(|(n, _)| n != name);
        i.push((name.into(), value.into()));
        Ok(())
    }
    fn rm(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn probe(&self, name: &str) -> SecretState {
        if self.locked.iter().any(|n| n == name) {
            SecretState::Unreadable
        } else if self.items.borrow().iter().any(|(n, _)| n == name) {
            SecretState::Readable
        } else {
            SecretState::Missing
        }
    }
}

/// Scripted answers and a fake `claude setup-token`.
#[derive(Default)]
struct Io {
    answers: Vec<bool>,
    setup_token_output: Vec<u8>,
    pasted: Vec<u8>,
    ca_result: Option<Result<String, String>>,
    asked: Vec<String>,
    said: String,
    ran_setup_token: usize,
    pasted_asked: usize,
    installed_ca: usize,
}

impl SetupIo for Io {
    fn ask(&mut self, question: &str) -> bool {
        self.asked.push(question.to_string());
        if self.answers.is_empty() {
            true
        } else {
            self.answers.remove(0)
        }
    }
    fn say(&mut self, text: &str) {
        self.said.push_str(text);
    }
    fn setup_token(&mut self) -> std::io::Result<Vec<u8>> {
        self.ran_setup_token += 1;
        Ok(self.setup_token_output.clone())
    }
    fn paste(&mut self, _prompt: &str) -> std::io::Result<Vec<u8>> {
        self.pasted_asked += 1;
        Ok(self.pasted.clone())
    }
    fn install_ca(&mut self) -> Result<String, String> {
        self.installed_ca += 1;
        self.ca_result
            .clone()
            .unwrap_or(Ok("muzzle: installed the muzzle CA".into()))
    }
}

struct Box_ {
    _d: tempfile::TempDir,
    config: PathBuf,
    state: PathBuf,
}

fn dirs() -> Box_ {
    let d = tempfile::tempdir().unwrap();
    let config = d.path().join("config");
    let state = d.path().join("state");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    Box_ {
        config,
        state,
        _d: d,
    }
}

fn senv<'a>(b: &Box_, store: &'a Store) -> SecretEnv<'a> {
    SecretEnv {
        config_dir: b.config.clone(),
        state_dir: b.state.clone(),
        store,
    }
}

// @spec CLI-SETUP-002
#[test]
fn setup_002_token_extraction() {
    // Escape sequences around and inside the line, as a TUI prints it.
    let tui = format!(
        "\x1b[2J\x1b[1;32m✓ Long-lived token created\x1b[0m\r\n\r\n  \x1b[1m{TOKEN}\x1b[0m\r\n\r\nStore it securely.\r\n"
    );
    assert_eq!(setup::extract_token(tui.as_bytes()).as_deref(), Some(TOKEN));
    // The same token printed twice is one token.
    let twice = format!("{TOKEN}\n...\n{TOKEN}\n");
    assert_eq!(
        setup::extract_token(twice.as_bytes()).as_deref(),
        Some(TOKEN)
    );
    // None, or two different ones: no guess.
    assert_eq!(setup::extract_token(b"Login cancelled"), None);
    let other = TOKEN.replace("AbCdEf", "ZyXwVu");
    assert_eq!(
        setup::extract_token(format!("{TOKEN}\n{other}\n").as_bytes()),
        None
    );
    // A prefix alone, or a cut-off token, isn't a token.
    assert_eq!(setup::extract_token(b"sk-ant-oat01-\n"), None);
    assert_eq!(setup::extract_token(b"sk-ant-oat01-abc\n"), None);
}

// @spec CLI-SETUP-002
#[test]
fn setup_002_capture_runs_on_a_wide_pty() {
    // A fake `claude setup-token` that reports its terminal width and prints a token.
    let d = tempfile::tempdir().unwrap();
    let fake = d.path().join("claude");
    std::fs::write(
        &fake,
        format!("#!/bin/sh\n[ \"$1\" = setup-token ] || exit 9\nprintf 'cols=%s tty=%s\\n' \"$(stty size </dev/tty | cut -d' ' -f2)\" \"$(test -t 0 && echo yes)\"\nprintf '\\033[1m{TOKEN}\\033[0m\\n'\n"),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = setup::capture_on_pty(&[fake.as_os_str(), "setup-token".as_ref()], 1000).unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("cols=1000 tty=yes"), "{text}");
    assert_eq!(setup::extract_token(&out).as_deref(), Some(TOKEN));
}

// @spec CLI-SETUP-002
#[test]
fn setup_002_signin_stores_the_token() {
    let b = dirs();
    let store = Store::default();
    let mut io = Io {
        setup_token_output: format!("\x1b[1m{TOKEN}\x1b[0m\n").into_bytes(),
        ..Io::default()
    };
    assert!(setup::claude_signin(&mut io, &senv(&b, &store)));
    assert_eq!(io.ran_setup_token, 1);
    assert_eq!(io.pasted_asked, 0, "captured, not pasted");
    assert_eq!(
        *store.items.borrow(),
        [("claude-oauth".to_string(), TOKEN.as_bytes().to_vec())]
    );
    let cfg = std::fs::read_to_string(b.config.join("config.toml")).unwrap();
    assert!(cfg.contains("os-store:muzzle/claude-oauth"), "{cfg}");

    // Nothing captured: ask to paste.
    let store = Store::default();
    let mut io = Io {
        setup_token_output: b"something else\n".to_vec(),
        pasted: format!("{TOKEN}\n").into_bytes(),
        ..Io::default()
    };
    assert!(setup::claude_signin(&mut io, &senv(&b, &store)));
    assert_eq!(io.pasted_asked, 1);
    assert_eq!(store.items.borrow()[0].1, TOKEN.as_bytes());

    // Nothing pasted either: nothing stored, and it says so.
    let store = Store::default();
    let mut io = Io {
        setup_token_output: b"cancelled\n".to_vec(),
        ..Io::default()
    };
    assert!(!setup::claude_signin(&mut io, &senv(&b, &store)));
    assert!(store.items.borrow().is_empty());
    assert!(io.said.contains("nothing was stored"), "{}", io.said);
}

fn facts() -> Facts {
    Facts {
        interactive: true,
        claude_hint: true,
        has_anthropic: false,
        anthropic_unreadable: false,
        claude_declined: false,
        store_ok: true,
        macos: true,
        gh_or_go: true,
        ca_installed: false,
        ca_declined: false,
    }
}

// @spec CLI-SETUP-001, CLI-SETUP-003, CLI-SETUP-004
#[test]
fn setup_001_003_004_plan() {
    assert_eq!(
        setup::plan(&facts()),
        Plan {
            ask_claude: true,
            claude_question: setup::CLAUDE_QUESTION,
            ask_ca: true,
            notice_claude: false
        }
    );
    // Signed in already, or not running claude: no Claude question.
    let f = Facts {
        has_anthropic: true,
        ..facts()
    };
    assert!(!setup::plan(&f).ask_claude);
    let f = Facts {
        claude_hint: false,
        ..facts()
    };
    assert!(!setup::plan(&f).ask_claude);
    // Declined once: not asked again, and no unattended notice.
    let f = Facts {
        claude_declined: true,
        ..facts()
    };
    assert!(!setup::plan(&f).ask_claude);
    let f = Facts {
        claude_declined: true,
        interactive: false,
        ..facts()
    };
    assert!(!setup::plan(&f).notice_claude);
    // No secret store (a headless Linux box): nothing to ask, nothing to announce.
    let f = Facts {
        store_ok: false,
        ..facts()
    };
    assert!(!setup::plan(&f).ask_claude);
    let f = Facts {
        store_ok: false,
        interactive: false,
        ..facts()
    };
    assert!(!setup::plan(&f).notice_claude);
    // The certificate: only on macOS, only with gh or go, only once.
    for f in [
        Facts {
            macos: false,
            ..facts()
        },
        Facts {
            gh_or_go: false,
            ..facts()
        },
        Facts {
            ca_installed: true,
            ..facts()
        },
        Facts {
            ca_declined: true,
            ..facts()
        },
    ] {
        assert!(!setup::plan(&f).ask_ca);
    }
    // Unattended: never ask; a notice when Claude would fail.
    let f = Facts {
        interactive: false,
        ..facts()
    };
    assert_eq!(
        setup::plan(&f),
        Plan {
            ask_claude: false,
            claude_question: setup::CLAUDE_QUESTION,
            ask_ca: false,
            notice_claude: true
        }
    );
    assert_eq!(
        setup::NOT_SIGNED_IN,
        "muzzle: Claude Code isn't signed in for muzzle: run muzzle setup once at a terminal\n"
    );
}

// @spec CLI-SETUP-001, CLI-SETUP-003
#[test]
fn setup_001_003_first_run_asks_and_remembers_a_ca_decline() {
    let b = dirs();
    let store = Store::default();
    let mut io = Io {
        answers: vec![true, false],
        setup_token_output: TOKEN.as_bytes().to_vec(),
        ..Io::default()
    };
    setup::first_run(&setup::plan(&facts()), &mut io, &senv(&b, &store));
    assert_eq!(
        io.asked,
        [
            "Claude Code isn't signed in for muzzle yet. Sign in now?",
            "Install muzzle's certificate so gh and go work through muzzle? macOS will ask for your password."
        ]
    );
    assert_eq!(store.items.borrow().len(), 1, "signed in");
    assert_eq!(io.installed_ca, 0, "declined");
    assert!(setup::ca_declined(&b.state), "the decline is remembered");

    // Declining Claude runs nothing.
    let store = Store::default();
    let mut io = Io {
        answers: vec![false],
        ..Io::default()
    };
    let p = Plan {
        ask_claude: true,
        claude_question: setup::CLAUDE_QUESTION,
        ask_ca: false,
        notice_claude: false,
    };
    setup::first_run(&p, &mut io, &senv(&b, &store));
    assert_eq!(io.ran_setup_token, 0);
    assert!(store.items.borrow().is_empty());
    assert!(
        setup::claude_declined(&b.state),
        "the decline is remembered"
    );
}

// @spec CLI-SETUP-005
#[test]
fn setup_005_command() {
    let b = dirs();
    let store = Store::default();
    // Everything needed, even after a recorded decline.
    let f = Facts {
        claude_hint: true,
        claude_declined: true,
        ca_declined: true,
        ..facts()
    };
    let mut io = Io {
        setup_token_output: TOKEN.as_bytes().to_vec(),
        ..Io::default()
    };
    let o = setup::setup_command(&f, &mut io, &senv(&b, &store));
    assert_eq!(o.code, 0, "{}", o.output);
    assert_eq!((io.ran_setup_token, io.installed_ca), (1, 1));

    // Nothing needed: says so.
    let f = Facts {
        has_anthropic: true,
        ca_installed: true,
        ..facts()
    };
    let mut io = Io::default();
    let o = setup::setup_command(&f, &mut io, &senv(&b, &store));
    assert_eq!(o.code, 0);
    assert!(o.output.contains("Claude Code: signed in"), "{}", o.output);
    assert!(o.output.contains("certificate: installed"), "{}", o.output);
    assert_eq!((io.ran_setup_token, io.installed_ca), (0, 0));

    // No secret store: says why and how Claude signs in instead.
    let f = Facts {
        store_ok: false,
        macos: false,
        ..facts()
    };
    let mut io = Io::default();
    let o = setup::setup_command(&f, &mut io, &senv(&b, &store));
    assert_eq!(o.code, 0);
    assert!(o.output.contains("/login"), "{}", o.output);
    assert_eq!(io.ran_setup_token, 0);
    // No terminal: exit 1.
    let f = Facts {
        interactive: false,
        ..facts()
    };
    let o = setup::setup_command(&f, &mut Io::default(), &senv(&b, &store));
    assert_eq!(o.code, 1);
    assert!(o.output.contains("terminal"), "{}", o.output);
}

// @spec CLI-SETUP-001
#[test]
fn setup_001_unreadable_sign_in_is_not_signed_in() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().to_path_buf();
    let loc = sandbox_core::policy::Locations::resolve(
        &home,
        &sandbox_core::policy::EnvSnapshot::from_pairs(std::iter::empty::<(String, String)>()),
    );
    std::fs::create_dir_all(&loc.config_dir).unwrap();
    std::fs::write(
        loc.config_dir.join("config.toml"),
        "version = 1\n\n[[credentials]]\nname = \"claude-oauth\"\nplaceholder_env = [\"CLAUDE_CODE_OAUTH_TOKEN\"]\ndestinations = [\"api.anthropic.com\"]\nsource = \"os-store:muzzle/claude-oauth\"\n",
    )
    .unwrap();
    let env = sandbox_core::policy::EnvSnapshot::from_pairs(std::iter::empty::<(String, String)>());
    let facts = |store: &Store| setup::gather(true, true, &loc, &env, &[], true, store);

    // Stored by an earlier build, unreadable now: ask again, saying why.
    let f = facts(&Store {
        locked: vec!["claude-oauth".into()],
        ..Store::default()
    });
    assert!(!f.has_anthropic && f.anthropic_unreadable, "{f:?}");
    let p = setup::plan(&f);
    assert!(p.ask_claude);
    assert_eq!(
        p.claude_question,
        "Claude Code's sign-in for muzzle can't be read by this muzzle build (reinstalled?). Sign in again now?"
    );

    // Readable: signed in, no question.
    let store = Store::default();
    store.set("claude-oauth", b"x").unwrap();
    let f = facts(&store);
    assert!(f.has_anthropic && !f.anthropic_unreadable);
    assert!(!setup::plan(&f).ask_claude);

    // Bound but never stored: not signed in, the usual question.
    let f = facts(&Store::default());
    assert!(!f.has_anthropic && !f.anthropic_unreadable);
    assert_eq!(setup::plan(&f).claude_question, setup::CLAUDE_QUESTION);
}

// @spec EGR-CMD-001
#[test]
fn cmd_001_trust_install_on_a_machine_that_never_ran_a_session() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    // Neither muzzle's state nor its cache exists yet, as right after installing.
    let state = d.path().join("home/.local/state/muzzle");
    let cache = d.path().join("home/.cache/muzzle");
    let ca = setup::write_ca(&state, &cache, "dev", "host").unwrap();
    assert_eq!(ca, cache.join("trust/muzzle-ca.pem"));
    assert!(
        std::fs::read_to_string(&ca)
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );
    let mode = std::fs::metadata(cache.join("trust"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
    // Again: the same CA, not a new one.
    let first = std::fs::read(&ca).unwrap();
    setup::write_ca(&state, &cache, "dev", "host").unwrap();
    assert_eq!(std::fs::read(&ca).unwrap(), first);
}
