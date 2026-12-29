//! Command dispatch: build each command's context from the real process and print its result.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sandbox_core::audit;
use sandbox_core::policy::{EnvSnapshot, Locations, Platform};

use crate::args::{self, Cmd, ExportFormat, PolicyCmd, SecretCmd, Shell, TrustCmd};
use crate::interactive::{self, Real};
use crate::{cmds, init, run, secret, version};

/// The home directory from the password database (not `$HOME`).
fn passwd_home() -> PathBuf {
    // SAFETY: getpwuid returns static storage or null; copied immediately.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if pw.is_null() || (*pw).pw_dir.is_null() {
            return PathBuf::from("/");
        }
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(
            std::ffi::CStr::from_ptr((*pw).pw_dir).to_bytes(),
        ))
    }
}

pub(crate) fn username() -> String {
    // SAFETY: as in passwd_home.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if pw.is_null() {
            return "user".into();
        }
        std::ffi::CStr::from_ptr((*pw).pw_name)
            .to_string_lossy()
            .into_owned()
    }
}

fn path_dirs(env: &EnvSnapshot) -> Vec<PathBuf> {
    env.get("PATH")
        .map(|p| std::env::split_paths(p).collect())
        .unwrap_or_default()
}

fn out(s: &str) {
    let mut o = std::io::stdout();
    let _ = o.write_all(s.as_bytes());
    let _ = o.flush();
}

fn err(s: &str) {
    let mut e = std::io::stderr();
    let _ = e.write_all(s.as_bytes());
    let _ = e.flush();
}

/// Print a command outcome: success text to stdout, failure text to stderr.
fn finish(code: i32, text: &str) -> i32 {
    if code == 0 {
        out(text)
    } else {
        err(text)
    }
    code
}

/// Reads answers from the terminal line by line.
struct TermPrompter;

fn read_line() -> Option<String> {
    let mut s = String::new();
    match std::io::stdin().read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s.trim().to_string()),
    }
}

impl init::Prompter for TermPrompter {
    fn choose(&mut self, question: &str, options: &[String]) -> Option<usize> {
        err(&format!("{question}\n"));
        for (i, o) in options.iter().enumerate() {
            err(&format!("  {}) {o}\n", i + 1));
        }
        err("> ");
        let n: usize = read_line()?.parse().ok()?;
        (1..=options.len()).contains(&n).then(|| n - 1)
    }
    fn confirm(&mut self, question: &str) -> bool {
        err(&format!("{question} [y/N] "));
        matches!(read_line().as_deref(), Some("y" | "Y" | "yes"))
    }
    fn show(&mut self, text: &str) {
        err(text);
    }
}

/// `secret set` input: the terminal with echo off, or stdin.
struct TermInput;

impl secret::SecretInput for TermInput {
    fn read_hidden(&mut self, prompt: &str) -> std::io::Result<Vec<u8>> {
        err(prompt);
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: plain termios calls on fd 0; restored below.
        let had = unsafe { libc::tcgetattr(0, &mut t) } == 0;
        if had {
            let mut quiet = t;
            quiet.c_lflag &= !libc::ECHO;
            unsafe { libc::tcsetattr(0, libc::TCSANOW, &quiet) };
        }
        let mut s = String::new();
        let r = std::io::stdin().read_line(&mut s);
        if had {
            unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) };
        }
        err("\n");
        r.map(|_| s.into_bytes())
    }
    fn read_stdin(&mut self) -> std::io::Result<Vec<u8>> {
        let mut v = Vec::new();
        std::io::stdin().read_to_end(&mut v)?;
        Ok(v)
    }
}

/// `policy trust` on the terminal.
struct TermReviewer;
impl sandbox_core::policy::trust::Reviewer for TermReviewer {
    fn approve(&mut self, req: &sandbox_core::policy::trust::ReviewRequest) -> bool {
        err(&format!("{}\nIt grants:\n", req.display));
        for g in &req.effective_grants {
            err(&format!("  {g}\n"));
        }
        init::Prompter::confirm(&mut TermPrompter, "Trust this file?")
    }
    fn confirm_removal(&mut self, root: &Path) -> bool {
        init::Prompter::confirm(
            &mut TermPrompter,
            &format!(
                "{}/muzzle.toml was removed; forget its trust?",
                root.display()
            ),
        )
    }
}

fn completions(shell: Shell) -> String {
    let cmds = args::COMMANDS.join(" ");
    match shell {
        Shell::Bash => format!(
            "_muzzle() {{\n  local cur=${{COMP_WORDS[COMP_CWORD]}}\n  if [ \"$COMP_CWORD\" -eq 1 ]; then\n    COMPREPLY=($(compgen -W \"{cmds}\" -- \"$cur\"))\n  fi\n}}\ncomplete -o default -F _muzzle muzzle\n"
        ),
        Shell::Zsh => {
            format!("#compdef muzzle\n_arguments '1:command:({cmds})' '*::arg:_files'\n")
        }
        Shell::Fish => args::COMMANDS
            .iter()
            .map(|c| format!("complete -c muzzle -n __fish_use_subcommand -f -a {c}\n"))
            .collect(),
    }
}

/// Parse and run one command; returns the exit code.
pub fn main_entry(argv: Vec<OsString>, env: Vec<(OsString, OsString)>) -> i32 {
    let cmd = match args::parse(&argv) {
        Ok(c) => c,
        Err(u) => {
            err(&format!("{}\n", u.message));
            return 2;
        }
    };
    let snapshot = EnvSnapshot::from_pairs(env);
    let home = passwd_home();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let loc = Locations::resolve(&home, &snapshot);
    let sessions_dir = loc.state_dir.join("sessions");
    let is_interactive = interactive::interactive(&Real, false);
    let ctx = || cmds::Ctx {
        cwd: cwd.clone(),
        locations: loc.clone(),
        platform: Platform::host(),
        env: snapshot.clone(),
        interactive: is_interactive,
        path_dirs: path_dirs(&snapshot),
    };
    let resolve = |id: &str| cmds::resolve_id(&sessions_dir, id);
    match cmd {
        Cmd::Help(c) => finish(0, &format!("usage: {}\n", args::usage_line(&c))),
        Cmd::Version => finish(0, &format!("{}\n", version::text())),
        Cmd::Run(a) => run::session(
            a,
            run::SessionEnv {
                home,
                env: snapshot,
                cwd,
                terminal: Box::new(Real),
                stderr: Box::new(std::io::stderr()),
            },
        ),
        Cmd::Init(a) => {
            let root = sandbox_core::policy::root::discover_project_root(&cwd, &home)
                .unwrap_or(cwd.clone());
            let ienv = init::InitEnv {
                project_root: root,
                home: home.clone(),
                config_dir: loc.config_dir.clone(),
                state_dir: loc.state_dir.clone(),
                cache_dir: loc.cache_dir.clone(),
                platform: Platform::host(),
                path_dirs: path_dirs(&snapshot),
                env: snapshot.clone(),
                interactive: is_interactive,
            };
            let o = init::run(&a, &ienv, &mut TermPrompter);
            finish(o.code, &o.output)
        }
        Cmd::Sessions { limit, json } => {
            let o = cmds::sessions(&sessions_dir, limit, json);
            finish(o.code, &o.output)
        }
        Cmd::Replay {
            id,
            ty,
            denied,
            since,
        } => {
            let path = match resolve(&id) {
                Ok(p) => p,
                Err(m) => return finish(1, &format!("{m}\n")),
            };
            let since = match since
                .map(|s| audit::replay::parse_since(&s, std::time::SystemTime::now()))
                .transpose()
            {
                Ok(s) => s,
                Err(m) => {
                    return finish(
                        2,
                        &format!("muzzle: {m}\nusage: {}\n", args::usage_line("replay")),
                    );
                }
            };
            let filter = audit::replay::Filter {
                types: ty.into_iter().collect(),
                denied_only: denied,
                since,
            };
            match audit::replay::render_file(&path, &filter) {
                Ok(t) => finish(0, &t),
                Err(e) => finish(1, &format!("muzzle: {e:?}\n")),
            }
        }
        Cmd::Verify { id } => {
            let path = match resolve(&id) {
                Ok(p) => p,
                Err(m) => return finish(4, &format!("{m}\n")),
            };
            let r = audit::verify::verify_file(&path);
            let text = match &r {
                Ok(audit::verify::VerifyStatus::IntactSealed) => "intact, sealed\n".to_string(),
                Ok(audit::verify::VerifyStatus::Unsealed) => {
                    "intact, not sealed (the session ended without a seal)\n".into()
                }
                Ok(audit::verify::VerifyStatus::InProgress) => {
                    "intact so far, session in progress\n".into()
                }
                Ok(audit::verify::VerifyStatus::Broken { seq }) => {
                    format!("BROKEN at record {seq}\n")
                }
                Err(e) => format!("muzzle: {e:?}\n"),
            };
            let code = audit::verify::exit_code(&r);
            if code == 0 || code == 2 || code == 3 {
                out(&text)
            } else {
                err(&text)
            }
            code
        }
        Cmd::Export {
            id,
            format,
            redact_hosts,
            force,
            out: o,
        } => {
            let path = match resolve(&id) {
                Ok(p) => p,
                Err(m) => return finish(1, &format!("{m}\n")),
            };
            let log = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => return finish(1, &format!("muzzle: {}: {e}\n", path.display())),
            };
            let policy = cmds::project(&ctx())
                .ok()
                .and_then(|(root, st)| cmds::resolve_readonly(&ctx(), &root, &st, None).ok());
            let opts = audit::export::ExportOptions {
                format: match format {
                    ExportFormat::Jsonl => audit::export::Format::Jsonl,
                    ExportFormat::Md => audit::export::Format::Markdown,
                },
                redact_hosts,
                force,
                project_root: sandbox_core::policy::root::discover_project_root(&cwd, &home)
                    .unwrap_or(cwd.clone()),
                home: home.clone(),
                username: username(),
                internal_domains: policy
                    .map(|p| crate::settings::derive(p.shutdown_grace, &p.audit).internal_domains)
                    .unwrap_or_default(),
            };
            match audit::export::export(&log, &opts) {
                Ok(bytes) => {
                    match cmds::export_output(&bytes, o.as_deref(), &mut std::io::stdout()) {
                        Ok(()) => 0,
                        Err(m) => finish(1, &format!("{m}\n")),
                    }
                }
                Err(e) => finish(1, &format!("muzzle: {e:?}\n")),
            }
        }
        Cmd::Trust(t) => {
            let kc = crate::trust::SystemKeychain;
            let trust_dir = loc.cache_dir.join("trust");
            let (user, host) = (username(), hostname());
            let r = match t {
                TrustCmd::Install => {
                    crate::setup::trust_install(&loc.state_dir, &loc.cache_dir, &user, &host)
                }
                TrustCmd::Uninstall => {
                    match egress::ca::Ca::load_or_create(&loc.state_dir, &user, &host) {
                        Ok(ca) => egress::trust_cmd::uninstall(&ca.cert_der(), &kc),
                        Err(e) => Err(format!("muzzle: {e}")),
                    }
                }
                TrustCmd::Refresh => {
                    match egress::ca::Ca::load_or_create(&loc.state_dir, &user, &host) {
                        Ok(ca) => {
                            let sources = egress::trust::inherited_sources(&snapshot);
                            let mut notes = vec![];
                            let inherited =
                                egress::trust::collect_inherited(&sources, &mut |n| notes.push(n));
                            for n in notes {
                                err(&format!("{n}\n"));
                            }
                            let bundles: Vec<&Path> =
                                egress::trust::LINUX_BUNDLES.iter().map(Path::new).collect();
                            let sys = if cfg!(target_os = "linux") {
                                egress::trust::linux_bundle(&bundles)
                            } else {
                                None
                            };
                            let key = egress::trust::CacheKey::compute(
                                &sources,
                                sys.as_deref(),
                                &ca.fingerprint(),
                                std::time::SystemTime::now(),
                            );
                            egress::trust::rebuild(
                                &trust_dir,
                                &inherited,
                                &egress::trust::platform_roots(),
                                &ca.cert_der(),
                                &key,
                            )
                            .map(|()| {
                                format!("muzzle: trust files rebuilt in {}", trust_dir.display())
                            })
                            .map_err(|e| format!("muzzle: {e}"))
                        }
                        Err(e) => Err(format!("muzzle: {e}")),
                    }
                }
                TrustCmd::Rotate => {
                    egress::trust_cmd::rotate(&loc.state_dir, &trust_dir, &user, &host, &kc)
                }
            };
            match r {
                Ok(m) => finish(0, &format!("{}\n", m.trim_end())),
                Err(m) => finish(1, &format!("{}\n", m.trim_end())),
            }
        }
        Cmd::Secret(s) => {
            let store = crate::ostore::System::new(&snapshot);
            let senv = secret::SecretEnv {
                config_dir: loc.config_dir.clone(),
                state_dir: loc.state_dir.clone(),
                store: &store,
            };
            let o = match s {
                SecretCmd::Set { name, stdin } => secret::set(&name, stdin, &mut TermInput, &senv),
                SecretCmd::Rm { name } => secret::rm(&name, &senv),
                SecretCmd::List => secret::list(&senv),
                SecretCmd::ResetPlaceholders => secret::reset_placeholders(&senv),
            };
            finish(o.code, &o.output)
        }
        Cmd::GuardReview { id } => {
            let o = cmds::guard_review(
                id.as_deref(),
                is_interactive,
                &cmds::StateGuardStore::new(loc.state_dir.clone()),
            );
            finish(o.code, &o.output)
        }
        Cmd::Policy(p) => {
            let o = match p {
                PolicyCmd::Explain(mode) => cmds::policy_explain(&ctx(), mode),
                PolicyCmd::Trust => cmds::policy_trust(&ctx(), &mut TermReviewer),
                PolicyCmd::Check => cmds::policy_check(&ctx()),
            };
            finish(o.code, &o.output)
        }
        Cmd::Setup => {
            let store = crate::ostore::System::new(&snapshot);
            let senv = secret::SecretEnv {
                config_dir: loc.config_dir.clone(),
                state_dir: loc.state_dir.clone(),
                store: &store,
            };
            let _ = {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&loc.state_dir)
            };
            let dirs = path_dirs(&snapshot);
            let facts = crate::setup::gather(
                is_interactive,
                crate::init::on_path(&dirs, "claude"),
                &loc,
                &snapshot,
                &dirs,
                false,
                &store,
            );
            let mut io = crate::setup::TermIo {
                state_dir: loc.state_dir.clone(),
                cache_dir: loc.cache_dir.clone(),
                user: username(),
                host: hostname(),
            };
            let o = crate::setup::setup_command(&facts, &mut io, &senv);
            finish(o.code, &o.output)
        }
        Cmd::Dash => crate::dash::main(
            &loc.state_dir,
            &loc.config_dir,
            crate::nest::session_id(&snapshot).is_some(),
        ),
        Cmd::Attach { target } => crate::dash::client::main(
            &loc.state_dir,
            &loc.config_dir,
            &target,
            crate::nest::session_id(&snapshot).is_some(),
        ),
        Cmd::Doctor => {
            let store = crate::ostore::System::new(&snapshot);
            let o = cmds::doctor(&ctx(), &store);
            // The report goes to stdout either way; the exit code carries the verdict.
            out(&o.output);
            o.code
        }
        Cmd::Completions(sh) => finish(0, &completions(sh)),
    }
}

pub(crate) fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buffer of the given size.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    } else {
        "localhost".into()
    }
}
