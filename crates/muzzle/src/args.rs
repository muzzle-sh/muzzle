//! The command surface (CLI-CMD).

use std::ffi::OsString;
use std::path::PathBuf;

/// Every top-level command.
pub const COMMANDS: &[&str] = &[
    "run",
    "init",
    "sessions",
    "replay",
    "verify",
    "export",
    "trust",
    "secret",
    "guard",
    "policy",
    "setup",
    "doctor",
    "completions",
    "version",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunArgs {
    pub non_interactive: bool,
    pub unsafe_no_kernel_sandbox: bool,
    pub preset: Option<String>,
    /// `--trust-policy <sha256>` (POL-TRUST-013).
    pub trust_policy: Option<[u8; 32]>,
    pub quiet: bool,
    /// The agent command and its arguments, byte for byte.
    pub command: Vec<OsString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitArgs {
    pub preset: Option<String>,
    pub yes: bool,
    pub force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Jsonl,
    Md,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustCmd {
    Install,
    Uninstall,
    Refresh,
    Rotate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretCmd {
    Set { name: String, stdin: bool },
    Rm { name: String },
    List,
    ResetPlaceholders,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyCmd {
    Explain(crate::cmds::Explain),
    Trust,
    Check,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    Run(RunArgs),
    Init(InitArgs),
    Sessions {
        limit: Option<usize>,
        json: bool,
    },
    Replay {
        id: String,
        ty: Option<String>,
        denied: bool,
        since: Option<String>,
    },
    Verify {
        id: String,
    },
    Export {
        id: String,
        format: ExportFormat,
        redact_hosts: bool,
        force: bool,
        out: Option<PathBuf>,
    },
    Trust(TrustCmd),
    Secret(SecretCmd),
    GuardReview {
        id: Option<String>,
    },
    Policy(PolicyCmd),
    Doctor,
    Setup,
    Completions(Shell),
    Version,
    /// `--help` / `-h`: the usage text for the named command (empty for the top level).
    Help(String),
}

/// A usage error: print `message` and exit 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    pub message: String,
}

fn usage(msg: impl Into<String>, cmd: &str) -> Usage {
    Usage {
        message: format!("muzzle: {}\nusage: {}", msg.into(), usage_line(cmd)),
    }
}

/// The usage text for `cmd` (empty: every command).
pub fn usage_line(cmd: &str) -> String {
    let all = [
        (
            "run",
            "muzzle run [--non-interactive] [--unsafe-no-kernel-sandbox] [--preset <name>] [--trust-policy <sha256>] [--quiet] [--] <cmd> [args…]",
        ),
        ("init", "muzzle init [--preset <name>] [--yes] [--force]"),
        ("sessions", "muzzle sessions [--limit N] [--json]"),
        (
            "replay",
            "muzzle replay <id> [--type T] [--denied] [--since D]",
        ),
        ("verify", "muzzle verify <id>"),
        (
            "export",
            "muzzle export <id> [--format jsonl|md] [--redact-hosts] [--force] [-o FILE]",
        ),
        (
            "trust",
            "muzzle trust install | uninstall | refresh | rotate",
        ),
        (
            "secret",
            "muzzle secret set <name> [--stdin] | rm <name> | list | reset-placeholders",
        ),
        ("guard", "muzzle guard review [<id>]"),
        (
            "policy",
            "muzzle policy explain [--all | --json] | trust | check",
        ),
        ("setup", "muzzle setup"),
        ("doctor", "muzzle doctor"),
        ("completions", "muzzle completions <bash|zsh|fish>"),
        ("version", "muzzle version"),
    ];
    match all.iter().find(|(c, _)| *c == cmd) {
        Some((_, u)) => (*u).to_string(),
        None => all
            .iter()
            .map(|(_, u)| *u)
            .collect::<Vec<_>>()
            .join("\n       "),
    }
}

/// A cursor over one command's UTF-8 arguments.
struct P<'a> {
    cmd: &'static str,
    args: &'a [String],
    i: usize,
}

impl P<'_> {
    fn next(&mut self) -> Option<&str> {
        let a = self.args.get(self.i)?;
        self.i += 1;
        Some(a)
    }
    fn value(&mut self, opt: &str) -> Result<String, Usage> {
        self.next()
            .map(str::to_string)
            .ok_or_else(|| usage(format!("{opt} needs a value"), self.cmd))
    }
    fn positional(&mut self, what: &str) -> Result<String, Usage> {
        match self.next() {
            Some(a) if !a.starts_with('-') => Ok(a.to_string()),
            Some(a) => Err(usage(format!("unknown option {a}"), self.cmd)),
            None => Err(usage(format!("missing {what}"), self.cmd)),
        }
    }
    fn end(&mut self) -> Result<(), Usage> {
        match self.next() {
            None => Ok(()),
            Some(a) => Err(usage(format!("unexpected argument {a}"), self.cmd)),
        }
    }
    fn unknown(&self, a: &str) -> Usage {
        if a.starts_with('-') {
            usage(format!("unknown option {a}"), self.cmd)
        } else {
            usage(format!("unexpected argument {a}"), self.cmd)
        }
    }
}

fn split_eq(a: &str) -> (&str, Option<&str>) {
    match a.split_once('=') {
        Some((k, v)) if k.starts_with("--") => (k, Some(v)),
        _ => (a, None),
    }
}

/// Parse `argv` without the program name.
// @spec CLI-CMD-001, CLI-CMD-002, CLI-CMD-003
pub fn parse(argv: &[OsString]) -> Result<Cmd, Usage> {
    let Some(first) = argv.first() else {
        return Err(usage("missing command", ""));
    };
    let first = first.to_str().ok_or_else(|| usage("unknown command", ""))?;
    if first == "-h" || first == "--help" || first == "help" {
        return Ok(Cmd::Help(String::new()));
    }
    let Some(cmd) = COMMANDS.iter().copied().find(|c| *c == first) else {
        return Err(usage(format!("unknown command {first:?}"), ""));
    };
    if cmd == "run" {
        return parse_run(&argv[1..]);
    }
    let rest: Vec<String> = argv[1..]
        .iter()
        .map(|a| {
            a.to_str()
                .map(str::to_string)
                .ok_or_else(|| usage("arguments must be UTF-8", cmd))
        })
        .collect::<Result<_, _>>()?;
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(Cmd::Help(cmd.to_string()));
    }
    let mut p = P {
        cmd,
        args: &rest,
        i: 0,
    };
    let c = match cmd {
        "init" => {
            let mut a = InitArgs {
                preset: None,
                yes: false,
                force: false,
            };
            while let Some(x) = p.next().map(str::to_string) {
                match split_eq(&x) {
                    ("--preset", Some(v)) => a.preset = Some(v.to_string()),
                    ("--preset", None) => a.preset = Some(p.value("--preset")?),
                    ("--yes", None) => a.yes = true,
                    ("--force", None) => a.force = true,
                    _ => return Err(p.unknown(&x)),
                }
            }
            Cmd::Init(a)
        }
        "sessions" => {
            let (mut limit, mut json) = (None, false);
            while let Some(x) = p.next().map(str::to_string) {
                let v = match split_eq(&x) {
                    ("--limit", Some(v)) => Some(v.to_string()),
                    ("--limit", None) => Some(p.value("--limit")?),
                    ("--json", None) => {
                        json = true;
                        None
                    }
                    _ => return Err(p.unknown(&x)),
                };
                if let Some(v) = v {
                    limit = Some(
                        v.parse()
                            .map_err(|_| usage("--limit takes a number", cmd))?,
                    );
                }
            }
            Cmd::Sessions { limit, json }
        }
        "replay" => {
            let id = p.positional("<id>")?;
            let (mut ty, mut denied, mut since) = (None, false, None);
            while let Some(x) = p.next().map(str::to_string) {
                match split_eq(&x) {
                    ("--type", Some(v)) => ty = Some(v.to_string()),
                    ("--type", None) => ty = Some(p.value("--type")?),
                    ("--since", Some(v)) => since = Some(v.to_string()),
                    ("--since", None) => since = Some(p.value("--since")?),
                    ("--denied", None) => denied = true,
                    _ => return Err(p.unknown(&x)),
                }
            }
            Cmd::Replay {
                id,
                ty,
                denied,
                since,
            }
        }
        "verify" => {
            let id = p.positional("<id>")?;
            p.end()?;
            Cmd::Verify { id }
        }
        "export" => {
            let id = p.positional("<id>")?;
            let (mut format, mut redact_hosts, mut force, mut out) =
                (ExportFormat::Jsonl, false, false, None);
            while let Some(x) = p.next().map(str::to_string) {
                let fmt = match split_eq(&x) {
                    ("--format", Some(v)) => Some(v.to_string()),
                    ("--format", None) => Some(p.value("--format")?),
                    ("--redact-hosts", None) => {
                        redact_hosts = true;
                        None
                    }
                    ("--force", None) => {
                        force = true;
                        None
                    }
                    ("-o", None) => {
                        out = Some(PathBuf::from(p.value("-o")?));
                        None
                    }
                    _ => return Err(p.unknown(&x)),
                };
                if let Some(f) = fmt {
                    format = match f.as_str() {
                        "jsonl" => ExportFormat::Jsonl,
                        "md" => ExportFormat::Md,
                        _ => return Err(usage("--format is jsonl or md", cmd)),
                    };
                }
            }
            Cmd::Export {
                id,
                format,
                redact_hosts,
                force,
                out,
            }
        }
        "trust" => {
            let t = match p.positional("subcommand")?.as_str() {
                "install" => TrustCmd::Install,
                "uninstall" => TrustCmd::Uninstall,
                "refresh" => TrustCmd::Refresh,
                "rotate" => TrustCmd::Rotate,
                o => return Err(p.unknown(o)),
            };
            p.end()?;
            Cmd::Trust(t)
        }
        "secret" => {
            let s = match p.positional("subcommand")?.as_str() {
                "set" => {
                    let name = p.positional("<name>")?;
                    let mut stdin = false;
                    while let Some(x) = p.next().map(str::to_string) {
                        match x.as_str() {
                            "--stdin" => stdin = true,
                            _ => return Err(p.unknown(&x)),
                        }
                    }
                    SecretCmd::Set { name, stdin }
                }
                "rm" => {
                    let name = p.positional("<name>")?;
                    p.end()?;
                    SecretCmd::Rm { name }
                }
                "list" => {
                    p.end()?;
                    SecretCmd::List
                }
                "reset-placeholders" => {
                    p.end()?;
                    SecretCmd::ResetPlaceholders
                }
                o => return Err(p.unknown(o)),
            };
            Cmd::Secret(s)
        }
        "guard" => {
            match p.positional("subcommand")?.as_str() {
                "review" => {}
                o => return Err(p.unknown(o)),
            }
            let id = match p.next().map(str::to_string) {
                None => None,
                Some(x) if !x.starts_with('-') => Some(x),
                Some(x) => return Err(p.unknown(&x)),
            };
            p.end()?;
            Cmd::GuardReview { id }
        }
        "policy" => {
            let c = match p.positional("subcommand")?.as_str() {
                "explain" => {
                    use crate::cmds::Explain;
                    let mut mode = Explain::Summary;
                    while let Some(x) = p.next().map(str::to_string) {
                        match x.as_str() {
                            "--json" => mode = Explain::Json,
                            "--all" if mode != Explain::Json => mode = Explain::All,
                            "--all" => {}
                            _ => return Err(p.unknown(&x)),
                        }
                    }
                    PolicyCmd::Explain(mode)
                }
                "trust" => PolicyCmd::Trust,
                "check" => PolicyCmd::Check,
                o => return Err(p.unknown(o)),
            };
            p.end()?;
            Cmd::Policy(c)
        }
        "doctor" => {
            p.end()?;
            Cmd::Doctor
        }
        "setup" => {
            p.end()?;
            Cmd::Setup
        }
        "version" => {
            p.end()?;
            Cmd::Version
        }
        "completions" => {
            let s = match p.positional("<shell>")?.as_str() {
                "bash" => Shell::Bash,
                "zsh" => Shell::Zsh,
                "fish" => Shell::Fish,
                o => return Err(p.unknown(o)),
            };
            p.end()?;
            Cmd::Completions(s)
        }
        _ => unreachable!(),
    };
    Ok(c)
}

fn parse_run(argv: &[OsString]) -> Result<Cmd, Usage> {
    let mut r = RunArgs {
        non_interactive: false,
        unsafe_no_kernel_sandbox: false,
        preset: None,
        trust_policy: None,
        quiet: false,
        command: vec![],
    };
    let mut i = 0;
    while i < argv.len() {
        let Some(a) = argv[i].to_str() else { break };
        if !a.starts_with('-') {
            break;
        }
        i += 1;
        match split_eq(a) {
            ("--", None) => break,
            ("--non-interactive", None) => r.non_interactive = true,
            ("--unsafe-no-kernel-sandbox", None) => r.unsafe_no_kernel_sandbox = true,
            ("--quiet", None) => r.quiet = true,
            ("-h" | "--help", None) => return Ok(Cmd::Help("run".into())),
            ("--preset", Some(v)) => r.preset = Some(v.to_string()),
            ("--preset", None) => {
                let v = argv
                    .get(i)
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| usage("--preset needs a value", "run"))?;
                r.preset = Some(v.to_string());
                i += 1;
            }
            ("--trust-policy", v) => {
                let v = match v {
                    Some(v) => v.to_string(),
                    None => {
                        let v = argv
                            .get(i)
                            .and_then(|v| v.to_str())
                            .ok_or_else(|| usage("--trust-policy needs a value", "run"))?;
                        i += 1;
                        v.to_string()
                    }
                };
                let mut h = [0u8; 32];
                if v.len() != 64 || hex::decode_to_slice(&v, &mut h).is_err() {
                    return Err(usage(
                        "--trust-policy needs a SHA-256 of 64 hex digits (shasum -a 256 muzzle.toml)",
                        "run",
                    ));
                }
                r.trust_policy = Some(h);
            }
            _ => return Err(usage(format!("unknown option {a}"), "run")),
        }
    }
    r.command = argv[i..].to_vec();
    if r.command.is_empty() {
        return Err(usage("missing command to run", "run"));
    }
    Ok(Cmd::Run(r))
}
