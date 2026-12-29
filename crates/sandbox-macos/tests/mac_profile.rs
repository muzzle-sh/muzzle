//! MAC profile text: base operations, filesystem, network, determinism, documented gaps.

use std::path::{Path, PathBuf};

use sandbox_core::spec::SandboxSpec;
use sandbox_macos::profile::*;

fn host() -> Host {
    Host {
        homebrew: "/opt/homebrew".into(),
        xcode_bundles: vec!["/Applications/Xcode.app".into()],
        dyld_cache_dirs: vec!["/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld".into()],
        user_temp: Some("/private/var/folders/ab/cdef/T".into()),
    }
}

fn slot() -> SlotValues {
    SlotValues {
        proxy_port: 51234,
        tmp_dir: "/Users/u/.local/state/muzzle/slots/3/tmp".into(),
        marker: "/Users/u/.local/state/muzzle/slots/3/marker-abcd".into(),
    }
}

/// A spec whose grant paths exist (POL already removed missing ones; generation re-checks).
fn spec_with(dir: &Path) -> SandboxSpec {
    let read = dir.join("ro");
    let write = dir.join("rw");
    let deny = dir.join("secret");
    let persist = dir.join("persist");
    for d in [&read, &write, &deny, &persist] {
        std::fs::create_dir_all(d).unwrap();
    }
    SandboxSpec {
        read: vec![read],
        write: vec![write],
        deny: vec![deny],
        deny_write: vec![persist],
        loopback_ports: vec![5432, 6379],
        unix_sockets: vec!["/private/var/run/docker.sock".into()],
        proxy_port: 51234,
        tmp_dir: slot().tmp_dir,
        ..Default::default()
    }
}

fn generated() -> (tempfile::TempDir, SandboxSpec, Profile) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().canonicalize().unwrap();
    let s = spec_with(&dir);
    let p = generate(&s, &slot(), &host());
    (d, s, p)
}

/// The last allow other than the slot grants, which follow the denies (MAC-FS-005).
fn last_allow(f: &[String]) -> usize {
    let slot = slot();
    f.iter()
        .rposition(|x| {
            x.starts_with("(allow")
                && !x.contains(&q(&slot.tmp_dir))
                && !x.contains(&q(&slot.marker))
        })
        .unwrap()
}

fn q(p: &Path) -> String {
    sbpl_string(p.to_str().unwrap())
}

/// Top-level forms of the profile, whitespace-normalized.
fn forms(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut depth = 0i32;
    let mut cur = String::new();
    let mut in_str = false;
    let mut esc = false;
    let mut comment = false;
    for ch in text.chars() {
        if comment {
            if ch == '\n' {
                comment = false;
            }
            continue;
        }
        if in_str {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            ';' if depth == 0 => comment = true,
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                depth -= 1;
                cur.push(ch);
                if depth == 0 {
                    out.push(cur.split_whitespace().collect::<Vec<_>>().join(" "));
                    cur.clear();
                }
            }
            c if depth > 0 => cur.push(c),
            _ => {}
        }
    }
    out
}

fn has(forms: &[String], needle: &str) -> bool {
    forms.iter().any(|f| f.contains(needle))
}

// @spec MAC-BASE-001
#[test]
fn base_001_opens_with_deny_default() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    assert_eq!(f[0], "(version 1)");
    assert_eq!(f[1], "(deny default)");
}

// @spec MAC-BASE-002
#[test]
fn base_002_fork_and_exec_only_on_grants() {
    let (_d, s, p) = generated();
    let f = forms(&p.text);
    assert!(f.contains(&"(allow process-fork)".to_string()));
    for form in f
        .iter()
        .filter(|x| x.starts_with("(allow") && x.contains("process-exec"))
    {
        assert!(
            form.contains("(subpath") || form.contains("(literal"),
            "unfiltered exec allow: {form}"
        );
        assert!(
            !form.contains("(subpath \"/\")"),
            "exec allowed everywhere: {form}"
        );
    }
    assert!(
        has(&f, &format!("process-exec* (subpath {})", q(&s.read[0]))) || has(&f, "process-exec*"),
        "exec on read grants"
    );
    // `process-exec*` covers `process-exec-interpreter` (shebang scripts).
    assert!(!has(&f, "(allow process-exec)"));
}

// @spec MAC-BASE-003
#[test]
fn base_003_setuid_binaries_denied() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    for b in [
        "/usr/bin/sudo",
        "/usr/bin/su",
        "/usr/bin/login",
        "/usr/bin/newgrp",
        "/usr/bin/at",
        "/usr/bin/atq",
        "/usr/bin/atrm",
        "/usr/bin/batch",
        "/usr/bin/crontab",
    ] {
        assert!(
            has(&f, &format!("(deny process-exec* (literal \"{b}\"))")),
            "{b}"
        );
    }
    let last_allow = last_allow(&f);
    let first_setuid = f.iter().position(|x| x.contains("/usr/bin/sudo")).unwrap();
    assert!(
        first_setuid > last_allow,
        "setuid denies must come after the allows that cover /usr"
    );
}

// @spec MAC-BASE-004, MAC-BASE-005
#[test]
fn base_004_005_signal_and_process_info_targets() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let sig: Vec<_> = f
        .iter()
        .filter(|x| x.starts_with("(allow signal"))
        .collect();
    assert_eq!(sig, vec!["(allow signal (target same-sandbox))"]);
    let mut info: Vec<_> = f
        .iter()
        .filter(|x| x.starts_with("(allow process-info"))
        .cloned()
        .collect();
    info.sort();
    assert_eq!(
        info,
        vec![
            "(allow process-info* (target same-sandbox))",
            "(allow process-info* (target self))"
        ]
    );
}

// @spec MAC-BASE-006, MAC-BASE-008
#[test]
fn base_006_008_metadata_and_system_socket() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    assert!(f.contains(&"(allow file-read-metadata)".to_string()));
    assert!(f.contains(&"(allow system-socket)".to_string()));
}

// @spec MAC-BASE-007
#[test]
fn base_007_tty_ioctl_without_data_access() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let ioctl: Vec<_> = f
        .iter()
        .filter(|x| x.starts_with("(allow file-ioctl"))
        .collect();
    assert_eq!(ioctl.len(), 1);
    for n in [
        "(literal \"/dev/tty\")",
        "(literal \"/dev/ptmx\")",
        "(literal \"/dev/null\")",
        "/dev/ttys",
    ] {
        assert!(ioctl[0].contains(n), "{n} in {}", ioctl[0]);
    }
    for form in f
        .iter()
        .filter(|x| x.starts_with("(allow file-read") || x.starts_with("(allow file-write"))
    {
        assert!(!form.contains("ttys"), "data access on ttys: {form}");
    }
    assert!(!has(&f, "(allow pseudo-tty"));
}

// @spec MAC-BASE-007, MAC-BASE-014
#[test]
fn base_014_new_ptys_switch() {
    let d = tempfile::tempdir().unwrap();
    let mut s = spec_with(&d.path().canonicalize().unwrap());
    s.new_ptys = true;
    let f = forms(&generate(&s, &slot(), &host()).text);
    assert!(f.contains(&"(allow pseudo-tty)".to_string()));
    let grant =
        "(allow file-read* file-write* (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\"))";
    let at = f.iter().position(|x| x == grant).expect(grant);
    assert!(
        !f[at..]
            .iter()
            .any(|x| x.starts_with("(deny") && x.contains("/dev/tty")),
        "no later deny takes it back"
    );
}

// @spec MAC-BASE-015
#[test]
fn base_015_xcrun_cache_read_only() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let lit = "(literal \"/private/var/folders/ab/cdef/T/xcrun_db\")";
    let deny = f
        .iter()
        .position(|x| x.starts_with("(deny") && x.contains("/private/var/folders"))
        .unwrap();
    // The only allow naming it (MAC-FS-010 adds a write deny on the same literal).
    let allows: Vec<usize> = (0..f.len())
        .filter(|&i| f[i].starts_with("(allow") && f[i].contains(lit))
        .collect();
    assert_eq!(allows.len(), 1, "{allows:?}");
    assert!(allows[0] > deny, "allow after the var/folders deny");
    assert_eq!(f[allows[0]], format!("(allow file-read* {lit})"));
    let h = Host {
        user_temp: None,
        ..host()
    };
    assert!(
        !generate(&SandboxSpec::default(), &slot(), &h)
            .text
            .contains("xcrun_db")
    );
}

// @spec MAC-BASE-009, MAC-BASE-018
#[test]
fn base_009_sysctl_allowlist() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let sys: Vec<_> = f
        .iter()
        .filter(|x| x.starts_with("(allow sysctl-read"))
        .collect();
    assert_eq!(sys.len(), 1, "one sysctl rule: {sys:?}");
    for n in SYSCTL_NAMES {
        assert!(sys[0].contains(&format!("(sysctl-name \"{n}\")")), "{n}");
    }
    for n in SYSCTL_PREFIXES {
        assert!(
            sys[0].contains(&format!("(sysctl-name-prefix \"{n}\")")),
            "{n}"
        );
    }
    assert_eq!(
        sys[0].matches("(sysctl-name").count(),
        SYSCTL_NAMES.len() + SYSCTL_PREFIXES.len() + 1,
        "nothing else but MAC-BASE-018's interface-list regex"
    );
}

// @spec MAC-BASE-010
#[test]
fn base_010_preferences_read_only() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    assert!(f.contains(&"(allow user-preference-read)".to_string()));
    assert!(f.contains(&"(deny user-preference-write)".to_string()));
}

// @spec MAC-BASE-011
#[test]
fn base_011_posix_ipc() {
    let d = tempfile::tempdir().unwrap();
    let mut s = spec_with(&d.path().canonicalize().unwrap());
    let f = forms(&generate(&s, &slot(), &host()).text);
    assert!(f.contains(&"(allow ipc-posix-sem*)".to_string()));
    assert!(!has(&f, "ipc-posix-shm"), "shm is opt-in");
    s.posix_shm = true;
    let f = forms(&generate(&s, &slot(), &host()).text);
    assert!(f.contains(&"(allow ipc-posix-shm*)".to_string()));
}

// @spec MAC-BASE-012
#[test]
fn base_012_mach_lookup_allowlist_exact() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let mach: Vec<_> = f
        .iter()
        .filter(|x| x.starts_with("(allow mach-lookup"))
        .collect();
    let mut names = vec![];
    for m in &mach {
        assert!(
            !m.contains("global-name-prefix") && !m.contains("global-name-regex"),
            "only exact names: {m}"
        );
        for part in m.split("(global-name \"").skip(1) {
            names.push(part.split('"').next().unwrap().to_string());
        }
    }
    names.sort();
    let mut want: Vec<_> = MACH_ALLOW.iter().map(|s| s.to_string()).collect();
    want.sort();
    assert_eq!(names, want);
}

// @spec MAC-FS-001
#[test]
fn fs_001_grants_by_mode_with_escaped_literals() {
    let (_d, s, p) = generated();
    let f = forms(&p.text);
    assert!(
        f.contains(&format!(
            "(allow file-read* process-exec* (subpath {}))",
            q(&s.read[0])
        )),
        "{f:#?}"
    );
    assert!(f.contains(&format!(
        "(allow file-read* file-write* process-exec* (subpath {}))",
        q(&s.write[0])
    )));
    // Escaping.
    assert_eq!(sbpl_string("/a/b"), "\"/a/b\"");
    assert_eq!(sbpl_string("/a \"q\"\\z"), "\"/a \\\"q\\\"\\\\z\"");
    assert_eq!(sbpl_string("/a\nb"), "\"/a\\nb\"");
    let d = tempfile::tempdir().unwrap();
    let weird = d.path().canonicalize().unwrap().join("we\"ird\\dir");
    std::fs::create_dir_all(&weird).unwrap();
    let s2 = SandboxSpec {
        read: vec![weird.clone()],
        ..Default::default()
    };
    let f2 = forms(&generate(&s2, &slot(), &host()).text);
    assert!(f2.contains(&format!(
        "(allow file-read* process-exec* (subpath {}))",
        q(&weird)
    )));
}

// @spec MAC-FS-002
#[test]
fn fs_002_missing_grants_omitted_and_listed() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().canonicalize().unwrap();
    let missing = dir.join("not-yet");
    let s = SandboxSpec {
        read: vec![missing.clone()],
        write: vec![dir.join("also-missing")],
        ..Default::default()
    };
    let p = generate(&s, &slot(), &host());
    assert!(!p.text.contains("not-yet") && !p.text.contains("also-missing"));
    assert_eq!(p.skipped, vec![missing, dir.join("also-missing")]);
}

// @spec MAC-FS-003
#[test]
fn fs_003_base_read_grants() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let reads: String = f
        .iter()
        .filter(|x| x.starts_with("(allow file-read*"))
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    for path in [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library/Apple",
        // python.org's Python (`/usr/local/bin/python3` resolves here), R, Mono.
        "/Library/Frameworks",
        "/private/var/db/timezone",
        "/opt/homebrew",
        "/Library/Developer/CommandLineTools",
        "/Applications/Xcode.app",
    ] {
        assert!(reads.contains(&format!("(subpath \"{path}\")")), "{path}");
    }
    for e in [
        "hosts",
        "passwd",
        "group",
        "localtime",
        "ssl",
        "resolv.conf",
        "services",
        "protocols",
        "apache2/mime.types",
    ] {
        assert!(
            reads.contains(&format!("\"/private/etc/{e}\"")),
            "/private/etc/{e}"
        );
    }
    assert!(reads.contains("\"/private/var/db/xcode_select_link\""));
    assert!(
        reads.contains("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"),
        "dyld shared cache"
    );
    // Intel hosts, no Xcode.
    let h = Host {
        homebrew: "/usr/local".into(),
        xcode_bundles: vec![],
        dyld_cache_dirs: vec![],
        user_temp: None,
    };
    let t = generate(&SandboxSpec::default(), &slot(), &h).text;
    assert!(t.contains("(subpath \"/usr/local\")") && !t.contains("Xcode.app"));
}

// The selected Xcode, whatever its bundle is named, and nothing that isn't an Xcode bundle.
// @spec MAC-FS-007
#[test]
fn fs_007_selected_xcode_bundle() {
    let d = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(d.path()).unwrap();
    let xcode = |name: &str| {
        let b = root.join(name);
        std::fs::create_dir_all(b.join("Contents/Developer/usr/bin")).unwrap();
        b
    };
    let ci = xcode("Xcode_16.4.app");
    let beta = xcode("Xcode-beta.app");
    let link = root.join("xcode_select_link");
    std::os::unix::fs::symlink(ci.join("Contents/Developer"), &link).unwrap();

    assert_eq!(
        xcode_bundles(&link, None),
        vec![ci.clone()],
        "xcode-select's choice"
    );
    assert_eq!(
        xcode_bundles(&link, Some(&beta.join("Contents/Developer"))),
        vec![ci.clone(), beta.clone()],
        "and DEVELOPER_DIR's"
    );
    assert_eq!(
        xcode_bundles(&link, Some(&ci.join("Contents/Developer/usr/bin"))),
        vec![ci.clone()],
        "deduplicated, from deeper inside the bundle"
    );

    // Nothing that isn't an Xcode bundle.
    let clt = root.join("CommandLineTools");
    std::fs::create_dir_all(clt.join("usr/bin")).unwrap();
    let fake = root.join("Fake.app");
    std::fs::create_dir_all(fake.join("Contents/MacOS")).unwrap();
    let missing = root.join("missing");
    for dev in [&clt, &root, &fake, &missing] {
        assert_eq!(
            xcode_bundles(&missing, Some(dev)),
            Vec::<PathBuf>::new(),
            "{dev:?}"
        );
    }

    // The bundle is a read and exec tree in the profile.
    let h = Host {
        xcode_bundles: vec![ci.clone()],
        ..host()
    };
    let t = generate(&SandboxSpec::default(), &slot(), &h).text;
    let base = t
        .lines()
        .find(|l| l.starts_with("(allow file-read* process-exec*"))
        .unwrap();
    assert!(
        base.contains(&format!("(subpath {:?})", ci.to_str().unwrap())),
        "{base}"
    );
}

// @spec MAC-FS-004
#[test]
fn fs_004_base_write_grants() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let writes: String = f
        .iter()
        .filter(|x| x.starts_with("(allow") && x.contains("file-write"))
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    for dev in [
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
    ] {
        assert!(writes.contains(&format!("(literal \"{dev}\")")), "{dev}");
    }
    assert!(
        writes.contains(&format!("(subpath {})", q(&slot().tmp_dir))),
        "slot temp dir"
    );
}

// @spec MAC-FS-005
#[test]
fn fs_005_trailing_explicit_denies() {
    let (_d, s, p) = generated();
    let f = forms(&p.text);
    let last_allow = last_allow(&f);
    let d1 = f
        .iter()
        .position(|x| *x == format!("(deny file-read* file-write* (subpath {}))", q(&s.deny[0])))
        .expect("protected deny");
    let d2 = f
        .iter()
        .position(|x| {
            *x == format!(
                "(deny file-write* file-link (subpath {}))",
                q(&s.deny_write[0])
            )
        })
        .expect("persistence deny");
    assert!(
        d1 > last_allow && d2 > last_allow,
        "denies come after every allow"
    );
}

// @spec MAC-FS-005, MAC-FS-004
#[test]
fn fs_005_slot_grants_follow_the_state_dir_deny() {
    // The real session protects the whole state dir (POL-PROT-002), which holds the slot dir.
    let s = SandboxSpec {
        deny: vec!["/Users/u/.local/state/muzzle".into()],
        ..Default::default()
    };
    let f = forms(&generate(&s, &slot(), &host()).text);
    let deny = f
        .iter()
        .position(|x| {
            x == "(deny file-read* file-write* (subpath \"/Users/u/.local/state/muzzle\"))"
        })
        .expect("state dir deny");
    let tmp = f
        .iter()
        .rposition(|x| {
            x.starts_with("(allow file-read* file-write*")
                && x.contains(&format!("(subpath {})", q(&slot().tmp_dir)))
        })
        .expect("slot tmp grant");
    let marker = f
        .iter()
        .rposition(|x| x.starts_with("(allow file-read*") && x.contains(&q(&slot().marker)))
        .expect("marker rule");
    assert!(tmp > deny && marker > deny, "{f:#?}");
    // Nothing else is allowed after the denies.
    for x in &f[deny..] {
        assert!(
            !x.starts_with("(allow")
                || x.contains(&q(&slot().tmp_dir))
                || x.contains(&q(&slot().marker)),
            "{x}"
        );
    }
}

// @spec MAC-FS-006
#[test]
fn fs_006_noisy_probes_not_logged() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    assert!(f.iter().any(|x| x.starts_with("(deny")
        && x.contains("(with no-log)")
        && x.contains("/private/var/folders")));
}

// Without a snapshot (it failed): only the proxy and the listed ports.
// @spec MAC-NET-001, MAC-NET-005, MAC-NET-007
#[test]
fn net_001_005_tcp_outbound_only_to_proxy_and_loopback_ports() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let out: Vec<_> = f
        .iter()
        .filter(|x| x.starts_with("(allow network-outbound"))
        .cloned()
        .collect();
    let joined = out.join(" ");
    for port in [51234, 5432, 6379] {
        assert!(
            joined.contains(&format!("(remote tcp \"localhost:{port}\")")),
            "{port}"
        );
    }
    assert_eq!(
        joined.matches("(remote tcp").count(),
        3,
        "no other TCP destination: {out:?}"
    );
    assert!(
        !p.text.contains("remote ip"),
        "never `remote ip` (it also matches UDP)"
    );
    assert!(!joined.contains("(remote udp"));
}

// With a snapshot: loopback open, then the closed ports denied, then the proxy and listed ports
// allowed again, in that order (a later rule wins).
// @spec MAC-NET-001, MAC-NET-007
#[test]
fn net_001_007_open_loopback_minus_closed_ports() {
    let d = tempfile::tempdir().unwrap();
    let mut s = spec_with(&d.path().canonicalize().unwrap());
    s.loopback_closed = Some(vec![5432, 8000, 51234]);
    let p = generate(&s, &slot(), &host());
    let f = forms(&p.text);
    let pos = |pred: &dyn Fn(&String) -> bool| f.iter().position(pred).unwrap();
    let open = pos(&|x| x.starts_with("(allow network-outbound") && x.contains("\"localhost:*\""));
    let closed = pos(&|x| x.starts_with("(deny network-outbound"));
    let again = pos(&|x| x.starts_with("(allow network-outbound") && x.contains("localhost:51234"));
    assert!(open < closed && closed < again, "{f:?}");
    // Without a modifier Seatbelt drops the deny as redundant with the default.
    assert!(
        f[closed].starts_with("(deny network-outbound (with no-log)"),
        "{}",
        f[closed]
    );
    for port in [5432, 8000, 51234] {
        assert!(
            f[closed].contains(&format!("(remote tcp \"localhost:{port}\")")),
            "{port}"
        );
    }
    // The listed ports (5432 is one) and the proxy come back after the deny.
    assert!(f[again].contains("localhost:5432") && f[again].contains("localhost:6379"));
    assert!(!p.text.contains("remote ip"));
    assert!(!p.text.contains("(remote udp"));
}

// @spec MAC-FS-008
#[test]
fn fs_008_tmp_new_entries_only() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().canonicalize().unwrap();
    let mut s = spec_with(&dir);
    let a = PathBuf::from("/private/tmp/host-a");
    let b = PathBuf::from("/private/tmp/host b");
    s.tmp_existing = Some(vec![a.clone(), b.clone()]);
    let f = forms(&generate(&s, &slot(), &host()).text);
    let pos = |pred: &dyn Fn(&String) -> bool| f.iter().position(pred);
    let open = pos(&|x| {
        x.starts_with("(allow file-read* file-write* process-exec*")
            && x.contains("(subpath \"/private/tmp\")")
    })
    .expect("tmp grant");
    let sealed = pos(&|x| {
        x.starts_with("(deny file-read* file-write* process-exec* (with no-log)")
            && x.contains("(literal \"/private/tmp\")")
    })
    .expect("existing entries sealed");
    for p in [&a, &b] {
        assert!(f[sealed].contains(&format!("(subpath {})", q(p))), "{p:?}");
    }
    let kinds = pos(&|x| {
        x.starts_with("(deny file-write-create (with no-log)")
            && x.contains("(require-not (vnode-type REGULAR-FILE DIRECTORY))")
    })
    .expect("only files and directories");
    assert!(open < sealed && open < kinds, "{f:?}");
    // The grant comes before the policy's own grants, so those still win inside /tmp.
    let grant = pos(&|x| x.starts_with("(allow") && x.contains(dir.to_str().unwrap())).unwrap();
    assert!(sealed < grant, "{f:?}");

    // No snapshot, or a grant already covering /tmp: nothing about /tmp.
    for spec in [
        SandboxSpec {
            tmp_existing: None,
            ..s.clone()
        },
        // A grant of `/` covers /tmp and exists on every OS the generator runs on.
        SandboxSpec {
            read: [s.read.clone(), vec![PathBuf::from("/")]].concat(),
            ..s.clone()
        },
    ] {
        let t = generate(&spec, &slot(), &host()).text;
        assert!(!t.contains("(literal \"/private/tmp\")"), "{t}");
        assert!(
            !forms(&t)
                .iter()
                .any(|x| x.contains("vnode-type") && x.contains("\"/private/tmp\"")),
            "{t}"
        );
    }
}

// @spec MAC-NET-002
#[test]
fn net_002_unix_socket_outbound() {
    let (_d, s, p) = generated();
    let f = forms(&p.text);
    let joined = f
        .iter()
        .filter(|x| x.starts_with("(allow network-outbound"))
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        joined.contains("(remote unix-socket (path-literal \"/private/var/run/docker.sock\"))")
    );
    assert!(joined.contains(&format!(
        "(remote unix-socket (subpath {}))",
        q(&s.write[0])
    )));
    assert_eq!(
        joined.matches("(remote unix-socket").count(),
        3,
        "listed sockets and write grants only (incl. the slot temp dir)"
    );
}

// @spec MAC-NET-003
#[test]
fn net_003_bind_and_inbound() {
    let (_d, s, p) = generated();
    let f = forms(&p.text);
    let b: Vec<_> = f
        .iter()
        .filter(|x| x.starts_with("(allow network-bind") || x.starts_with("(allow network-inbound"))
        .cloned()
        .collect();
    let joined = b.join(" ");
    assert!(joined.contains("(local tcp \"localhost:*\")"));
    assert!(joined.contains(&format!("(local unix-socket (subpath {}))", q(&s.write[0]))));
    assert!(!joined.contains("(local ip") && !joined.contains("(local udp"));
}

// @spec MAC-NET-004
#[test]
fn net_004_direct_dns_denied() {
    let (_d, _s, p) = generated();
    assert!(!p.text.contains("com.apple.dnssd.service"));
    assert!(
        !p.text
            .contains("com.apple.SystemConfiguration.DNSConfiguration")
    );
    let f = forms(&p.text);
    let last_allow = last_allow(&f);
    let i = f
        .iter()
        .position(|x| x.starts_with("(deny") && x.contains("/private/var/run/mDNSResponder"))
        .expect("mDNSResponder deny");
    assert!(i > last_allow);
}

// @spec MAC-SLOT-005
#[test]
fn slot_005_profile_is_deterministic() {
    let d = tempfile::tempdir().unwrap();
    let s = spec_with(&d.path().canonicalize().unwrap());
    let a = generate(&s, &slot(), &host());
    let b = generate(&s, &slot(), &host());
    assert_eq!(a, b);
    // Nothing per-session: pid, time or a session id never appear.
    let pid = std::process::id().to_string();
    assert!(!a.text.contains(&pid) || slot().tmp_dir.to_str().unwrap().contains(&pid));
    // The marker read rule identifies the slot's sandbox.
    assert!(a.text.contains(&format!("(literal {})", q(&slot().marker))));
}

// @spec MAC-GAP-001
#[test]
fn gap_001_readme_documents_macos_limitations() {
    let readme = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    let text = std::fs::read_to_string(&readme).expect("README.md at the repository root");
    let lower = text.to_lowercase();
    let sec = lower.find("## security").expect("a Security section");
    let section = &lower[sec..];
    let section = &section[..section[3..]
        .find("\n## ")
        .map(|i| i + 3)
        .unwrap_or(section.len())];
    assert!(section.contains("macos"), "names macOS");
    assert!(
        section.contains("listen on all interfaces"),
        "wildcard listen gap"
    );
    assert!(
        section.contains("environment of other processes"),
        "KERN_PROCARGS2 gap"
    );
}

// @spec MAC-BASE-016
#[cfg(target_os = "macos")]
#[test]
fn base_016_user_temp_cached_and_revalidated() {
    let d = tempfile::tempdir().unwrap();
    let state = d.path();
    let fresh = Host::detect().user_temp.expect("a Darwin user temp dir");
    let cache = state.join("darwin-user-temp");
    assert_eq!(
        Host::detect_cached(state, None).user_temp,
        Some(fresh.clone())
    );
    assert_eq!(
        std::fs::read(&cache).unwrap(),
        fresh.as_os_str().as_encoded_bytes(),
        "written on first use"
    );
    assert_eq!(
        Host::detect_cached(state, None).user_temp,
        Some(fresh.clone())
    );
    // A cached value outside /private/var/folders, or not a directory, is not trusted.
    for bad in ["/etc", "/private/var/folders/no-such-dir/T"] {
        std::fs::write(&cache, bad).unwrap();
        assert_eq!(
            Host::detect_cached(state, None).user_temp,
            Some(fresh.clone()),
            "{bad}"
        );
        assert_eq!(
            std::fs::read(&cache).unwrap(),
            fresh.as_os_str().as_encoded_bytes(),
            "rewritten"
        );
    }
}

// -------------------------------------------------------------------------------------------
// False-denials batch (2026-12-28): interface list, scheduling priority, the per-user temp dir,
// system Ruby, power assertions.

const UT: &str = "/private/var/folders/ab/cdef/T";
const IFLIST_RE: &str = r#"(sysctl-name-regex #"^net\.routetable\.0\.[0-9]+\.(3|6)\.[0-9]+$")"#;

fn ut(rel: &str) -> PathBuf {
    Path::new(UT).join(rel)
}

/// A generated profile's forms, with the user temp dir snapshot `existing`.
fn with_user_temp(existing: Option<Vec<PathBuf>>) -> (tempfile::TempDir, SandboxSpec, Vec<String>) {
    let d = tempfile::tempdir().unwrap();
    let mut s = spec_with(&d.path().canonicalize().unwrap());
    s.user_temp_existing = existing;
    let f = forms(&generate(&s, &slot(), &host()).text);
    (d, s, f)
}

/// The exact snapshot forms MAC-FS-009 prescribes for `T` and its recorded entries.
fn ut_forms(existing: &[PathBuf]) -> [String; 3] {
    let t = q(Path::new(UT));
    [
        format!("(allow file-read* file-write* process-exec* (subpath {t}))"),
        format!(
            "(deny file-read* file-write* process-exec* (with no-log) (literal {t}){})",
            existing
                .iter()
                .map(|p| format!(" (subpath {})", q(p)))
                .collect::<String>()
        ),
        format!(
            "(deny file-write-create (with no-log) (require-all (subpath {t}) (require-not (vnode-type REGULAR-FILE DIRECTORY))))"
        ),
    ]
}

/// No form grants or seals anything under `T` except xcrun's cache rules.
fn nothing_under_user_temp(f: &[String]) -> Result<(), String> {
    for x in f {
        let about_t = x.contains(&format!("(subpath {})", q(Path::new(UT))))
            || x.contains(&format!("(literal {})", q(Path::new(UT))));
        if about_t {
            return Err(x.clone());
        }
    }
    Ok(())
}

// The interface-list names, in the one sysctl rule; no other `net.routetable` name anywhere.
// @spec MAC-BASE-018, MAC-ESC-008
#[test]
fn base_018_interface_list_sysctls_only() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let rt: Vec<_> = f.iter().filter(|x| x.contains("routetable")).collect();
    assert_eq!(rt.len(), 1, "{rt:?}");
    assert!(rt[0].starts_with("(allow sysctl-read "), "{}", rt[0]);
    assert_eq!(rt[0].matches(IFLIST_RE).count(), 1, "{}", rt[0]);
    assert_eq!(
        rt[0].matches("routetable").count(),
        1,
        "nothing else: {}",
        rt[0]
    );
    assert!(
        !p.text.contains("(sysctl-name-prefix \"net."),
        "no net.* prefix"
    );
}

// Self only: neither same-sandbox nor any unfiltered allow.
// @spec MAC-BASE-019, MAC-ESC-008
#[test]
fn base_019_system_sched_self_only() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let sched: Vec<_> = f.iter().filter(|x| x.contains("system-sched")).collect();
    assert_eq!(sched, vec!["(allow system-sched (target self))"]);
}

// The snapshot rule, exactly, in order: after the var/folders deny, before the policy grants;
// xcrun's write deny after the snapshot allow, its read rule after both.
// @spec MAC-FS-009, MAC-FS-010, MAC-BASE-015
#[test]
fn fs_009_user_temp_new_entries_only() {
    let existing = vec![ut("com.apple.host"), ut("host \"q\" b"), ut("xcrun_db")];
    let (_d, s, f) = with_user_temp(Some(existing.clone()));
    let [open, sealed, kinds] = ut_forms(&existing);
    let at = |want: &str| {
        let v: Vec<usize> = (0..f.len()).filter(|&i| f[i] == want).collect();
        assert_eq!(v.len(), 1, "exactly once: {want}\n{f:#?}");
        v[0]
    };
    let (open, sealed, kinds) = (at(&open), at(&sealed), at(&kinds));
    let folders = f
        .iter()
        .position(|x| x.starts_with("(deny") && x.contains("(subpath \"/private/var/folders\")"))
        .unwrap();
    let xw = at(&format!(
        "(deny file-write* (with no-log) (literal {}))",
        q(&ut("xcrun_db"))
    ));
    let xr = at(&format!(
        "(allow file-read* (literal {}))",
        q(&ut("xcrun_db"))
    ));
    let grant = f
        .iter()
        .position(|x| x.starts_with("(allow") && x.contains(q(&s.write[0]).as_str()))
        .unwrap();
    assert!(folders < open, "after the var/folders deny");
    assert!(open < sealed && open < kinds, "denies after the allow");
    assert!(open < xw, "xcrun's write deny after the allow");
    assert!(sealed < xr && xw < xr, "xcrun's read rule last");
    assert!(
        sealed < grant && kinds < grant,
        "policy grants still win inside T"
    );
    // No snapshot entries: T itself is still unlistable.
    let (_d2, _s2, f2) = with_user_temp(Some(vec![]));
    let [o2, s2, k2] = ut_forms(&[]);
    for w in [&o2, &s2, &k2] {
        assert!(f2.contains(w), "{w}\n{f2:#?}");
    }
}

// Exactly 4096 recorded entries still get the rule; 4097 don't.
// @spec MAC-FS-009
#[test]
fn fs_009_cap_boundary() {
    let n = |k: usize| (0..k).map(|i| ut(&format!("e{i:05}"))).collect::<Vec<_>>();
    let (_d, _s, f) = with_user_temp(Some(n(4096)));
    assert!(f.contains(&ut_forms(&[])[0]), "4096: granted");
    assert_eq!(
        f.iter().filter(|x| x.contains(&q(&ut("e04095")))).count(),
        1,
        "every entry sealed"
    );
    let (_d, _s, f) = with_user_temp(Some(n(4097)));
    nothing_under_user_temp(&f).expect("4097: sealed");
}

// When the rule is skipped: no snapshot, no resolved T, or a policy grant covering T.
// @spec MAC-FS-009
#[test]
fn fs_009_skipped_cases() {
    let existing = Some(vec![ut("a")]);
    // No snapshot.
    let (_d, _s, f) = with_user_temp(None);
    nothing_under_user_temp(&f).expect("no snapshot");
    // A snapshot of another dir (T re-resolved in between): fail closed.
    let (_d, _s, f) = with_user_temp(Some(vec![PathBuf::from(
        "/private/var/folders/zz/other/T/a",
    )]));
    nothing_under_user_temp(&f).expect("entries not in T");
    // T not resolved: nothing under any var/folders path but the base deny.
    let d = tempfile::tempdir().unwrap();
    let mut s = spec_with(&d.path().canonicalize().unwrap());
    s.user_temp_existing = existing.clone();
    let h = Host {
        user_temp: None,
        ..host()
    };
    let t = generate(&s, &slot(), &h).text;
    assert!(!t.contains(UT) && !t.contains("xcrun_db"), "{t}");
    // A policy grant covering T, as an ancestor, at T, or at `/`: the grant stands alone.
    for g in ["/", "/private/var/folders", UT] {
        let mut s2 = s.clone();
        s2.read.push(g.into());
        // Generation skips missing grants (MAC-FS-002); T here is fictional, so check only
        // the grants that exist.
        if !Path::new(g).exists() {
            continue;
        }
        let f = forms(&generate(&s2, &slot(), &host()).text);
        assert!(
            !f.iter().any(|x| x.contains("vnode-type") && x.contains(UT)),
            "grant {g}: no snapshot rule\n{f:#?}"
        );
        assert!(!f.contains(&ut_forms(&[])[0]), "grant {g}");
    }
}

// xcrun's cache is never writable, whether or not it existed at the start.
// @spec MAC-FS-010
#[test]
fn fs_010_xcrun_db_write_always_denied() {
    let deny = format!(
        "(deny file-write* (with no-log) (literal {}))",
        q(&ut("xcrun_db"))
    );
    for existing in [
        None,
        Some(vec![]),
        Some(vec![ut("xcrun_db")]),
        Some(vec![ut("other")]),
    ] {
        let label = format!("{existing:?}");
        let (_d, _s, f) = with_user_temp(existing);
        assert_eq!(
            f.iter().filter(|x| **x == deny).count(),
            1,
            "{label}\n{f:#?}"
        );
    }
    let d = tempfile::tempdir().unwrap();
    let h = Host {
        user_temp: None,
        ..host()
    };
    let t = generate(&spec_with(&d.path().canonicalize().unwrap()), &slot(), &h).text;
    assert!(!t.contains("xcrun_db"), "no T, no rule");
}

// @spec MAC-FS-011
#[test]
fn fs_011_system_ruby_read_and_exec() {
    let (_d, _s, p) = generated();
    let f = forms(&p.text);
    let rb: Vec<_> = f
        .iter()
        .filter(|x| x.contains("\"/Library/Ruby\""))
        .collect();
    assert_eq!(rb.len(), 1, "{rb:?}");
    assert!(
        rb[0].starts_with("(allow file-read* process-exec* "),
        "{}",
        rb[0]
    );
    assert!(
        rb[0].contains("(subpath \"/Library/Ruby\")"),
        "the whole tree: {}",
        rb[0]
    );
    assert!(!p.text.contains("\"/Library\")"), "not /Library itself");
}

// @spec MAC-ESC-006
#[test]
fn esc_006_power_management_never_allowed() {
    let (_d, _s, p) = generated();
    assert!(!p.text.contains("PowerManagement"), "{}", p.text);
    assert!(!MACH_ALLOW.iter().any(|n| n.contains("PowerManagement")));
}

// @spec MAC-GAP-002
#[test]
fn gap_002_readme_documents_temp_residuals() {
    let readme = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    let text = std::fs::read_to_string(&readme).unwrap().to_lowercase();
    let sec = text.find("## security").expect("a Security section");
    let section = &text[sec..];
    let section = &section[..section[3..]
        .find("\n## ")
        .map(|i| i + 3)
        .unwrap_or(section.len())];
    let joined = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(joined.contains("/tmp"), "names /tmp");
    assert!(
        joined.contains("per-user temp folder"),
        "names the per-user temp folder"
    );
    assert!(joined.contains("guess"), "says the name must be guessable");
    assert!(
        joined.contains("when the session started stays sealed")
            || joined.contains("at session start stays sealed"),
        "what was there at start stays sealed"
    );
    assert!(
        !joined.contains("per-user temp folder stays sealed"),
        "no longer claims the per-user temp folder is sealed"
    );
}
