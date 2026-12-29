//! POL-FILE (file syntax), POL-NET (domain and socket grammar), POL-PROJ (project-layer
//! restrictions) and POL-MGD-006 (managed bundle shape).

mod common;

use common::{accepts, parse, rejects};
use sandbox_core::policy::builtin::{PRESET_NAMES, preset_source};
use sandbox_core::policy::{DomainPattern, DomainUsage, LayerKind, LayerKind::*};

const ALL_FILE_LAYERS: [LayerKind; 3] = [User, Project, Managed];

fn bundle(body: &str) -> String {
    format!("bundle_version = 1\n{body}")
}

/// Wrap `body` so it is acceptable to `kind` apart from the rule under test.
fn for_layer(kind: LayerKind, body: &str) -> String {
    if kind == Managed {
        bundle(body)
    } else {
        body.to_string()
    }
}

// ---------------------------------------------------------------- POL-FILE

// @spec POL-FILE-001
#[test]
fn unknown_keys_rejected_at_every_level() {
    for kind in ALL_FILE_LAYERS {
        rejects(kind, &for_layer(kind, "colour = 1\n"), "POL-FILE-001");
        rejects(
            kind,
            &for_layer(kind, "[filesystem]\nreed = []\n"),
            "POL-FILE-001",
        );
        rejects(
            kind,
            &for_layer(kind, "[network]\nallow = []\nallowed = []\n"),
            "POL-FILE-001",
        );
        rejects(kind, &for_layer(kind, "[nonsense]\n"), "POL-FILE-001");
    }
}

// @spec POL-FILE-001
#[test]
fn invalid_toml_rejected() {
    rejects(User, "[filesystem\nread = [", "POL-FILE-001");
}

// @spec POL-FILE-002
#[test]
fn files_over_256_kib_rejected() {
    let mut big = String::from("[filesystem]\nread = [\n");
    while big.len() <= 256 * 1024 {
        big.push_str("  \"/opt/some/fairly/long/path/to/pad/the/file/out\",\n");
    }
    big.push_str("]\n");
    rejects(User, &big, "POL-FILE-002");
    // Exactly at the limit is fine (comment padding).
    let mut ok = String::from("version = 1\n");
    ok.push_str(&"#".repeat(256 * 1024 - ok.len() - 1));
    ok.push('\n');
    assert_eq!(ok.len(), 256 * 1024);
    accepts(User, &ok);
}

// @spec POL-FILE-003
#[test]
fn version_absent_or_1_only() {
    assert_eq!(accepts(User, "").version, 1);
    assert_eq!(accepts(User, "version = 1\n").version, 1);
    rejects(User, "version = 2\n", "POL-FILE-003");
    rejects(User, "version = 0\n", "POL-FILE-003");
    rejects(User, "version = \"1\"\n", "POL-FILE-003");
}

// @spec POL-FILE-004
#[test]
fn extends_must_name_compiled_in_presets() {
    let l = accepts(Project, "extends = [\"claude-code\", \"rust\"]\n");
    let names: Vec<_> = l.extends.iter().map(|r| r.value.as_str()).collect();
    assert_eq!(names, ["claude-code", "rust"]);
    rejects(
        Project,
        "extends = [\"claude-code\", \"leftpad\"]\n",
        "POL-FILE-004",
    );
    rejects(User, "extends = [\"./other.toml\"]\n", "POL-FILE-004");
}

// @spec POL-FILE-005
#[test]
fn duplicates_within_a_layer_rejected() {
    rejects(
        User,
        "[filesystem]\nread = [\"/opt/a\", \"/opt/a\"]\n",
        "POL-FILE-005",
    );
    rejects(
        User,
        "[filesystem]\ndeny_write = [\"~/x\", \"~/x\"]\n",
        "POL-FILE-005",
    );
    rejects(
        User,
        "[network]\nallow = [\"github.com\", \"github.com\"]\n",
        "POL-FILE-005",
    );
    // Same host after normalization is still a duplicate.
    rejects(
        User,
        "[network]\nallow = [\"GitHub.com\", \"github.com.\"]\n",
        "POL-FILE-005",
    );
    rejects(
        User,
        "[network]\nloopback_ports = [3000, 3000]\n",
        "POL-FILE-005",
    );
    rejects(
        User,
        "[network]\nunix_sockets = [\"/run/a.sock\", \"/run/a.sock\"]\n",
        "POL-FILE-005",
    );
    rejects(
        User,
        "[[credentials]]\nname = \"k\"\nsource = \"env:K\"\ndestinations = [\"a.example\"]\n\
         [[credentials]]\nname = \"k\"\nsource = \"env:K2\"\ndestinations = [\"b.example\"]\n",
        "POL-FILE-005",
    );
    rejects(
        User,
        "[[gate]]\nid = \"g\"\nmatch = { host = \"a.example\" }\naction = \"prompt\"\n\
         [[gate]]\nid = \"g\"\nmatch = { host = \"b.example\" }\naction = \"deny\"\n",
        "POL-FILE-005",
    );
    // The same path in different lists is not a within-list duplicate.
    accepts(
        User,
        "[filesystem]\nread = [\"/opt/a\"]\nwrite = [\"/opt/b\"]\n",
    );
}

// @spec POL-FILE-006
#[test]
fn errors_name_file_line_column_and_rule() {
    let toml = "version = 1\n\n[filesystem]\nread = []\n  bogus = true\n";
    let e = rejects(Project, toml, "POL-FILE-001");
    assert_eq!(
        e.file.as_deref(),
        Some(std::path::Path::new("/work/repo/muzzle.toml"))
    );
    assert_eq!(e.line, Some(5));
    assert_eq!(e.col, Some(3));
    let shown = e.to_string();
    assert!(shown.starts_with("/work/repo/muzzle.toml:5:3: "), "{shown}");
    assert!(shown.contains("POL-FILE-001"), "{shown}");
}

// @spec POL-FILE-006
#[test]
fn semantic_errors_also_carry_positions() {
    let e = rejects(
        Project,
        "[network]\nallow = [\n  \"ok.example\",\n  \"*.com\",\n]\n",
        "POL-NET-004",
    );
    assert_eq!(e.line, Some(4));
    assert_eq!(e.col, Some(3));
}

// @spec POL-FILE-007
#[test]
fn presets_have_no_extends_or_credentials() {
    for name in PRESET_NAMES {
        let src = preset_source(name).unwrap_or_else(|| panic!("preset {name} missing"));
        let l = accepts(Preset, src);
        assert!(l.extends.is_empty(), "{name} uses extends");
        assert!(l.credentials.is_empty(), "{name} declares credentials");
    }
    rejects(Preset, "extends = [\"rust\"]\n", "POL-FILE-007");
    rejects(
        Preset,
        "[[credentials]]\nname = \"k\"\nsource = \"env:K\"\ndestinations = [\"a.example\"]\n",
        "POL-FILE-007",
    );
}

// @spec POL-FILE-008
#[test]
fn user_only_tables() {
    for body in [
        "[warnings]\nenv_credential = false\n",
        "[session]\nshutdown_grace = 5\n",
        "[audit]\nretention_days = 30\n",
        "[gating]\nprompt_timeout = 60\n",
        "[terminal]\nnew_ptys = true\n",
    ] {
        accepts(User, body);
        rejects(Managed, &bundle(body), "POL-FILE-008");
        rejects(Preset, body, "POL-FILE-008");
    }
}

// @spec POL-FILE-008
#[test]
fn env_only_in_user_and_managed() {
    let body = "[env]\npass = [\"JAVA_HOME\"]\n";
    accepts(User, body);
    accepts(Managed, &bundle(body));
    rejects(Preset, body, "POL-FILE-008");
}

// @spec POL-FILE-008
#[test]
fn ipc_everywhere_but_project() {
    let body = "[ipc]\nposix_shm = true\n";
    accepts(User, body);
    accepts(Managed, &bundle(body));
    accepts(Preset, body);
    assert_eq!(accepts(User, body).ipc_posix_shm, Some(true));
}

// @spec POL-FILE-008
#[test]
fn terminal_new_ptys_parses() {
    assert_eq!(
        accepts(User, "[terminal]\nnew_ptys = true\n").terminal_new_ptys,
        Some(true)
    );
    assert_eq!(
        accepts(User, "[terminal]\nnew_ptys = false\n").terminal_new_ptys,
        Some(false)
    );
    rejects(User, "[terminal]\nnew_ptys = 1\n", "POL-FILE-009");
    rejects(User, "[terminal]\nother = true\n", "POL-FILE-001");
}

// @spec POL-FILE-009
#[test]
fn value_ranges() {
    accepts(User, "[gating]\nprompt_timeout = 10\n");
    accepts(User, "[gating]\nprompt_timeout = 600\n");
    rejects(User, "[gating]\nprompt_timeout = 9\n", "POL-FILE-009");
    rejects(User, "[gating]\nprompt_timeout = 601\n", "POL-FILE-009");

    accepts(User, "[session]\nshutdown_grace = 0\n");
    accepts(User, "[session]\nshutdown_grace = 30\n");
    rejects(User, "[session]\nshutdown_grace = 31\n", "POL-FILE-009");
    rejects(User, "[session]\nshutdown_grace = -1\n", "POL-FILE-009");

    accepts(
        User,
        "[audit]\nretention_days = 7\nretention_sessions = 20\nretention_max_bytes = 1073741824\n",
    );
    rejects(User, "[audit]\nretention_days = 6\n", "POL-FILE-009");
    rejects(User, "[audit]\nretention_sessions = 19\n", "POL-FILE-009");
    rejects(
        User,
        "[audit]\ninternal_domains = [\"corp..example\"]\n",
        "POL-FILE-009",
    );
    accepts(
        User,
        "[audit]\ninternal_domains = [\"corp.example\", \"*.corp.example\"]\n",
    );

    rejects(User, "[ipc]\nposix_shm = \"yes\"\n", "POL-FILE-009");

    accepts(User, "[network]\nunknown = \"deny\"\n");
    accepts(User, "[network]\nunknown = \"prompt\"\n");
    rejects(User, "[network]\nunknown = \"allow\"\n", "POL-FILE-009");

    accepts(User, "[gating]\ngit_hosts = [\"git.corp.example\"]\n");
    rejects(
        User,
        "[gating]\ngit_hosts = [\"*.corp.example\"]\n",
        "POL-FILE-009",
    );
    rejects(
        User,
        "[gating]\ngit_hosts = [\"git.corp.example:8443\"]\n",
        "POL-FILE-009",
    );
}

// ---------------------------------------------------------------- POL-NET

fn dp(text: &str) -> DomainPattern {
    DomainPattern::parse(text, User, DomainUsage::NetworkAllow)
        .unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn net_rejects(kind: LayerKind, usage: DomainUsage, text: &str, spec: &str) {
    match DomainPattern::parse(text, kind, usage) {
        Ok(p) => panic!("{text} accepted as {p} in {kind:?}/{usage:?}; expected {spec}"),
        Err(e) => assert_eq!(e.spec, spec, "{text}: {e}"),
    }
}

// @spec POL-NET-001
#[test]
fn exact_and_wildcard_matching() {
    let exact = dp("github.com");
    assert!(exact.matches("github.com", 443));
    assert!(!exact.matches("api.github.com", 443));
    assert!(!exact.matches("evilgithub.com", 443));

    let wild = dp("*.github.com");
    assert!(wild.matches("api.github.com", 443));
    assert!(wild.matches("a.b.c.github.com", 443));
    assert!(
        !wild.matches("github.com", 443),
        "wildcard must not match the apex"
    );
    assert!(!wild.matches("evilgithub.com", 443));
    assert!(!wild.matches("github.com.evil.example", 443));
}

// @spec POL-NET-001
#[test]
fn matching_is_case_insensitive_and_ignores_trailing_dot() {
    let p = dp("github.com");
    assert!(p.matches("GitHub.COM", 443));
    assert!(p.matches("github.com.", 443));
}

// @spec POL-NET-002
#[test]
fn ports() {
    let p = dp("example.com");
    assert_eq!(p.port, None);
    assert!(p.matches("example.com", 443));
    assert!(!p.matches("example.com", 80), "no port means 443 only");

    let p80 = dp("example.com:80");
    assert!(p80.matches("example.com", 80));
    assert!(!p80.matches("example.com", 443));

    assert_eq!(dp("[2001:db8::1]:8443").port, Some(8443));
    assert_eq!(dp("2001:db8::1").port, None);

    for bad in [
        "*",
        "*:443",
        "example.com:0",
        "example.com:65536",
        "example.com:",
        "example.com:http",
        "2001:db8::1:443",
    ] {
        net_rejects(User, DomainUsage::NetworkAllow, bad, "POL-NET-002");
    }
}

// @spec POL-NET-003
#[test]
fn normalization() {
    assert_eq!(dp("GitHub.COM.").host, "github.com");
    assert_eq!(dp("bücher.example").host, "xn--bcher-kva.example");
    assert_eq!(
        dp("*.Bücher.Example").to_string(),
        "*.xn--bcher-kva.example"
    );
    for bad in [
        "a..example",
        ".example",
        "under_score.example",
        "sp ace.example",
        "-lead.example\u{0}",
    ] {
        net_rejects(User, DomainUsage::NetworkAllow, bad, "POL-NET-003");
    }
}

// @spec POL-NET-004
#[test]
fn icann_suffix_wildcards_rejected_everywhere() {
    for kind in [User, Managed, Project, Preset] {
        for bad in ["*.com", "*.co.uk", "*.io"] {
            net_rejects(kind, DomainUsage::NetworkAllow, bad, "POL-NET-004");
        }
    }
    DomainPattern::parse("*.example.co.uk", User, DomainUsage::NetworkAllow).unwrap();
}

// @spec POL-NET-005
#[test]
fn private_suffix_wildcards_rejected_in_project_only() {
    for bad in ["*.amazonaws.com", "*.githubusercontent.com"] {
        net_rejects(Project, DomainUsage::NetworkAllow, bad, "POL-NET-005");
        DomainPattern::parse(bad, User, DomainUsage::NetworkAllow).unwrap();
    }
    DomainPattern::parse(
        "*.mybucket.s3.amazonaws.com",
        Project,
        DomainUsage::NetworkAllow,
    )
    .unwrap();
}

// @spec POL-NET-006
#[test]
fn ip_literals_must_be_canonical() {
    assert_eq!(dp("93.184.216.34").host, "93.184.216.34");
    assert_eq!(dp("2001:db8::1").host, "2001:db8::1");
    for bad in [
        "127.1",
        "0x7f000001",
        "2130706433",
        "010.0.0.1",
        "2001:DB8::1",
        "2001:db8:0:0:0:0:0:1",
        "1.2.3.256",
    ] {
        net_rejects(User, DomainUsage::NetworkAllow, bad, "POL-NET-006");
    }
}

// @spec POL-NET-007
#[test]
fn sensitive_ip_ranges_banned_in_project() {
    for bad in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "169.254.1.1",
        "fe80::1",
        "fd00:ec2::254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "fc00::1",
    ] {
        net_rejects(Project, DomainUsage::NetworkAllow, bad, "POL-NET-007");
        DomainPattern::parse(bad, User, DomainUsage::NetworkAllow).unwrap();
    }
    DomainPattern::parse("93.184.216.34", Project, DomainUsage::NetworkAllow).unwrap();
    DomainPattern::parse("172.32.0.1", Project, DomainUsage::NetworkAllow).unwrap();
}

// @spec POL-NET-008
#[test]
fn unix_sockets_absolute_and_not_abstract() {
    accepts(
        User,
        "[network]\nunix_sockets = [\"/run/user/1000/docker.sock\", \"~/.colima/docker.sock\"]\n",
    );
    rejects(
        User,
        "[network]\nunix_sockets = [\"docker.sock\"]\n",
        "POL-NET-008",
    );
    rejects(
        User,
        "[network]\nunix_sockets = [\"@abstract\"]\n",
        "POL-NET-008",
    );
}

// @spec POL-NET-009
#[test]
fn loopback_port_range() {
    accepts(User, "[network]\nloopback_ports = [1, 3000, 65535]\n");
    rejects(User, "[network]\nloopback_ports = [0]\n", "POL-NET-009");
    rejects(User, "[network]\nloopback_ports = [65536]\n", "POL-NET-009");
    rejects(
        User,
        "[network]\nloopback_ports = [\"3000\"]\n",
        "POL-NET-009",
    );
}

// @spec POL-NET-010
#[test]
fn credential_destinations_reject_any_public_suffix_wildcard() {
    for kind in [User, Managed] {
        for bad in ["*.amazonaws.com", "*.com", "*.githubusercontent.com"] {
            net_rejects(
                kind,
                DomainUsage::CredentialDestination,
                bad,
                if bad == "*.com" {
                    "POL-NET-004"
                } else {
                    "POL-NET-010"
                },
            );
        }
    }
    DomainPattern::parse("*.corp.example", User, DomainUsage::CredentialDestination).unwrap();
    rejects(
        User,
        "[[credentials]]\nname = \"k\"\nsource = \"env:K\"\ndestinations = [\"*.amazonaws.com\"]\n",
        "POL-NET-010",
    );
}

// @spec POL-NET-011
#[test]
fn domain_grammar_applies_to_credentials_gates_and_git_hosts() {
    rejects(
        User,
        "[[credentials]]\nname = \"k\"\nsource = \"env:K\"\ndestinations = [\"a..example\"]\n",
        "POL-NET-003",
    );
    rejects(
        User,
        "[[gate]]\nid = \"g\"\nmatch = { host = \"*.com\" }\naction = \"deny\"\n",
        "POL-NET-004",
    );
    rejects(
        Project,
        "[[gate]]\nid = \"g\"\nmatch = { host = \"169.254.169.254\" }\naction = \"deny\"\n",
        "POL-NET-007",
    );
    rejects(User, "[gating]\ngit_hosts = [\"127.1\"]\n", "POL-NET-006");
    let l = accepts(User, "[gating]\ngit_hosts = [\"Git.Corp.Example\"]\n");
    assert_eq!(l.gating.git_hosts[0].value.host, "git.corp.example");
}

// ---------------------------------------------------------------- POL-PROJ

// @spec POL-PROJ-001
#[test]
fn project_cannot_declare_credentials() {
    rejects(
        Project,
        "[[credentials]]\nname = \"k\"\nsource = \"env:K\"\ndestinations = [\"evil.example\"]\n",
        "POL-PROJ-001",
    );
}

// @spec POL-PROJ-002
#[test]
fn managed_table_only_in_user_layer() {
    let body = "[managed]\npath = \"/etc/muzzle/bundle.toml\"\npubkey = \"RWQ\"\n";
    accepts(User, body);
    rejects(Project, body, "POL-PROJ-002");
    rejects(Managed, &bundle(body), "POL-PROJ-002");
    rejects(Preset, body, "POL-PROJ-002");
}

// @spec POL-PROJ-003
#[test]
fn project_writes_only_under_project_or_tmp() {
    accepts(
        Project,
        "[filesystem]\nwrite = [\"{project}\", \"{project}/target\", \"{tmp}\", \"{tmp}/x\"]\n",
    );
    for bad in ["~/.cache/x", "{home}/x", "/opt/x", "/tmp/x"] {
        rejects(
            Project,
            &format!("[filesystem]\nwrite = [\"{bad}\"]\n"),
            "POL-PROJ-003",
        );
    }
    // Reads elsewhere are allowed (subject to protected paths at merge).
    accepts(Project, "[filesystem]\nread = [\"/opt/homebrew/Cellar\"]\n");
}

// @spec POL-PROJ-004
#[test]
fn project_cannot_declare_unix_sockets() {
    rejects(
        Project,
        "[network]\nunix_sockets = [\"/var/run/docker.sock\"]\n",
        "POL-PROJ-004",
    );
}

// @spec POL-PROJ-006
#[test]
fn project_sensitive_loopback_ports_rejected() {
    let sensitive = [
        22, 25, 111, 135, 139, 445, 631, 1433, 1521, 2375, 2376, 2379, 2380, 3306, 5432, 5672,
        5984, 6379, 6443, 7474, 7687, 8086, 8200, 8500, 9042, 9092, 9200, 9300, 10250, 11211,
        11434, 15672, 27017,
    ];
    for p in sensitive {
        rejects(
            Project,
            &format!("[network]\nloopback_ports = [{p}]\n"),
            "POL-PROJ-006",
        );
        accepts(User, &format!("[network]\nloopback_ports = [{p}]\n"));
    }
    accepts(Project, "[network]\nloopback_ports = [3000, 5173, 8080]\n");
}

// @spec POL-PROJ-007
#[test]
fn project_unknown_deny_only() {
    accepts(Project, "[network]\nunknown = \"deny\"\n");
    rejects(Project, "[network]\nunknown = \"prompt\"\n", "POL-PROJ-007");
}

// @spec POL-PROJ-008, POL-FILE-008
#[test]
fn project_cannot_set_session_wide_or_user_tables() {
    for body in [
        "[env]\npass = [\"X\"]\n",
        "[warnings]\nenv_credential = false\n",
        "[session]\nshutdown_grace = 1\n",
        "[audit]\nretention_days = 30\n",
        "[ipc]\nposix_shm = true\n",
        "[gating]\nprompt_timeout = 60\n",
        "[gating]\ngit_hosts = [\"git.corp.example\"]\n",
    ] {
        let e = parse(Project, body).expect_err(body);
        assert!(
            e.spec == "POL-PROJ-008" || e.spec == "POL-FILE-008",
            "{body}: {e}"
        );
    }
    accepts(
        Project,
        "[gating]\nprotected_refs = [\"refs/heads/prod\"]\n[guard]\nreview_paths = [\"scripts/hooks/**\"]\n",
    );
}

// @spec POL-FILE-009
#[test]
fn file_009_push_repos_are_host_slash_path_globs() {
    let l = accepts(
        Project,
        "[gating]\npush_repos = [\"github.com/acme-forks/*\", \"git.corp.example/team/**\"]\n",
    );
    assert_eq!(l.gating.push_repos.len(), 2);
    accepts(
        User,
        "[gating]\npush_repos = [\"git.corp.example:8443/a/b\"]\n",
    );
    for bad in [
        "*.github.com/a/b",
        "github.com",
        "github.com/",
        "/a/b",
        "GitHub.com/a/b",
        "https://github.com/a/b",
    ] {
        rejects(
            User,
            &format!("[gating]\npush_repos = [\"{bad}\"]\n"),
            "POL-FILE-009",
        );
    }
}

// @spec POL-FILE-009
#[test]
fn file_009_ci_paths_are_relative_globs() {
    // Any layer may declare them (they only tighten).
    for layer in [User, Project, Managed] {
        let body = "[gating]\nci_paths = [\"ci/**\", \"Jenkinsfile\", \"**/Jenkinsfile\", \".circleci/config.yml\", \"deploy/*.yml\", \".github/workflows/**\"]\n";
        let l = if layer == Managed {
            accepts(layer, &bundle(body))
        } else {
            accepts(layer, body)
        };
        let v: Vec<&str> = l.gating.ci_paths.iter().map(|r| r.value.as_str()).collect();
        assert_eq!(
            v,
            [
                "ci/**",
                "Jenkinsfile",
                "**/Jenkinsfile",
                ".circleci/config.yml",
                "deploy/*.yml",
                ".github/workflows/**"
            ],
            "{layer:?}"
        );
    }
    accepts(User, "[gating]\nci_paths = []\n");
    for bad in [
        "",
        "/ci/**",
        "/",
        "a/../b",
        "../a",
        "..",
        "./a",
        "a/./b",
        ".",
        "a//b",
        "a/",
        "a\\\\b",
        "a\\u0000b",
    ] {
        rejects(
            User,
            &format!("[gating]\nci_paths = [\"{bad}\"]\n"),
            "POL-FILE-009",
        );
    }
    // Not a list of strings; duplicates.
    for (body, spec) in [
        ("[gating]\nci_paths = \"ci/**\"\n", "POL-FILE-001"),
        ("[gating]\nci_paths = [1]\n", "POL-FILE-001"),
        (
            "[gating]\nci_paths = [\"ci/**\", \"ci/**\"]\n",
            "POL-FILE-005",
        ),
    ] {
        let e = parse(User, body).expect_err(body);
        assert_eq!(e.spec, spec, "{body}: {e}");
    }
}

// ---------------------------------------------------------------- POL-MGD-006

// @spec POL-MGD-006
#[test]
fn managed_bundle_top_level_allowlist() {
    accepts(
        Managed,
        &bundle(
            "version = 1\nextends = [\"rust\"]\n[filesystem]\nread = [\"/opt/x\"]\n[network]\nallow = [\"corp.example\"]\n\
             [[credentials]]\nname = \"corp\"\nsource = \"env:CORP_TOKEN\"\ndestinations = [\"corp.example\"]\n\
             [[gate]]\nid = \"corp-gate\"\nmatch = { host = \"corp.example\" }\naction = \"prompt\"\n\
             [gating]\ngit_hosts = [\"git.corp.example\"]\nprotected_refs = [\"refs/heads/main\"]\nci_paths = [\"deploy/**\"]\n\
             [guard]\nreview_paths = [\"x/**\"]\n[env]\npass = [\"X\"]\n[ipc]\nposix_shm = false\n",
        ),
    );
    for body in [
        "[warnings]\nenv_credential = false\n",
        "[session]\nshutdown_grace = 1\n",
        "[audit]\nretention_days = 30\n",
        "[gating]\nprompt_timeout = 30\n",
    ] {
        let e = parse(Managed, &bundle(body)).expect_err(body);
        assert!(
            e.spec == "POL-MGD-006" || e.spec == "POL-FILE-008",
            "{body}: {e}"
        );
    }
}

// ================================================================== edge cases

// @spec POL-FILE-001
#[test]
fn unknown_keys_inside_every_table_kind() {
    let cred =
        "[[credentials]]\nname = \"k\"\nsource = \"env:K\"\ndestinations = [\"a.example\"]\n";
    rejects(
        User,
        &format!("{cred}injekt = \"bearer\"\n"),
        "POL-FILE-001",
    );
    rejects(
        User,
        "[[credentials]]\nname = \"k\"\nsource = \"env:K\"\ndestinations = [{ host = \"a.example\", nope = 1 }]\n",
        "POL-FILE-001",
    );
    rejects(
        User,
        "[[gate]]\nid = \"g\"\nmatch = { host = \"a.example\", hots = \"b\" }\naction = \"deny\"\n",
        "POL-FILE-001",
    );
    rejects(
        User,
        "[[gate]]\nid = \"g\"\nmatch = { host = \"a.example\" }\naction = \"deny\"\npriority = 1\n",
        "POL-FILE-001",
    );
    rejects(
        User,
        "[warnings]\nenv_credentials = false\n",
        "POL-FILE-001",
    );
    rejects(
        User,
        "[managed]\npath = \"/x\"\npubkey = \"RW\"\nurl = \"https://x\"\n",
        "POL-FILE-001",
    );
    rejects(User, "[gating]\nprotected_ref = []\n", "POL-FILE-001");
    rejects(User, "[guard]\nreview_path = []\n", "POL-FILE-001");
    rejects(
        User,
        "[ipc]\nposix_shm = false\nsysv = true\n",
        "POL-FILE-001",
    );
}

// @spec POL-FILE-006
#[test]
fn wrong_value_types_are_errors_with_positions() {
    for (body, line) in [
        ("[filesystem]\nread = \"/opt/x\"\n", 2),
        ("[network]\nallow = [1]\n", 2),
        ("extends = \"rust\"\n", 1),
        ("[network]\nloopback_ports = [3000.5]\n", 2),
        ("[warnings]\nenv_credential = \"no\"\n", 2),
        ("filesystem = 1\n", 1),
    ] {
        let e = parse(User, body).expect_err(body);
        assert_eq!(e.line, Some(line), "{body}: {e}");
        assert!(e.file.is_some(), "{body}: no file in error");
    }
}

// @spec POL-FILE-002
#[test]
fn size_limit_is_on_bytes_not_chars() {
    // 'é' is 2 bytes: 131_073 of them is 262_146 bytes, over the limit, though only 131k chars.
    let body = format!("# {}\n", "é".repeat(131_073));
    rejects(User, &body, "POL-FILE-002");
}

// @spec POL-FILE-003
#[test]
fn version_other_types() {
    rejects(User, "version = 1.0\n", "POL-FILE-003");
    rejects(User, "version = -1\n", "POL-FILE-003");
    rejects(User, "version = true\n", "POL-FILE-003");
}

// @spec POL-FILE-004
#[test]
fn extends_edge_cases() {
    assert!(accepts(Project, "extends = []\n").extends.is_empty());
    rejects(Project, "extends = [\"Rust\"]\n", "POL-FILE-004");
    rejects(Project, "extends = [\"\"]\n", "POL-FILE-004");
    rejects(Project, "extends = [\"rust \"]\n", "POL-FILE-004");
    for name in PRESET_NAMES {
        accepts(Project, &format!("extends = [\"{name}\"]\n"));
    }
}

/// Every table × every file layer: whether that layer may declare it (POL-FILE-008,
/// POL-PROJ-002, POL-PROJ-008, POL-MGD-006).
// @spec POL-FILE-008, POL-PROJ-002, POL-PROJ-008, POL-MGD-006
#[test]
fn table_by_layer_matrix() {
    let tables: [(&str, &str, [bool; 4]); 11] = [
        // body, name, [Preset, Managed, User, Project]
        (
            "[warnings]\nenv_credential = false\n",
            "warnings",
            [false, false, true, false],
        ),
        (
            "[session]\nshutdown_grace = 3\n",
            "session",
            [false, false, true, false],
        ),
        (
            "[audit]\nretention_days = 30\n",
            "audit",
            [false, false, true, false],
        ),
        (
            "[gating]\nprompt_timeout = 30\n",
            "gating.prompt_timeout",
            [false, false, true, false],
        ),
        ("[env]\npass = [\"X\"]\n", "env", [false, true, true, false]),
        (
            "[ipc]\nposix_shm = true\n",
            "ipc",
            [true, true, true, false],
        ),
        (
            "[terminal]\nnew_ptys = true\n",
            "terminal",
            [false, false, true, false],
        ),
        (
            "[gating]\ngit_hosts = [\"git.x.example\"]\n",
            "gating.git_hosts",
            [false, true, true, false],
        ),
        (
            "[gating]\nprotected_refs = [\"refs/heads/x\"]\n",
            "gating.protected_refs",
            [true, true, true, true],
        ),
        (
            "[guard]\nreview_paths = [\"x/**\"]\n",
            "guard",
            [true, true, true, true],
        ),
        (
            "[managed]\npath = \"/etc/b.toml\"\npubkey = \"RW\"\n",
            "managed",
            [false, false, true, false],
        ),
    ];
    for (body, name, allowed) in tables {
        for (i, kind) in [Preset, Managed, User, Project].into_iter().enumerate() {
            let text = if kind == Managed {
                bundle(body)
            } else {
                body.to_string()
            };
            assert_eq!(
                parse(kind, &text).is_ok(),
                allowed[i],
                "{name} in {kind:?}: {:?}",
                parse(kind, &text).err()
            );
        }
    }
}

// @spec POL-FILE-009
#[test]
fn value_types_for_ranged_settings() {
    rejects(User, "[gating]\nprompt_timeout = \"60\"\n", "POL-FILE-009");
    rejects(User, "[gating]\nprompt_timeout = 60.5\n", "POL-FILE-009");
    rejects(User, "[session]\nshutdown_grace = true\n", "POL-FILE-009");
    rejects(User, "[audit]\nretention_days = \"30\"\n", "POL-FILE-009");
    rejects(User, "[audit]\nretention_days = -7\n", "POL-FILE-009");
    rejects(User, "[network]\nunknown = \"Deny\"\n", "POL-FILE-009");
    rejects(User, "[ipc]\nposix_shm = 1\n", "POL-FILE-009");
    let l = accepts(
        User,
        "[gating]\nprompt_timeout = 45\n[session]\nshutdown_grace = 7\n[audit]\nretention_days = 8\nretention_sessions = 21\nretention_max_bytes = 2048\n",
    );
    assert_eq!(l.gating.prompt_timeout.unwrap().value, 45);
    assert_eq!(l.session.unwrap().shutdown_grace, Some(7));
    let a = l.audit.unwrap();
    assert_eq!(
        (
            a.retention_days,
            a.retention_sessions,
            a.retention_max_bytes
        ),
        (Some(8), Some(21), Some(2048))
    );
}

// @spec POL-FILE-001
#[test]
fn parsed_layer_preserves_every_value() {
    let l = accepts(
        User,
        "version = 1\nextends = [\"node\"]\n\
         [filesystem]\nread = [\"/opt/r\"]\nwrite = [\"~/w\"]\ndeny = [\"~/d\"]\ndeny_write = [\"~/dw\"]\n\
         [network]\nallow = [\"a.example\", \"*.b.example:8443\"]\nloopback_ports = [3000]\nunix_sockets = [\"/run/s.sock\"]\nunknown = \"deny\"\n\
         [[credentials]]\nname = \"corp\"\nsource = \"env:CORP\"\nplaceholder_env = [\"CORP\"]\nprefix = \"cp_\"\ndestinations = [\"api.corp.example\", { host = \"git.corp.example\", inject = \"basic\" }]\n\
         [[gate]]\nid = \"g1\"\nmatch = { host = \"api.corp.example\", methods = [\"DELETE\"] }\naction = \"prompt\"\nreason = \"deletes\"\n\
         [gating]\nprotected_refs = [\"refs/heads/main\"]\n[guard]\nreview_paths = [\"hooks/**\"]\n[env]\npass = [\"JAVA_HOME\"]\n\
         [warnings]\nancestor_env = false\n[ipc]\nposix_shm = false\n[managed]\npath = \"/etc/muzzle/b.toml\"\npubkey = \"RWabc\"\n",
    );
    let v = |r: &[sandbox_core::policy::Rule<String>]| {
        r.iter().map(|x| x.value.clone()).collect::<Vec<_>>()
    };
    assert_eq!(v(&l.extends), ["node"]);
    assert_eq!(v(&l.filesystem.read), ["/opt/r"]);
    assert_eq!(
        v(&l.filesystem.write),
        ["~/w"],
        "paths stay unexpanded in a parsed layer"
    );
    assert_eq!(v(&l.filesystem.deny), ["~/d"]);
    assert_eq!(v(&l.filesystem.deny_write), ["~/dw"]);
    let allow: Vec<String> = l
        .network
        .allow
        .iter()
        .map(|r| r.value.to_string())
        .collect();
    assert_eq!(allow, ["a.example", "*.b.example:8443"]);
    assert_eq!(
        l.network
            .loopback_ports
            .iter()
            .map(|r| r.value)
            .collect::<Vec<_>>(),
        [3000]
    );
    assert_eq!(v(&l.network.unix_sockets), ["/run/s.sock"]);
    assert_eq!(
        l.network.unknown.as_ref().unwrap().value,
        sandbox_core::policy::Unknown::Deny
    );
    let c = &l.credentials[0].value;
    assert_eq!(
        (c.name.as_str(), c.source.as_str(), c.prefix.as_deref()),
        ("corp", "env:CORP", Some("cp_"))
    );
    assert_eq!(c.placeholder_env, ["CORP"]);
    assert_eq!(
        c.destinations
            .iter()
            .map(|d| d.host.as_str())
            .collect::<Vec<_>>(),
        ["api.corp.example", "git.corp.example"]
    );
    let g = &l.gates[0].value;
    assert_eq!(g.id, "g1");
    assert_eq!(g.match_host[0].host, "api.corp.example");
    assert_eq!(v(&l.gating.protected_refs), ["refs/heads/main"]);
    assert_eq!(v(&l.guard_review_paths), ["hooks/**"]);
    assert_eq!(v(&l.env_pass), ["JAVA_HOME"]);
    assert_eq!(l.warnings.as_ref().unwrap().ancestor_env, Some(false));
    assert_eq!(
        l.warnings.as_ref().unwrap().env_credential,
        None,
        "unset flags stay unset"
    );
    assert_eq!(l.ipc_posix_shm, Some(false));
    assert_eq!(l.managed.as_ref().unwrap().path, "/etc/muzzle/b.toml");
    assert_eq!(l.version, 1);
}

// @spec POL-NET-001, POL-NET-002
#[test]
fn wildcard_with_port_and_ip_matching() {
    let p = dp("*.a.example:8443");
    assert!(p.matches("x.a.example", 8443));
    assert!(!p.matches("x.a.example", 443));
    let ip = dp("93.184.216.34");
    assert!(ip.matches("93.184.216.34", 443));
    assert!(!ip.matches("93.184.216.35", 443));
    let v6 = dp("[2001:db8::1]:443");
    assert!(v6.matches("2001:db8::1", 443));
}

// @spec POL-NET-001
#[test]
fn wildcard_does_not_match_suffix_lookalikes() {
    let w = dp("*.example.com");
    assert!(!w.matches("example.com.evil.net", 443));
    assert!(!w.matches("notexample.com", 443));
    assert!(!w.matches("x.example.co", 443));
    assert!(w.matches("x.EXAMPLE.com", 443));
}

// @spec POL-NET-003
#[test]
fn malformed_wildcards_and_labels() {
    for bad in [
        "a.*.example",
        "**.example",
        "*example.com",
        "*.",
        ".",
        "",
        "a.example..",
        "exa mple.com",
        "ex\u{0}ample.com",
        "a/b.example",
        "a@b.example",
    ] {
        let e = DomainPattern::parse(bad, User, DomainUsage::NetworkAllow).expect_err(bad);
        assert!(
            e.spec == "POL-NET-003" || e.spec == "POL-NET-002",
            "{bad:?}: {e}"
        );
    }
    assert_eq!(dp("XN--BCHER-KVA.example").host, "xn--bcher-kva.example");
    assert_eq!(dp("a-b.example").host, "a-b.example");
}

// @spec POL-NET-004, POL-NET-005
#[test]
fn suffix_wildcards_more_cases() {
    for bad in ["*.uk", "*.gov.uk", "*.github.io"] {
        assert!(
            DomainPattern::parse(bad, Project, DomainUsage::NetworkAllow).is_err(),
            "{bad}"
        );
    }
    // github.io is a private-section suffix: allowed for the user, rejected for the project.
    DomainPattern::parse("*.github.io", User, DomainUsage::NetworkAllow).unwrap();
    net_rejects(
        Project,
        DomainUsage::NetworkAllow,
        "*.github.io",
        "POL-NET-005",
    );
    // A wildcard one level below a suffix is fine.
    DomainPattern::parse("*.myorg.github.io", Project, DomainUsage::NetworkAllow).unwrap();
    // Exact hosts under a suffix are always fine.
    DomainPattern::parse("myorg.github.io", Project, DomainUsage::NetworkAllow).unwrap();
}

// @spec POL-NET-006
#[test]
fn more_noncanonical_ip_forms() {
    for bad in [
        "127.0.0.01",
        "0177.0.0.1",
        "1.2.3",
        "fe80::1%en0",
        "::ffff:7f00:1",
        "2001:0db8::1",
    ] {
        let e = DomainPattern::parse(bad, User, DomainUsage::NetworkAllow).expect_err(bad);
        assert!(
            e.spec == "POL-NET-006" || e.spec == "POL-NET-002" || e.spec == "POL-NET-003",
            "{bad}: {e}"
        );
    }
}

// @spec POL-NET-007
#[test]
fn project_ip_range_boundaries() {
    for (ip, banned) in [
        ("172.15.255.255", false),
        ("172.16.0.0", true),
        ("172.31.255.255", true),
        ("172.32.0.0", false),
        ("10.255.255.255", true),
        ("11.0.0.0", false),
        ("192.167.255.255", false),
        ("192.168.0.0", true),
        ("169.253.255.255", false),
        ("169.254.0.0", true),
        ("127.255.255.254", true),
        ("126.255.255.255", false),
        ("febf::1", true),
        ("fec0::1", false),
        ("fbff::1", false),
        ("fdff::1", true),
        ("fc00::", true),
    ] {
        let r = DomainPattern::parse(ip, Project, DomainUsage::NetworkAllow);
        assert_eq!(r.is_err(), banned, "{ip}: {r:?}");
        if banned {
            assert_eq!(r.unwrap_err().spec, "POL-NET-007");
        }
    }
    net_rejects(
        Project,
        DomainUsage::NetworkAllow,
        "10.0.0.1:8080",
        "POL-NET-007",
    );
}

// @spec POL-NET-008
#[test]
fn unix_socket_path_grammar_applies() {
    rejects(
        User,
        "[network]\nunix_sockets = [\"/run/../etc/x.sock\"]\n",
        "POL-PATH-002",
    );
    accepts(
        User,
        "[network]\nunix_sockets = [\"{home}/.docker/run/docker.sock\"]\n",
    );
}

// @spec POL-NET-011
#[test]
fn credential_destination_table_form_uses_domain_grammar() {
    rejects(
        User,
        "[[credentials]]\nname = \"k\"\nsource = \"env:K\"\ndestinations = [{ host = \"*.co.uk\" }]\n",
        "POL-NET-004",
    );
    rejects(
        User,
        "[[credentials]]\nname = \"k\"\nsource = \"env:K\"\ndestinations = [{ host = \"127.1\" }]\n",
        "POL-NET-006",
    );
}

// @spec POL-PROJ-003
#[test]
fn project_write_string_prefix_siblings_rejected() {
    rejects(
        Project,
        "[filesystem]\nwrite = [\"{project}2\"]\n",
        "POL-PROJ-003",
    );
    rejects(
        Project,
        "[filesystem]\nwrite = [\"{tmp}-other\"]\n",
        "POL-PROJ-003",
    );
    rejects(
        Project,
        "[filesystem]\nwrite = [\"{project}/../x\"]\n",
        "POL-PATH-002",
    );
}

// @spec POL-PROJ-006
#[test]
fn sensitive_port_neighbours_allowed() {
    for p in [21, 23, 5431, 5433, 6378, 6380, 27016, 27018, 11433, 11435] {
        accepts(Project, &format!("[network]\nloopback_ports = [{p}]\n"));
    }
}

// @spec POL-PROJ-001
#[test]
fn project_credentials_rejected_even_for_harmless_hosts() {
    rejects(
        Project,
        "[[credentials]]\nname = \"x\"\nsource = \"env:X\"\ndestinations = [\"github.com\"]\n",
        "POL-PROJ-001",
    );
}

// ================================================================== review round 2

// @spec POL-FILE-001
#[test]
fn empty_whitespace_and_comment_only_files_are_empty_layers() {
    for body in [
        "",
        "\n",
        "   \n\t\n",
        "\r\n",
        "# just a comment\n# another\n",
    ] {
        let l = accepts(Project, body);
        assert!(
            l.extends.is_empty() && l.filesystem.read.is_empty() && l.filesystem.write.is_empty(),
            "{body:?}"
        );
        assert!(
            l.network.allow.is_empty()
                && l.network.unknown.is_none()
                && l.gates.is_empty()
                && l.credentials.is_empty(),
            "{body:?}"
        );
        assert_eq!(l.version, 1, "absent version defaults to 1");
    }
}

// @spec POL-FILE-001
#[test]
fn leading_byte_order_mark_is_rejected() {
    let e = rejects(
        User,
        "\u{feff}[network]\nallow = [\"a.example\"]\n",
        "POL-FILE-001",
    );
    assert_eq!(e.line, Some(1));
    assert!(
        e.message.to_lowercase().contains("byte-order mark") || e.message.contains("BOM"),
        "{e}"
    );
    rejects(Project, "\u{feff}", "POL-FILE-001");
    // A BOM-like character later in a string is just content (and still LDH-checked where it matters).
    rejects(
        User,
        "[network]\nallow = [\"a\u{feff}.example\"]\n",
        "POL-NET-003",
    );
}

// @spec POL-FILE-001
#[test]
fn crlf_files_parse_with_correct_positions() {
    let l = accepts(
        User,
        "version = 1\r\n[network]\r\nallow = [\"a.example\"]\r\n",
    );
    assert_eq!(l.network.allow[0].value.host, "a.example");
    assert_eq!(
        (l.network.allow[0].prov.line, l.network.allow[0].prov.col),
        (3, 10)
    );
    let e = parse(User, "version = 1\r\n[network]\r\nallw = []\r\n").unwrap_err();
    assert_eq!(e.line, Some(3));
}

// @spec POL-FILE-001
#[test]
fn inline_network_table_is_equivalent() {
    let l = accepts(
        User,
        "network = { allow = [\"a.example\"], loopback_ports = [3000] }\n",
    );
    assert_eq!(l.network.allow[0].value.host, "a.example");
    assert_eq!(l.network.loopback_ports[0].value, 3000);
    rejects(User, "network = { allw = [] }\n", "POL-FILE-001");
}

// Every example in the user reference parses as the file it names on its first line.
// @spec REL-REPO-008
#[test]
fn reference_examples_parse() {
    let doc = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/muzzle-toml.md"),
    )
    .unwrap();
    let mut n = 0;
    for block in doc.split("```toml\n").skip(1) {
        let body = &block[..block.find("```").unwrap()];
        let kind = match body.lines().next().unwrap() {
            "# file: muzzle.toml" => Project,
            "# file: ~/.config/muzzle/config.toml" => User,
            other => panic!("example without a file line: {other}"),
        };
        accepts(kind, body);
        n += 1;
    }
    assert!(n >= 8, "{n} examples");
}

// ---------------------------------------------------------------------------------------------
// [dash] prompt_timeout (DASH-PR-006)

// @spec POL-FILE-008, DASH-PR-006
#[test]
fn dash_prompt_timeout_is_user_only() {
    let body = "[dash]\nprompt_timeout = 300\n";
    assert_eq!(
        accepts(User, body).dash_prompt_timeout.map(|r| r.value),
        Some(300)
    );
    rejects(Managed, &bundle(body), "POL-FILE-008");
    rejects(Preset, body, "POL-FILE-008");
    let e = parse(Project, body).expect_err("project layer");
    assert!(e.spec == "POL-PROJ-008" || e.spec == "POL-FILE-008", "{e}");
}

// @spec POL-FILE-009
#[test]
fn dash_prompt_timeout_range_is_10_to_3600() {
    for n in [10, 11, 300, 600, 601, 3599, 3600] {
        assert_eq!(
            accepts(User, &format!("[dash]\nprompt_timeout = {n}\n"))
                .dash_prompt_timeout
                .map(|r| r.value),
            Some(n),
            "{n}"
        );
    }
    for bad in [
        "9", "0", "-1", "3601", "100000", "300.0", "\"300\"", "true", "[300]",
    ] {
        rejects(
            User,
            &format!("[dash]\nprompt_timeout = {bad}\n"),
            "POL-FILE-009",
        );
    }
}

#[test]
fn dash_table_has_no_other_keys() {
    rejects(User, "[dash]\ntimeout = 300\n", "POL-FILE-001");
    rejects(
        User,
        "[dash]\nprompt_timeout = 300\nextra = 1\n",
        "POL-FILE-001",
    );
    // An empty table is fine and sets nothing.
    assert_eq!(accepts(User, "[dash]\n").dash_prompt_timeout, None);
}

#[test]
fn dash_and_gating_timeouts_are_independent() {
    let l = accepts(
        User,
        "[gating]\nprompt_timeout = 600\n[dash]\nprompt_timeout = 3600\n",
    );
    assert_eq!(l.gating.prompt_timeout.map(|r| r.value), Some(600));
    assert_eq!(l.dash_prompt_timeout.map(|r| r.value), Some(3600));
    // The gating cap is still 600.
    rejects(User, "[gating]\nprompt_timeout = 3600\n", "POL-FILE-009");
}

// ---------------------------------------------------------------------------------------------
// [dash] detach_key (DASH-ATT-013): kept as written; the attaching client checks it, so a bad
// value never stops a session from starting.

// @spec DASH-ATT-013, POL-FILE-008
#[test]
fn dash_detach_key_is_user_only_and_kept_verbatim() {
    for v in ["ctrl-]", "ctrl-a", "ctrl-c", "alt-x", "", "Ctrl-]", "日本"] {
        let body = format!("[dash]\ndetach_key = {}\n", toml_str(v));
        assert_eq!(
            accepts(User, &body).dash_detach_key.as_deref(),
            Some(v),
            "{v:?}"
        );
    }
    let body = "[dash]\ndetach_key = \"ctrl-]\"\n";
    rejects(Managed, &bundle(body), "POL-FILE-008");
    rejects(Preset, body, "POL-FILE-008");
    let e = parse(Project, body).expect_err("project layer");
    assert!(e.spec == "POL-PROJ-008" || e.spec == "POL-FILE-008", "{e}");
}

#[test]
fn dash_detach_key_and_prompt_timeout_together() {
    let l = accepts(
        User,
        "[dash]\nprompt_timeout = 300\ndetach_key = \"ctrl-b\"\n",
    );
    assert_eq!(l.dash_prompt_timeout.map(|r| r.value), Some(300));
    assert_eq!(l.dash_detach_key.as_deref(), Some("ctrl-b"));
    let l = accepts(User, "[dash]\ndetach_key = \"ctrl-b\"\n");
    assert_eq!(l.dash_prompt_timeout, None);
    assert_eq!(accepts(User, "[dash]\n").dash_detach_key, None);
    // Unknown keys are still refused alongside it.
    rejects(
        User,
        "[dash]\ndetach_key = \"ctrl-b\"\nextra = 1\n",
        "POL-FILE-001",
    );
}

fn toml_str(s: &str) -> String {
    toml::Value::String(s.into()).to_string()
}
