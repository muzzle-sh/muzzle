//! CI definitions in a push (GATE-PUSH-022 to -031), the contents API (GATE-BI-004), what the
//! prompt, the refusal and the audit say (GATE-CH-008/009, GATE-MSG-003, GATE-PUSH-030), and
//! the session's push facts. Repositories are built with the git CLI; the implementation never
//! runs git.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command as Cmd, Stdio};
use std::time::{Duration, Instant};

use sandbox_core::gate::ci::{
    ADVERT_DECODED_LIMIT, AdvertBook, AdvertReader, AdvertStep, AdvertisedRef, BUILTIN_CI_PATHS,
    Base, Change, ChangeKind, CiLimits, EMPTY_TREE_SHA1, EMPTY_TREE_SHA256, Entry, Inspection,
    PushContext, Uninspectable, advert_target, audit_fields, ci_paths, contents_is_ci, inspect,
    is_ci_path, ng_action, ng_overrides, prompt_lines, request_facts, session_change_key,
};
use sandbox_core::gate::push::{Command, PushLedger, RepoId, WalkLimits, repo_from_url};
use sandbox_core::gate::{CiFacts, PushKind};
use sandbox_core::http::{BodyPrefix, Request};
use sandbox_core::policy::DomainPattern;
use serde_json::json;

// ---------------------------------------------------------------------------------------------
// Fixtures

/// A repository built with the git CLI.
struct Repo {
    _d: tempfile::TempDir,
    dir: PathBuf,
    hexlen: usize,
}

impl Repo {
    fn new() -> Repo {
        Repo::init(&["init", "-q", "-b", "main"], 40)
    }
    fn sha256() -> Repo {
        Repo::init(&["init", "-q", "-b", "main", "--object-format=sha256"], 64)
    }
    fn init(args: &[&str], hexlen: usize) -> Repo {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("w");
        std::fs::create_dir(&dir).unwrap();
        let r = Repo { _d: d, dir, hexlen };
        r.git(args);
        r
    }
    /// A fresh repository next to this one (for alternates and foreign objects).
    fn sibling(&self) -> Repo {
        Repo::new()
    }
    fn git(&self, args: &[&str]) -> String {
        self.git_in(args, None)
    }
    fn git_in(&self, args: &[&str], stdin: Option<&[u8]>) -> String {
        let mut c = Cmd::new("git");
        c.args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@e",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "gc.auto=0",
            "-c",
            "core.symlinks=true",
        ])
        .args(args)
        .current_dir(&self.dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", self.dir.parent().unwrap())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        if let Some(b) = stdin {
            ch.stdin.take().unwrap().write_all(b).unwrap();
        }
        let o = ch.wait_with_output().unwrap();
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    }
    fn write(&self, path: &str, content: &[u8]) -> &Repo {
        let p = self.dir.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let _ = std::fs::remove_file(&p);
        std::fs::write(p, content).unwrap();
        self
    }
    fn rm(&self, path: &str) -> &Repo {
        self.git(&["rm", "-rqf", "--", path]);
        self
    }
    fn symlink(&self, target: &str, path: &str) -> &Repo {
        let p = self.dir.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, p).unwrap();
        self
    }
    fn chmod_x(&self, path: &str) -> &Repo {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(self.dir.join(path), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        self
    }
    /// A submodule entry (gitlink) at `path` naming `commit`.
    fn gitlink(&self, path: &str, commit: &str) -> &Repo {
        let _ = self.git(&["rm", "-q", "--cached", "--ignore-unmatch", "--", path]);
        self.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{commit},{path}"),
        ]);
        self
    }
    fn commit(&self, msg: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", msg]);
        self.head()
    }
    /// Commit only what's staged (keeps gitlinks made with `gitlink`).
    fn commit_staged(&self, msg: &str) -> String {
        self.git(&["commit", "-q", "--allow-empty", "-m", msg]);
        self.head()
    }
    fn head(&self) -> String {
        self.git(&["rev-parse", "HEAD"])
    }
    fn rev(&self, spec: &str) -> String {
        self.git(&["rev-parse", spec])
    }
    fn blob(&self, commit: &str, path: &str) -> String {
        self.rev(&format!("{commit}:{path}"))
    }
    fn tree(&self, commit: &str) -> String {
        self.rev(&format!("{commit}^{{tree}}"))
    }
    fn gitdir(&self) -> PathBuf {
        self.dir.join(".git")
    }
    fn loose(&self, oid: &str) -> PathBuf {
        self.gitdir()
            .join("objects")
            .join(&oid[..2])
            .join(&oid[2..])
    }
    /// Write a loose object of `kind` with `data`, hashed correctly for this repository.
    fn write_loose(&self, kind: &str, data: &[u8]) -> String {
        let mut raw = format!("{kind} {}\0", data.len()).into_bytes();
        raw.extend_from_slice(data);
        let oid = if self.hexlen == 64 {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&raw))
        } else {
            use sha1::Digest;
            hex::encode(sha1::Sha1::digest(&raw))
        };
        let p = self.loose(&oid);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&raw).unwrap();
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, z.finish().unwrap()).unwrap();
        oid
    }
    /// A tree object from raw `(mode, name, oid)` entries, in the order given.
    fn raw_tree(&self, entries: &[(&str, &[u8], &str)]) -> String {
        let mut data = vec![];
        for (mode, name, oid) in entries {
            data.extend_from_slice(mode.as_bytes());
            data.push(b' ');
            data.extend_from_slice(name);
            data.push(0);
            data.extend_from_slice(&hex::decode(oid).unwrap());
        }
        self.write_loose("tree", &data)
    }
    /// A commit object for `tree` with `parents`.
    fn raw_commit(&self, tree: &str, parents: &[&str]) -> String {
        let mut s = format!("tree {tree}\n");
        for p in parents {
            s.push_str(&format!("parent {p}\n"));
        }
        s.push_str("author t <t@e> 0 +0000\ncommitter t <t@e> 0 +0000\n\nraw\n");
        self.write_loose("commit", s.as_bytes())
    }
    fn zero(&self) -> String {
        "0".repeat(self.hexlen)
    }
    /// Every loose object packed (with deltas), and the loose ones removed.
    fn pack(&self) {
        self.git(&["repack", "-adq", "--depth=50", "--window=50"]);
        self.git(&["prune-packed"]);
    }
    fn loose_count(&self) -> usize {
        let mut n = 0;
        for d in std::fs::read_dir(self.gitdir().join("objects")).unwrap() {
            let d = d.unwrap();
            let name = d.file_name();
            let name = name.to_string_lossy();
            if name.len() == 2 && name.chars().all(|c| c.is_ascii_hexdigit()) {
                n += std::fs::read_dir(d.path()).unwrap().count();
            }
        }
        n
    }
}

/// Replace a (read-only) object file's bytes.
fn overwrite(p: &std::path::Path, bytes: &[u8]) {
    let _ = std::fs::remove_file(p);
    std::fs::write(p, bytes).unwrap();
}

fn cmd(old: &str, new: &str, refname: &str) -> Command {
    Command {
        old: old.into(),
        new: new.into(),
        refname: refname.into(),
    }
}

fn ci() -> Vec<String> {
    ci_paths(&[])
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

/// Advertised refs from `(oid, name)` pairs, the order `advert` takes them in.
fn adv(refs: &[(&str, &str)]) -> Vec<AdvertisedRef> {
    refs.iter()
        .map(|(o, r)| AdvertisedRef {
            refname: r.to_string(),
            oid: o.to_string(),
        })
        .collect()
}

fn protected() -> Vec<String> {
    s(&[
        "refs/heads/main",
        "refs/heads/master",
        "refs/heads/release/**",
    ])
}

fn host(h: &str) -> DomainPattern {
    DomainPattern {
        host: h.into(),
        wildcard: false,
        port: None,
    }
}

fn lim() -> CiLimits {
    CiLimits::default()
}

/// `inspect` with the built-in CI paths.
fn insp(r: &Repo, c: &Command, ad: Option<&[AdvertisedRef]>) -> Inspection {
    inspect(&r.gitdir(), c, &ci(), ad, lim()).expect("not a delete")
}

fn kinds(i: &Inspection) -> Vec<(String, ChangeKind)> {
    i.changes.iter().map(|c| (c.path.clone(), c.kind)).collect()
}

fn e(mode: u32, oid: &str) -> Option<Entry> {
    Some(Entry {
        mode,
        oid: oid.into(),
    })
}

const F: u32 = 0o100644;
const X: u32 = 0o100755;
const L: u32 = 0o120000;
const G: u32 = 0o160000;

const WF: &str = ".github/workflows/ci.yml";
const V1: &[u8] = b"on: push\njobs: {}\n# v1\n";
const V2: &[u8] = b"on: push\njobs: {}\n# v2\n";
const V3: &[u8] = b"on: push\njobs: {}\n# v3\n";

/// A repository whose `main` has a README and `.github/workflows/ci.yml` (v1).
fn base() -> (Repo, String) {
    let r = Repo::new();
    r.write("README.md", b"hello\n").write(WF, V1);
    let c = r.commit("base");
    (r, c)
}

// =============================================================================================
// GATE-PUSH-023: CI paths

// @spec GATE-PUSH-023
#[test]
fn push_023_builtin_paths_in_order() {
    assert_eq!(
        BUILTIN_CI_PATHS,
        [
            ".github/workflows/**",
            ".github/actions/**",
            ".gitlab-ci.yml",
            "bitbucket-pipelines.yml"
        ]
    );
    assert_eq!(ci_paths(&[]), s(&BUILTIN_CI_PATHS));
    // Extra globs follow, duplicates (of a built-in or each other) dropped.
    assert_eq!(
        ci_paths(&s(&["ci/**", ".gitlab-ci.yml", "ci/**", "Jenkinsfile"])),
        s(&[
            ".github/workflows/**",
            ".github/actions/**",
            ".gitlab-ci.yml",
            "bitbucket-pipelines.yml",
            "ci/**",
            "Jenkinsfile"
        ])
    );
}

// @spec GATE-PUSH-023
#[test]
fn push_023_what_is_a_ci_path() {
    let p = ci();
    for yes in [
        ".github/workflows/ci.yml",
        ".github/workflows/release.yaml",
        ".github/workflows/sub/deep/x.yml",
        // A trailing `/**` matches the directory itself: a symlink or file there is a change.
        ".github/workflows",
        ".github/actions",
        ".github/actions/setup/action.yml",
        ".github/workflows/README.md",
        ".github/workflows/.hidden",
        ".gitlab-ci.yml",
        "bitbucket-pipelines.yml",
    ] {
        assert!(is_ci_path(&p, yes), "{yes} should be a CI path");
    }
    for no in [
        "",
        ".github",
        ".github/dependabot.yml",
        ".github/CODEOWNERS",
        ".github/workflowsX/a.yml",
        ".github/workflows.yml",
        ".github/actionsX",
        ".GitHub/workflows/a.yml",
        ".github/Workflows/a.yml",
        "github/workflows/a.yml",
        "x/.github/workflows/a.yml",
        "sub/.gitlab-ci.yml",
        ".gitlab-ci.yaml",
        ".gitlab-ci.yml.bak",
        "a.gitlab-ci.yml",
        "sub/bitbucket-pipelines.yml",
        "/.github/workflows/a.yml",
        "README.md",
    ] {
        assert!(!is_ci_path(&p, no), "{no:?} should not be a CI path");
    }
}

// @spec GATE-PUSH-023
#[test]
fn push_023_extra_globs() {
    let p = ci_paths(&s(&[
        "ci/*.yml",
        "**/Jenkinsfile",
        "deploy/**",
        ".circleci/config.yml",
    ]));
    for yes in [
        "ci/a.yml",
        "Jenkinsfile",
        "a/Jenkinsfile",
        "a/b/c/Jenkinsfile",
        "deploy",
        "deploy/x",
        "deploy/a/b",
        ".circleci/config.yml",
    ] {
        assert!(is_ci_path(&p, yes), "{yes}");
    }
    for no in [
        "ci/a/b.yml",
        "ci/a.yaml",
        "ci",
        "Jenkinsfile.old",
        "a/Jenkinsfile/x",
        "deployx",
        ".circleci/other.yml",
        ".circleci",
    ] {
        assert!(!is_ci_path(&p, no), "{no}");
    }
    // `*` doesn't cross a slash; matching is case-sensitive.
    assert!(!is_ci_path(&ci_paths(&s(&["*.yml"])), "a/b.yml"));
    assert!(is_ci_path(&ci_paths(&s(&["*.yml"])), "b.yml"));
    assert!(!is_ci_path(&ci_paths(&s(&["jenkinsfile"])), "Jenkinsfile"));
}

// =============================================================================================
// GATE-BI-004: the contents API

// @spec GATE-BI-004
#[test]
fn bi_004_contents_paths() {
    let p = ci();
    let c = |path: &str| contents_is_ci(&p, path);
    assert_eq!(
        c("/repos/o/r/contents/.github/workflows/ci.yml"),
        Some(true)
    );
    assert_eq!(
        c("/repos/o/r/contents/.github/actions/x/action.yml"),
        Some(true)
    );
    assert_eq!(c("/repos/o/r/contents/.gitlab-ci.yml"), Some(true));
    assert_eq!(c("/repos/o/r/contents/README.md"), Some(false));
    assert_eq!(c("/repos/o/r/contents/.github/dependabot.yml"), Some(false));
    assert_eq!(
        c("/repos/o/r/contents/src/.github/workflows/x.yml"),
        Some(false)
    );
    // The query (`?ref=` names the branch) doesn't change the path.
    assert_eq!(
        c("/repos/o/r/contents/.github/workflows/ci.yml?ref=feat"),
        Some(true)
    );
    assert_eq!(
        c("/repos/o/r/contents/README.md?ref=.github/workflows/x"),
        Some(false)
    );
    // Percent-decoded once.
    assert_eq!(
        c("/repos/o/r/contents/%2Egithub%2Fworkflows%2Fci.yml"),
        Some(true)
    );
    assert_eq!(
        c("/repos/o/r/contents/.github/workflows/c%69.yml"),
        Some(true)
    );
    // Decoded once only: `%252E` is the literal `%2E`, not a dot.
    assert_eq!(
        c("/repos/o/r/contents/%252Egithub/workflows/ci.yml"),
        Some(false)
    );
    // One leading `/` and any trailing `/` removed.
    assert_eq!(
        c("/repos/o/r/contents//.github/workflows/ci.yml"),
        Some(true)
    );
    assert_eq!(c("/repos/o/r/contents/.github/workflows/"), Some(true));
    assert_eq!(c("/repos/o/r/contents/.github/workflows"), Some(true));
    // Case is the host's: `.GITHUB` isn't the workflows directory.
    assert_eq!(
        c("/repos/o/r/contents/.GITHUB/workflows/ci.yml"),
        Some(false)
    );
    // Not a contents path.
    assert_eq!(c("/repos/o/r/contents"), None);
    assert_eq!(c("/repos/o/r/pulls/1"), None);
    assert_eq!(c("/repos/o/contents/.github/workflows/x"), None);
    assert_eq!(c("/user/repos"), None);
    // Extra CI paths count.
    let p2 = ci_paths(&s(&["ci/**"]));
    assert_eq!(
        contents_is_ci(&p2, "/repos/o/r/contents/ci/run.sh"),
        Some(true)
    );
    assert_eq!(
        contents_is_ci(&p, "/repos/o/r/contents/ci/run.sh"),
        Some(false)
    );
}

// @spec GATE-BI-004
#[test]
fn bi_004_odd_paths_count_as_ci() {
    let p = ci();
    for odd in [
        // Traversal and empty components: the host may normalize them into a CI path.
        "/repos/o/r/contents/src/../.github/workflows/ci.yml",
        "/repos/o/r/contents/./.github/workflows/ci.yml",
        "/repos/o/r/contents/.github/./workflows/x.yml",
        "/repos/o/r/contents/a/..",
        "/repos/o/r/contents/a//b",
        "/repos/o/r/contents/%2E%2E/x",
        "/repos/o/r/contents/a%2F%2Fb",
        // Backslash, NUL and bad escapes.
        "/repos/o/r/contents/.github\\workflows\\ci.yml",
        "/repos/o/r/contents/.github%5Cworkflows%5Cci.yml",
        "/repos/o/r/contents/a%00b",
        "/repos/o/r/contents/a%zzb",
        "/repos/o/r/contents/a%2",
        "/repos/o/r/contents/%ff%fe",
    ] {
        assert_eq!(contents_is_ci(&p, odd), Some(true), "{odd}");
    }
}

// =============================================================================================
// GATE-PUSH-025: the advertisement

const CT: &[u8] = b"application/x-git-receive-pack-advertisement";

fn pkt(p: &[u8]) -> Vec<u8> {
    let mut v = format!("{:04x}", p.len() + 4).into_bytes();
    v.extend_from_slice(p);
    v
}

/// A smart-HTTP receive-pack advertisement of `refs` (oid, name).
fn advert(header: bool, refs: &[(&str, &str)]) -> Vec<u8> {
    let mut b = vec![];
    if header {
        b.extend(pkt(b"# service=git-receive-pack\n"));
        b.extend_from_slice(b"0000");
    }
    for (i, (oid, name)) in refs.iter().enumerate() {
        if i == 0 {
            b.extend(pkt(
                format!("{oid} {name}\0report-status report-status-v2 delete-refs side-band-64k quiet atomic ofs-delta push-options object-format=sha1 agent=git/github-g\n").as_bytes(),
            ));
        } else {
            b.extend(pkt(format!("{oid} {name}\n").as_bytes()));
        }
    }
    b.extend_from_slice(b"0000");
    b
}

fn read_advert(status: u16, ct: Option<&[u8]>, body: &[u8]) -> Option<Vec<AdvertisedRef>> {
    let mut r = AdvertReader::new(&protected());
    if r.head(status, ct) == AdvertStep::More {
        r.body(body);
    }
    r.finish()
}

const O1: &str = "1111111111111111111111111111111111111111";
const O2: &str = "2222222222222222222222222222222222222222";
const O3: &str = "3333333333333333333333333333333333333333";
const O4: &str = "4444444444444444444444444444444444444444";

fn typical() -> Vec<u8> {
    advert(
        true,
        &[
            (O1, "refs/heads/feature"),
            (O2, "refs/heads/main"),
            (O3, "refs/heads/release/1.x"),
            (O4, "refs/heads/releases"),
            (O1, "refs/pull/1/head"),
            (O2, "refs/tags/v1"),
            (O3, "refs/tags/v1^{}"),
        ],
    )
}

// @spec GATE-PUSH-025
#[test]
fn push_025_keeps_the_protected_refs_in_order() {
    assert_eq!(ADVERT_DECODED_LIMIT, 16 * 1024 * 1024);
    let mut r = AdvertReader::new(&protected());
    assert_eq!(r.head(200, Some(CT)), AdvertStep::More);
    // Done at the flush that ends the list, not before.
    let b = typical();
    assert_eq!(r.body(&b[..b.len() - 4]), AdvertStep::More);
    assert_eq!(r.body(&b[b.len() - 4..]), AdvertStep::Done);
    assert_eq!(
        r.finish(),
        Some(adv(&[
            (O2, "refs/heads/main"),
            (O3, "refs/heads/release/1.x")
        ]))
    );
    // Without the `# service` header too.
    let b = advert(false, &[(O2, "refs/heads/main"), (O1, "refs/heads/master")]);
    assert_eq!(
        read_advert(200, Some(CT), &b),
        Some(adv(&[(O2, "refs/heads/main"), (O1, "refs/heads/master")]))
    );
}

// @spec GATE-PUSH-025
#[test]
fn push_025_empty_repository() {
    // An empty repository advertises only the capabilities placeholder: a record, empty.
    let b = advert(
        true,
        &[(
            "0000000000000000000000000000000000000000",
            "capabilities^{}",
        )],
    );
    assert_eq!(read_advert(200, Some(CT), &b), Some(vec![]));
    // Refs that are all unprotected: also an empty record (not "no record").
    let b = advert(true, &[(O1, "refs/heads/feat")]);
    assert_eq!(read_advert(200, Some(CT), &b), Some(vec![]));
}

// @spec GATE-PUSH-025
#[test]
fn push_025_other_answers_leave_the_record() {
    let b = typical();
    for st in [100, 201, 204, 301, 302, 304, 401, 403, 404, 407, 500, 502] {
        let mut r = AdvertReader::new(&protected());
        assert_eq!(r.head(st, Some(CT)), AdvertStep::Done, "{st}");
        assert_eq!(r.body(&b), AdvertStep::Done);
        assert_eq!(r.finish(), None, "status {st}");
    }
    for ct in [
        None,
        Some(&b"text/plain"[..]),
        Some(b"application/x-git-upload-pack-advertisement"),
        Some(b"application/x-git-receive-pack-result"),
        Some(b"application/x-git-receive-pack-advertisementX"),
        Some(b""),
    ] {
        assert_eq!(read_advert(200, ct, &b), None, "{ct:?}");
    }
    // The media type is compared without case and parameters.
    for ok in [
        &b"Application/X-Git-Receive-Pack-Advertisement"[..],
        b"application/x-git-receive-pack-advertisement; charset=utf-8",
        b"application/x-git-receive-pack-advertisement ;q=1",
    ] {
        assert!(read_advert(200, Some(ok), &b).is_some(), "{ok:?}");
    }
    // Nothing fed before the head: nothing to record.
    assert_eq!(AdvertReader::new(&protected()).finish(), None);
}

// @spec GATE-PUSH-025
#[test]
fn push_025_split_at_every_byte() {
    let b = typical();
    let want = Some(adv(&[
        (O2, "refs/heads/main"),
        (O3, "refs/heads/release/1.x"),
    ]));
    for cut in 0..=b.len() {
        let mut r = AdvertReader::new(&protected());
        r.head(200, Some(CT));
        r.body(&b[..cut]);
        r.body(&b[cut..]);
        assert_eq!(r.finish(), want, "split at {cut}");
    }
    // One byte at a time.
    let mut r = AdvertReader::new(&protected());
    r.head(200, Some(CT));
    for x in &b {
        r.body(std::slice::from_ref(x));
    }
    assert_eq!(r.finish(), want);
}

// @spec GATE-PUSH-025
#[test]
fn push_025_keeps_what_was_read_before_an_early_end() {
    // Cut off (or at the limit) after main and inside release's packet: main only.
    let b = advert(
        true,
        &[(O2, "refs/heads/main"), (O3, "refs/heads/release/1.x")],
    );
    let inside = b.len() - 4 - 10;
    let mut r = AdvertReader::new(&protected());
    r.head(200, Some(CT));
    assert_eq!(r.body(&b[..inside]), AdvertStep::More);
    assert_eq!(r.finish(), Some(adv(&[(O2, "refs/heads/main")])));
    // A cut before any ref: an empty record (a shorter list only makes more pushes ask).
    let mut r = AdvertReader::new(&protected());
    r.head(200, Some(CT));
    r.body(&b[..10]);
    assert_eq!(r.finish(), Some(vec![]));
    // A malformed packet after main ends the list there; later bytes are ignored.
    for junk in [&b"zzzz"[..], b"0003", b"0002x", b"0001", b"ffff"] {
        let mut x = advert(true, &[(O2, "refs/heads/main")]);
        x.truncate(x.len() - 4);
        x.extend_from_slice(junk);
        x.extend(pkt(format!("{O3} refs/heads/release/1.x\n").as_bytes()));
        x.extend_from_slice(b"0000");
        assert_eq!(
            read_advert(200, Some(CT), &x),
            Some(adv(&[(O2, "refs/heads/main")])),
            "junk {junk:?}"
        );
    }
}

// @spec GATE-PUSH-025
#[test]
fn push_025_malformed_lines_end_the_list() {
    let main = format!("{O2} refs/heads/main\0report-status\n");
    for bad in [
        format!("{} refs/heads/release/1.x\n", &O3[..39]),
        format!("{O3}x refs/heads/release/1.x\n"),
        format!("{}  refs/heads/release/1.x\n", O3),
        format!("{O3}\n"),
        "refs/heads/release/1.x\n".to_string(),
        format!("{} refs/heads/release/1.x\n", "g".repeat(40)),
        // A 64-digit id after a 40-digit one.
        format!("{} refs/heads/release/1.x\n", "3".repeat(64)),
    ] {
        let mut b = pkt(main.as_bytes());
        b.extend(pkt(bad.as_bytes()));
        b.extend(pkt(format!("{O4} refs/heads/master\n").as_bytes()));
        b.extend_from_slice(b"0000");
        assert_eq!(
            read_advert(200, Some(CT), &b),
            Some(adv(&[(O2, "refs/heads/main")])),
            "{bad:?}"
        );
    }
    // A first line without capabilities is malformed: an empty record.
    let mut b = pkt(format!("{O2} refs/heads/main\n").as_bytes());
    b.extend_from_slice(b"0000");
    assert_eq!(read_advert(200, Some(CT), &b), Some(vec![]));
}

// @spec GATE-PUSH-025
#[test]
fn push_025_details() {
    // SHA-256 ids.
    let a = "a".repeat(64);
    let b = advert(true, &[(&a, "refs/heads/main")]);
    assert_eq!(
        read_advert(200, Some(CT), &b),
        Some(adv(&[(&a, "refs/heads/main")]))
    );
    // `.have` lines and peeled lines aren't refs.
    let b = advert(
        true,
        &[
            (O1, ".have"),
            (O2, "refs/heads/main"),
            (O3, "refs/heads/main^{}"),
        ],
    );
    assert_eq!(
        read_advert(200, Some(CT), &b),
        Some(adv(&[(O2, "refs/heads/main")]))
    );
    // Bytes after the closing flush are ignored.
    let mut r = AdvertReader::new(&protected());
    r.head(200, Some(CT));
    assert_eq!(
        r.body(&advert(true, &[(O2, "refs/heads/main")])),
        AdvertStep::Done
    );
    assert_eq!(
        r.body(&pkt(format!("{O3} refs/heads/master\n").as_bytes())),
        AdvertStep::Done
    );
    assert_eq!(r.finish(), Some(adv(&[(O2, "refs/heads/main")])));
    // Configured protected patterns, tags included.
    let mut r = AdvertReader::new(&s(&["refs/heads/main", "refs/heads/prod", "refs/tags/v*"]));
    r.head(200, Some(CT));
    r.body(&advert(
        true,
        &[
            (O1, "refs/heads/prod"),
            (O2, "refs/heads/production"),
            (O3, "refs/tags/v1"),
            (O4, "refs/tags/x1"),
        ],
    ));
    assert_eq!(
        r.finish(),
        Some(adv(&[(O1, "refs/heads/prod"), (O3, "refs/tags/v1")]))
    );
    // A long list: the protected ref after 100 000 tags is found.
    let mut refs: Vec<(String, String)> = (0..100_000)
        .map(|i| (O1.to_string(), format!("refs/tags/t{i}")))
        .collect();
    refs.push((O2.into(), "refs/heads/main".into()));
    let refs: Vec<(&str, &str)> = refs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let b = advert(true, &refs);
    assert!(b.len() < ADVERT_DECODED_LIMIT);
    let t = Instant::now();
    assert_eq!(
        read_advert(200, Some(CT), &b),
        Some(adv(&[(O2, "refs/heads/main")]))
    );
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
}

// @spec GATE-PUSH-025
#[test]
fn push_025_the_record_per_repository() {
    let a = repo_from_url("https://github.com/o/a.git").unwrap();
    let a2 = repo_from_url("https://github.com/O/A").unwrap();
    let b = repo_from_url("https://github.com/o/b.git").unwrap();
    let mut book = AdvertBook::default();
    assert_eq!(book.get(&a), None);
    book.record(&a, adv(&[(O1, "refs/heads/main")]));
    assert_eq!(book.get(&a), Some(&adv(&[(O1, "refs/heads/main")])[..]));
    // The same repository reduced (GATE-PUSH-010).
    assert_eq!(book.get(&a2), Some(&adv(&[(O1, "refs/heads/main")])[..]));
    assert_eq!(book.get(&b), None);
    // The latest replaces; an empty list is a record.
    book.record(&a, adv(&[(O2, "refs/heads/master")]));
    assert_eq!(book.get(&a), Some(&adv(&[(O2, "refs/heads/master")])[..]));
    book.record(&a, vec![]);
    assert_eq!(book.get(&a), Some(&[][..]));
    assert_eq!(book.get(&b), None);
}

// @spec GATE-PUSH-025
#[test]
fn push_025_which_requests_are_advertisements() {
    let hosts = vec![host("github.com"), host("git.corp.example")];
    let g = |m: &str, h: &str, t: &str| advert_target(&Request::new(m, h, 443, t), &hosts);
    let r = repo_from_url("https://github.com/o/r.git").unwrap();
    assert_eq!(
        g(
            "GET",
            "github.com",
            "/o/r.git/info/refs?service=git-receive-pack"
        ),
        Some(r.clone())
    );
    assert_eq!(
        g(
            "GET",
            "github.com",
            "/o/r/info/refs?service=git-receive-pack"
        ),
        Some(r.clone())
    );
    assert_eq!(
        g(
            "GET",
            "github.com",
            "/O/R.git/info/refs?x=1&service=git-receive-pack"
        ),
        Some(r.clone())
    );
    assert_eq!(
        g(
            "GET",
            "git.corp.example",
            "/team/app.git/info/refs?service=git-receive-pack"
        ),
        repo_from_url("https://git.corp.example/team/app.git")
    );
    for (m, h, t) in [
        (
            "GET",
            "github.com",
            "/o/r.git/info/refs?service=git-upload-pack",
        ),
        ("GET", "github.com", "/o/r.git/info/refs"),
        (
            "GET",
            "github.com",
            "/o/r.git/info/refs?service=git-receive-packX",
        ),
        (
            "GET",
            "github.com",
            "/o/r.git/info/refsX?service=git-receive-pack",
        ),
        (
            "POST",
            "github.com",
            "/o/r.git/info/refs?service=git-receive-pack",
        ),
        (
            "HEAD",
            "github.com",
            "/o/r.git/info/refs?service=git-receive-pack",
        ),
        (
            "GET",
            "api.github.com",
            "/o/r.git/info/refs?service=git-receive-pack",
        ),
        (
            "GET",
            "evil.example",
            "/o/r.git/info/refs?service=git-receive-pack",
        ),
    ] {
        assert_eq!(g(m, h, t), None, "{m} {h} {t}");
    }
}

// =============================================================================================
// GATE-PUSH-022/024: updates of a ref the remote has

/// The inspection of `old..new` on refs/heads/feat, with no advertisement needed.
fn upd(r: &Repo, old: &str, new: &str) -> Inspection {
    insp(r, &cmd(old, new, "refs/heads/feat"), None)
}

fn clean(old: &str, new: &str) -> Inspection {
    Inspection {
        refname: "refs/heads/feat".into(),
        changes: vec![],
        base: Some(Base::Old),
        base_commit: Some(old.into()),
        new_commit: Some(new.into()),
        uninspectable: None,
    }
}

// @spec GATE-PUSH-022, GATE-PUSH-024
#[test]
fn push_022_no_ci_files_at_all() {
    let r = Repo::new();
    r.write("README.md", b"a\n");
    let a = r.commit("a");
    r.write("README.md", b"b\n");
    let b = r.commit("b");
    let i = upd(&r, &a, &b);
    assert_eq!(i, clean(&a, &b));
    assert!(!i.is_change());
}

// @spec GATE-PUSH-022, GATE-PUSH-024
#[test]
fn push_022_other_files_change_ci_untouched() {
    let (r, a) = base();
    r.write("README.md", b"changed\n")
        .write("src/main.rs", b"fn main() {}\n");
    let b = r.commit("code");
    let i = upd(&r, &a, &b);
    assert_eq!(i, clean(&a, &b));
    assert!(!i.is_change());
}

// @spec GATE-PUSH-022
#[test]
fn push_022_added_modified_removed() {
    let (r, a) = base();
    // Added.
    r.write(".github/workflows/new.yml", b"on: pull_request\n");
    let b = r.commit("add");
    let i = upd(&r, &a, &b);
    assert!(i.is_change());
    assert_eq!(
        i.changes,
        vec![Change {
            path: ".github/workflows/new.yml".into(),
            kind: ChangeKind::Added,
            old: None,
            new: e(F, &r.blob(&b, ".github/workflows/new.yml")),
        }]
    );
    assert_eq!(i.base, Some(Base::Old));
    assert_eq!(i.base_commit.as_deref(), Some(a.as_str()));
    assert_eq!(i.new_commit.as_deref(), Some(b.as_str()));
    assert_eq!(i.uninspectable, None);
    // Modified.
    r.write(WF, V2);
    let c = r.commit("modify");
    assert_eq!(
        upd(&r, &b, &c).changes,
        vec![Change {
            path: WF.into(),
            kind: ChangeKind::Modified,
            old: e(F, &r.blob(&b, WF)),
            new: e(F, &r.blob(&c, WF)),
        }]
    );
    // Removed.
    r.rm(WF);
    let d = r.commit("remove");
    assert_eq!(
        upd(&r, &c, &d).changes,
        vec![Change {
            path: WF.into(),
            kind: ChangeKind::Removed,
            old: e(F, &r.blob(&c, WF)),
            new: None,
        }]
    );
}

// @spec GATE-PUSH-022
#[test]
fn push_022_rename_is_a_removal_and_an_addition() {
    let (r, a) = base();
    r.git(&["mv", WF, ".github/workflows/build.yml"]);
    let b = r.commit("rename");
    let blob = r.blob(&a, WF);
    assert_eq!(
        upd(&r, &a, &b).changes,
        vec![
            Change {
                path: ".github/workflows/build.yml".into(),
                kind: ChangeKind::Added,
                old: None,
                new: e(F, &blob),
            },
            Change {
                path: WF.into(),
                kind: ChangeKind::Removed,
                old: e(F, &blob),
                new: None,
            },
        ]
    );
}

// @spec GATE-PUSH-022
#[test]
fn push_022_mode_change_alone() {
    let (r, a) = base();
    r.chmod_x(WF);
    let b = r.commit("chmod");
    let blob = r.blob(&a, WF);
    assert_eq!(r.blob(&b, WF), blob, "same content");
    assert_eq!(
        upd(&r, &a, &b).changes,
        vec![Change {
            path: WF.into(),
            kind: ChangeKind::Modified,
            old: e(F, &blob),
            new: e(X, &blob),
        }]
    );
}

// @spec GATE-PUSH-022, GATE-PUSH-023
#[test]
fn push_022_directory_swapped_for_a_symlink() {
    let (r, a) = base();
    r.write(".github/workflows/b.yml", b"on: push\n");
    let a2 = r.commit("two workflows");
    let _ = a;
    // The workflows directory becomes a symlink to somewhere the agent controls.
    r.rm(".github/workflows");
    r.write("elsewhere/ci.yml", b"on: push\njobs: {steal: {}}\n");
    r.symlink("../elsewhere", ".github/workflows");
    let b = r.commit("swap");
    let link = r.blob(&b, ".github/workflows");
    let i = upd(&r, &a2, &b);
    assert!(i.is_change());
    assert_eq!(
        i.changes,
        vec![
            Change {
                path: ".github/workflows".into(),
                kind: ChangeKind::Added,
                old: None,
                new: e(L, &link),
            },
            Change {
                path: ".github/workflows/b.yml".into(),
                kind: ChangeKind::Removed,
                old: e(F, &r.blob(&a2, ".github/workflows/b.yml")),
                new: None,
            },
            Change {
                path: WF.into(),
                kind: ChangeKind::Removed,
                old: e(F, &r.blob(&a2, WF)),
                new: None,
            },
        ]
    );
    // And back: the symlink becomes a directory again.
    r.rm(".github/workflows");
    r.write(WF, V3);
    let c = r.commit("unswap");
    assert_eq!(
        kinds(&upd(&r, &b, &c)),
        vec![
            (".github/workflows".into(), ChangeKind::Removed),
            (WF.into(), ChangeKind::Added),
        ]
    );
    // Retargeting the symlink is a modification of it.
    r.rm(".github/workflows");
    r.symlink("../elsewhere", ".github/workflows");
    let d = r.commit("link");
    r.rm(".github/workflows");
    r.symlink("../other", ".github/workflows");
    let e2 = r.commit("relink");
    assert_eq!(
        upd(&r, &d, &e2).changes,
        vec![Change {
            path: ".github/workflows".into(),
            kind: ChangeKind::Modified,
            old: e(L, &r.blob(&d, ".github/workflows")),
            new: e(L, &r.blob(&e2, ".github/workflows")),
        }]
    );
}

// @spec GATE-PUSH-022
#[test]
fn push_022_file_swapped_for_a_symlink_and_dot_github_swapped() {
    let (r, a) = base();
    // The workflow file itself becomes a symlink.
    r.rm(WF);
    r.write("evil.yml", b"on: push\n");
    r.symlink("../../evil.yml", WF);
    let b = r.commit("file to link");
    assert_eq!(
        upd(&r, &a, &b).changes,
        vec![Change {
            path: WF.into(),
            kind: ChangeKind::Modified,
            old: e(F, &r.blob(&a, WF)),
            new: e(L, &r.blob(&b, WF)),
        }]
    );
    // `.github` itself becomes a symlink: `.github` isn't a CI path, but every CI file under
    // it is gone from the tree.
    let (r, a) = base();
    r.write(
        ".github/actions/setup/action.yml",
        b"runs: {using: node20}\n",
    );
    let a2 = r.commit("action");
    let _ = a;
    r.rm(".github");
    r.write("dotgithub/workflows/ci.yml", V1);
    r.symlink("dotgithub", ".github");
    let b = r.commit("swap .github");
    assert_eq!(
        kinds(&upd(&r, &a2, &b)),
        vec![
            (
                ".github/actions/setup/action.yml".into(),
                ChangeKind::Removed
            ),
            (WF.into(), ChangeKind::Removed),
        ]
    );
}

// @spec GATE-PUSH-022
#[test]
fn push_022_submodule_at_a_ci_path() {
    let (r, a) = base();
    let other = r.commit("another commit to point at");
    r.gitlink(".github/actions/shared", &a);
    let b = r.commit_staged("submodule");
    assert_eq!(
        upd(&r, &other, &b).changes,
        vec![Change {
            path: ".github/actions/shared".into(),
            kind: ChangeKind::Added,
            old: None,
            new: e(G, &a),
        }]
    );
    r.gitlink(".github/actions/shared", &other);
    let c = r.commit_staged("bump submodule");
    assert_eq!(
        upd(&r, &b, &c).changes,
        vec![Change {
            path: ".github/actions/shared".into(),
            kind: ChangeKind::Modified,
            old: e(G, &a),
            new: e(G, &other),
        }]
    );
    // A submodule outside the CI paths isn't a change.
    r.gitlink("vendor/lib", &a);
    let d = r.commit_staged("vendor");
    assert_eq!(upd(&r, &c, &d), clean(&c, &d));
}

// @spec GATE-PUSH-022, GATE-PUSH-023
#[test]
fn push_022_every_builtin_path_and_its_lookalikes() {
    let (r, a) = base();
    r.write(".github/workflows/sub/deep.yml", b"x\n")
        .write(".github/actions/setup/action.yml", b"x\n")
        .write(".gitlab-ci.yml", b"x\n")
        .write("bitbucket-pipelines.yml", b"x\n");
    let b = r.commit("ci everywhere");
    assert_eq!(
        kinds(&upd(&r, &a, &b)),
        vec![
            (".github/actions/setup/action.yml".into(), ChangeKind::Added),
            (".github/workflows/sub/deep.yml".into(), ChangeKind::Added),
            (".gitlab-ci.yml".into(), ChangeKind::Added),
            ("bitbucket-pipelines.yml".into(), ChangeKind::Added),
        ]
    );
    // Lookalikes are not CI definitions.
    r.write(".github/dependabot.yml", b"x\n")
        .write(".github/CODEOWNERS", b"x\n")
        .write(".github/workflowsX/a.yml", b"x\n")
        .write("github/workflows/a.yml", b"x\n")
        .write("sub/.gitlab-ci.yml", b"x\n")
        .write("sub/.github/workflows/a.yml", b"x\n");
    r.git(&["add", "-A"]);
    // Index-only, so a case-insensitive file system can't fold it into `.github`.
    let x = r.git_in(&["hash-object", "-w", "--stdin"], Some(b"x\n"));
    r.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("100644,{x},.GitHub/workflows/a.yml"),
    ]);
    let c = r.commit_staged("lookalikes");
    assert_eq!(upd(&r, &b, &c), clean(&b, &c));
}

// @spec GATE-PUSH-022, GATE-PUSH-023
#[test]
fn push_022_extra_ci_paths() {
    let (r, a) = base();
    r.write("ci/run.sh", b"#!/bin/sh\n")
        .write("a/b/Jenkinsfile", b"x\n");
    let b = r.commit("scripts");
    // Without extra paths: nothing.
    assert_eq!(upd(&r, &a, &b), clean(&a, &b));
    let p = ci_paths(&s(&["ci/**", "**/Jenkinsfile"]));
    let i = inspect(
        &r.gitdir(),
        &cmd(&a, &b, "refs/heads/feat"),
        &p,
        None,
        lim(),
    )
    .unwrap();
    assert_eq!(
        kinds(&i),
        vec![
            ("a/b/Jenkinsfile".into(), ChangeKind::Added),
            ("ci/run.sh".into(), ChangeKind::Added),
        ]
    );
}

// @spec GATE-PUSH-022, GATE-PUSH-024
#[test]
fn push_022_compares_the_tips_only() {
    let (r, a) = base();
    // Changed and changed back within the pushed range: the tip is what runs.
    r.write(WF, V2);
    r.commit("change");
    r.write(WF, V1);
    let c = r.commit("revert");
    assert_eq!(upd(&r, &a, &c), clean(&a, &c));
    // Removed and re-added with the same content.
    r.rm(WF);
    r.commit("rm");
    r.write(WF, V1);
    let d = r.commit("re-add");
    assert_eq!(upd(&r, &c, &d), clean(&c, &d));
    // Several commits, each adding one: both listed.
    r.write(".github/workflows/a.yml", b"a\n");
    r.commit("a");
    r.write(".github/workflows/b.yml", b"b\n");
    let f = r.commit("b");
    assert_eq!(
        kinds(&upd(&r, &d, &f)),
        vec![
            (".github/workflows/a.yml".into(), ChangeKind::Added),
            (".github/workflows/b.yml".into(), ChangeKind::Added),
        ]
    );
}

// @spec GATE-PUSH-024
#[test]
fn push_024_a_rewrite_compares_with_old_oid() {
    let (r, a) = base();
    r.write(WF, V2);
    let b = r.commit("v2");
    // A rewritten history from `a` whose tip has v1 again: against old-oid (`b`), modified.
    r.git(&["checkout", "-q", "-b", "other", &a]);
    r.write("x", b"x\n");
    let c = r.commit("other");
    assert_eq!(
        upd(&r, &b, &c).changes,
        vec![Change {
            path: WF.into(),
            kind: ChangeKind::Modified,
            old: e(F, &r.blob(&b, WF)),
            new: e(F, &r.blob(&c, WF)),
        }]
    );
    // An unrelated history with the same CI files isn't a change.
    r.git(&["checkout", "-q", "--orphan", "orphan"]);
    r.git(&["rm", "-rqf", "."]);
    r.write(WF, V2);
    let d = r.commit("orphan");
    assert_eq!(upd(&r, &b, &d), clean(&b, &d));
}

// @spec GATE-PUSH-022
#[test]
fn push_022_delete_is_not_inspected() {
    let (r, a) = base();
    assert_eq!(
        inspect(
            &r.gitdir(),
            &cmd(&a, &r.zero(), "refs/heads/feat"),
            &ci(),
            None,
            lim()
        ),
        None
    );
    assert_eq!(
        inspect(
            &r.gitdir(),
            &cmd(&a, &r.zero(), "refs/tags/v1"),
            &ci(),
            Some(&[]),
            lim()
        ),
        None
    );
}

// @spec GATE-PUSH-022
#[test]
fn push_022_changes_sorted_by_path_bytes() {
    let r = Repo::new();
    r.write("README.md", b"x\n");
    let a = r.commit("a");
    for p in [
        ".github/workflows/z.yml",
        ".github/workflows/B.yml",
        ".github/workflows/a.yml",
        ".github/workflows/a-b.yml",
        ".github/workflows/a/b.yml",
        ".github/actions/x/action.yml",
        ".gitlab-ci.yml",
    ] {
        r.write(p, p.as_bytes());
    }
    let b = r.commit("many");
    let mut want: Vec<String> = kinds(&upd(&r, &a, &b))
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    let got = want.clone();
    want.sort_by(|x, y| x.as_bytes().cmp(y.as_bytes()));
    assert_eq!(got, want);
    assert_eq!(got.len(), 7);
}

// @spec GATE-PUSH-028
#[test]
fn push_028_packed_and_delta_objects() {
    let (r, a) = base();
    let mut tips = vec![a.clone()];
    for i in 0..30 {
        let mut v = V1.to_vec();
        v.extend_from_slice(format!("# step {i}\n").repeat(40).as_bytes());
        r.write(WF, &v)
            .write("src/f.txt", format!("{i}\n").as_bytes());
        tips.push(r.commit(&format!("c{i}")));
    }
    let want = upd(&r, &tips[10], &tips[30]);
    assert_eq!(kinds(&want), vec![(WF.into(), ChangeKind::Modified)]);
    r.pack();
    assert_eq!(r.loose_count(), 0, "everything packed");
    assert_eq!(upd(&r, &tips[10], &tips[30]), want);
    // Unchanged CI across packed history.
    assert_eq!(upd(&r, &tips[30], &tips[30]), clean(&tips[30], &tips[30]));
}

// @spec GATE-PUSH-022, GATE-PUSH-028
#[test]
fn push_022_sha256_repository() {
    let r = Repo::sha256();
    r.write("README.md", b"x\n");
    let a = r.commit("a");
    assert_eq!(a.len(), 64);
    r.write(WF, V1);
    let b = r.commit("b");
    assert_eq!(
        upd(&r, &a, &b).changes,
        vec![Change {
            path: WF.into(),
            kind: ChangeKind::Added,
            old: None,
            new: e(F, &r.blob(&b, WF)),
        }]
    );
    r.pack();
    assert_eq!(
        kinds(&upd(&r, &a, &b)),
        vec![(WF.into(), ChangeKind::Added)]
    );
}

/// A commit of `n` files under `dir` (one shared blob), made fast with `update-index`.
fn many_files(r: &Repo, dir: &str, n: usize) {
    let blob = r.git_in(&["hash-object", "-w", "--stdin"], Some(b"same\n"));
    let mut info = String::with_capacity(n * 70);
    for i in 0..n {
        let p = if dir.is_empty() {
            format!("f{i}")
        } else {
            format!("{dir}/f{i}")
        };
        info.push_str(&format!("100644 {blob}\t{p}\n"));
    }
    r.git_in(
        &["update-index", "--add", "--index-info"],
        Some(info.as_bytes()),
    );
}

// @spec GATE-PUSH-028, GATE-PUSH-029
#[test]
fn push_028_only_ci_directories_are_read() {
    let (r, a) = base();
    // 60 000 files outside the CI paths: more than the entry limit, but never read.
    many_files(&r, "src", 60_000);
    let b = r.commit_staged("big");
    r.write(WF, V2);
    let c = r.commit("ci");
    let t = Instant::now();
    let i = upd(&r, &b, &c);
    let took = t.elapsed();
    assert_eq!(kinds(&i), vec![(WF.into(), ChangeKind::Modified)]);
    assert_eq!(i.uninspectable, None);
    assert!(took < Duration::from_millis(200), "{took:?}");
    assert_eq!(upd(&r, &a, &b), clean(&a, &b));
    // A pattern that can match anywhere has to read every directory: over the limit.
    let p = ci_paths(&s(&["**/Jenkinsfile"]));
    let i = inspect(
        &r.gitdir(),
        &cmd(&b, &c, "refs/heads/feat"),
        &p,
        None,
        lim(),
    )
    .unwrap();
    assert_eq!(i.uninspectable, Some(Uninspectable::TooManyEntries));
    assert!(i.is_change());
}

// @spec GATE-PUSH-029
#[test]
fn push_029_entry_and_time_limits() {
    let (r, a) = base();
    for k in 0..5 {
        r.write(&format!(".github/workflows/w{k}.yml"), b"x\n");
    }
    let b = r.commit("five");
    let c = cmd(&a, &b, "refs/heads/feat");
    // The entry limit counts entries read, the root tree's included.
    let small = CiLimits {
        max_entries: 3,
        ..lim()
    };
    let i = inspect(&r.gitdir(), &c, &ci(), None, small).unwrap();
    assert_eq!(i.uninspectable, Some(Uninspectable::TooManyEntries));
    assert!(i.is_change());
    let none = CiLimits {
        max_time: Duration::ZERO,
        ..lim()
    };
    let i = inspect(&r.gitdir(), &c, &ci(), None, none).unwrap();
    assert_eq!(i.uninspectable, Some(Uninspectable::TooSlow));
    assert!(i.is_change());
    // Even a push that changes nothing counts once a limit is hit.
    let i = inspect(
        &r.gitdir(),
        &cmd(&b, &b, "refs/heads/feat"),
        &ci(),
        None,
        none,
    )
    .unwrap();
    assert!(i.is_change());
    // A root with more entries than the limit.
    let r = Repo::new();
    many_files(&r, "", 50_001);
    let x = r.commit_staged("flat");
    r.write(WF, V1);
    let y = r.commit("ci");
    let i = upd(&r, &x, &y);
    assert_eq!(i.uninspectable, Some(Uninspectable::TooManyEntries));
}

// @spec GATE-PUSH-029
#[test]
fn push_029_missing_objects() {
    let (r, a) = base();
    r.write(WF, V2);
    let b = r.commit("v2");
    let ghost = "9".repeat(40);
    // The pushed commit isn't here (a pack sent from another repository).
    let i = upd(&r, &a, &ghost);
    assert_eq!(i.uninspectable, Some(Uninspectable::Missing(ghost.clone())));
    assert!(i.is_change());
    assert_eq!(i.changes, vec![]);
    // Nor the old one.
    assert_eq!(
        upd(&r, &ghost, &b).uninspectable,
        Some(Uninspectable::Missing(ghost.clone()))
    );
    // The commit is here but its root tree isn't.
    let tree = r.tree(&b);
    std::fs::remove_file(r.loose(&tree)).unwrap();
    assert_eq!(
        upd(&r, &a, &b).uninspectable,
        Some(Uninspectable::Missing(tree))
    );
    // A subtree on the way to the CI files is missing.
    let (r, a) = base();
    r.write(WF, V2);
    let b = r.commit("v2");
    let sub = r.rev(&format!("{b}:.github"));
    std::fs::remove_file(r.loose(&sub)).unwrap();
    assert_eq!(
        upd(&r, &a, &b).uninspectable,
        Some(Uninspectable::Missing(sub))
    );
    // A CI file's blob isn't needed: entries compare by id.
    let (r, a) = base();
    r.write(WF, V2);
    let b = r.commit("v2");
    std::fs::remove_file(r.loose(&r.blob(&b, WF))).unwrap();
    let i = upd(&r, &a, &b);
    assert_eq!(i.uninspectable, None);
    assert_eq!(kinds(&i), vec![(WF.into(), ChangeKind::Modified)]);
    // Ids of the wrong length or not hex.
    let i = upd(&r, &a, &"x".repeat(40));
    assert!(i.is_change());
    assert!(i.uninspectable.is_some());
}

// @spec GATE-PUSH-028, GATE-PUSH-029
#[test]
fn push_029_corrupt_objects() {
    let (r, a) = base();
    r.write(WF, V2);
    let b = r.commit("v2");
    // The commit's file holds a different object: its hash doesn't verify.
    let other = r.write_loose("blob", b"not that commit");
    let bytes = std::fs::read(r.loose(&other)).unwrap();
    overwrite(&r.loose(&b), &bytes);
    assert_eq!(
        upd(&r, &a, &b).uninspectable,
        Some(Uninspectable::Corrupt(b.clone()))
    );
    // A corrupt tree.
    let (r, a) = base();
    r.write(WF, V2);
    let b = r.commit("v2");
    let tree = r.tree(&b);
    overwrite(&r.loose(&tree), b"not zlib at all");
    assert!(matches!(
        upd(&r, &a, &b).uninspectable,
        Some(Uninspectable::Corrupt(ref o)) if *o == tree
    ));
}

// @spec GATE-PUSH-029
#[test]
fn push_029_malformed_trees() {
    let (r, a) = base();
    let blob = r.write_loose("blob", b"on: push\n");
    // A tree with garbage, hashed correctly.
    let junk = r.write_loose("tree", b"this is not a tree");
    let c = r.raw_commit(&junk, &[&a]);
    assert_eq!(
        upd(&r, &a, &c).uninspectable,
        Some(Uninspectable::Malformed(junk))
    );
    // Names git itself never writes, which could mean two different trees to two readers.
    for name in [&b".."[..], b".", b"", b"a/b", b".github/workflows"] {
        let t = r.raw_tree(&[("100644", name, &blob)]);
        let c = r.raw_commit(&t, &[&a]);
        assert_eq!(
            upd(&r, &a, &c).uninspectable,
            Some(Uninspectable::Malformed(t.clone())),
            "{name:?}"
        );
    }
    // Duplicate and unsorted entries.
    let wf = r.raw_tree(&[("100644", b"ci.yml", &blob)]);
    let gh = r.raw_tree(&[("40000", b"workflows", &wf)]);
    let other = r.raw_tree(&[("100644", b"x", &blob)]);
    let dup = r.raw_tree(&[("40000", b".github", &other), ("40000", b".github", &gh)]);
    let c = r.raw_commit(&dup, &[&a]);
    assert_eq!(
        upd(&r, &a, &c).uninspectable,
        Some(Uninspectable::Malformed(dup))
    );
    let unsorted = r.raw_tree(&[("100644", b"z", &blob), ("40000", b".github", &gh)]);
    let c = r.raw_commit(&unsorted, &[&a]);
    assert_eq!(
        upd(&r, &a, &c).uninspectable,
        Some(Uninspectable::Malformed(unsorted))
    );
    // A bad mode.
    let badmode = r.raw_tree(&[("100666x", b".gitlab-ci.yml", &blob)]);
    let c = r.raw_commit(&badmode, &[&a]);
    assert_eq!(
        upd(&r, &a, &c).uninspectable,
        Some(Uninspectable::Malformed(badmode))
    );
    // A commit object without a tree line.
    let nocommit = r.write_loose("commit", b"author t <t@e> 0 +0000\n\nx\n");
    assert_eq!(
        upd(&r, &a, &nocommit).uninspectable,
        Some(Uninspectable::Malformed(nocommit))
    );
    // A well-formed raw tree reads like git's own.
    let good = r.raw_tree(&[("40000", b".github", &gh), ("100644", b"README.md", &blob)]);
    let c = r.raw_commit(&good, &[&a]);
    let i = upd(&r, &a, &c);
    assert_eq!(i.uninspectable, None);
    assert_eq!(kinds(&i), vec![(WF.into(), ChangeKind::Modified)]);
}

// @spec GATE-PUSH-028
#[test]
fn push_028_forgery_resistant() {
    let (r, a) = base();
    r.write(WF, V2);
    let b = r.commit("v2");
    let want = upd(&r, &a, &b);
    assert_eq!(kinds(&want), vec![(WF.into(), ChangeKind::Modified)]);
    // A replace ref making `b` look like `a`, grafts and a commit graph: all ignored.
    r.git(&["replace", &b, &a]);
    std::fs::write(r.gitdir().join("info/grafts"), format!("{b}\n")).unwrap();
    r.git(&["commit-graph", "write", "--reachable"]);
    assert_eq!(upd(&r, &a, &b), want);
    // Objects only reachable through alternates aren't read.
    let other = r.sibling();
    other.write(WF, V3);
    let x = other.commit("elsewhere");
    std::fs::create_dir_all(r.gitdir().join("objects/info")).unwrap();
    std::fs::write(
        r.gitdir().join("objects/info/alternates"),
        format!("{}\n", other.gitdir().join("objects").display()),
    )
    .unwrap();
    assert!(r.git(&["cat-file", "-t", &x]) == "commit", "git sees it");
    assert_eq!(
        upd(&r, &a, &x).uninspectable,
        Some(Uninspectable::Missing(x))
    );
}

// @spec GATE-PUSH-027
#[test]
fn push_027_tags_are_followed_to_commits() {
    let (r, a) = base();
    r.write(WF, V2);
    let b = r.commit("v2");
    // An annotated tag: the comparison is of its commit.
    r.git(&["tag", "-a", "-m", "t", "t1", &b]);
    let t1 = r.rev("refs/tags/t1");
    assert_ne!(t1, b);
    let i = insp(&r, &cmd(&a, &t1, "refs/tags/t1"), None);
    assert_eq!(i.new_commit.as_deref(), Some(b.as_str()));
    assert_eq!(kinds(&i), vec![(WF.into(), ChangeKind::Modified)]);
    // A tag of a tag.
    r.git(&["tag", "-a", "-m", "t", "t2", &t1]);
    let t2 = r.rev("refs/tags/t2");
    let i = insp(&r, &cmd(&a, &t2, "refs/tags/t2"), None);
    assert_eq!(i.new_commit.as_deref(), Some(b.as_str()));
    // A moved tag: old-oid is a tag object too.
    let i = insp(&r, &cmd(&t1, &t2, "refs/tags/t"), None);
    assert_eq!(i.base_commit.as_deref(), Some(b.as_str()));
    assert_eq!(
        i,
        Inspection {
            refname: "refs/tags/t".into(),
            changes: vec![],
            base: Some(Base::Old),
            base_commit: Some(b.clone()),
            new_commit: Some(b.clone()),
            uninspectable: None,
        }
    );
    // A lightweight tag is just a commit.
    let i = insp(&r, &cmd(&a, &b, "refs/tags/light"), None);
    assert_eq!(i.new_commit.as_deref(), Some(b.as_str()));
}

// @spec GATE-PUSH-027
#[test]
fn push_027_tag_chains_and_tags_of_trees_or_blobs() {
    let (r, a) = base();
    // Chains of 8 tags are followed; 9 are not.
    let mut t = a.clone();
    let mut chain = vec![];
    for k in 1..=9 {
        r.git(&["tag", "-a", "-m", "t", &format!("c{k}"), &t]);
        t = r.rev(&format!("refs/tags/c{k}"));
        chain.push(t.clone());
    }
    let i = insp(&r, &cmd(&a, &chain[7], "refs/tags/c8"), None);
    assert_eq!(i.uninspectable, None);
    assert_eq!(i.new_commit.as_deref(), Some(a.as_str()));
    let i = insp(&r, &cmd(&a, &chain[8], "refs/tags/c9"), None);
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::NotACommit(chain[8].clone()))
    );
    assert!(i.is_change());
    // A tag of a tree, of a blob, and a tree or blob pushed as a ref.
    let tree = r.tree(&a);
    let blob = r.blob(&a, WF);
    r.git(&["tag", "-a", "-m", "t", "ttree", &tree]);
    r.git(&["tag", "-a", "-m", "t", "tblob", &blob]);
    for (o, name) in [
        (r.rev("refs/tags/ttree"), "refs/tags/ttree"),
        (r.rev("refs/tags/tblob"), "refs/tags/tblob"),
        (tree.clone(), "refs/tags/rawtree"),
        (blob.clone(), "refs/heads/rawblob"),
    ] {
        let i = insp(&r, &cmd(&a, &o, name), None);
        assert_eq!(
            i.uninspectable,
            Some(Uninspectable::NotACommit(o.clone())),
            "{name}"
        );
        assert!(i.is_change());
    }
}

// =============================================================================================
// GATE-PUSH-026/029/031: new branches and tags

fn newref(r: &Repo, new: &str, ad: Option<&[AdvertisedRef]>) -> Inspection {
    insp(r, &cmd(&r.zero(), new, "refs/heads/feat"), ad)
}

// @spec GATE-PUSH-029
#[test]
fn push_029_new_ref_without_an_advertisement() {
    let (r, a) = base();
    let i = newref(&r, &a, None);
    assert_eq!(i.uninspectable, Some(Uninspectable::NoAdvertisement));
    assert_eq!(i.changes, vec![]);
    assert!(i.is_change());
    // Even a branch without any CI file: muzzle can't know what the remote has.
    let r2 = Repo::new();
    r2.write("README.md", b"x\n");
    let c = r2.commit("x");
    assert_eq!(
        newref(&r2, &c, None).uninspectable,
        Some(Uninspectable::NoAdvertisement)
    );
}

// @spec GATE-PUSH-026
#[test]
fn push_026_empty_repository() {
    // No protected ref advertised: the base is empty.
    let r = Repo::new();
    r.write("README.md", b"x\n");
    let a = r.commit("no ci");
    assert_eq!(
        newref(&r, &a, Some(&[])),
        Inspection {
            refname: "refs/heads/feat".into(),
            changes: vec![],
            base: Some(Base::Empty),
            base_commit: None,
            new_commit: Some(a.clone()),
            uninspectable: None,
        }
    );
    // Any CI file asks, all of them listed as added.
    r.write(WF, V1).write(".gitlab-ci.yml", b"x\n");
    let b = r.commit("ci");
    let i = newref(&r, &b, Some(&[]));
    assert!(i.is_change());
    assert_eq!(i.base, Some(Base::Empty));
    assert_eq!(
        i.changes,
        vec![
            Change {
                path: WF.into(),
                kind: ChangeKind::Added,
                old: None,
                new: e(F, &r.blob(&b, WF)),
            },
            Change {
                path: ".gitlab-ci.yml".into(),
                kind: ChangeKind::Added,
                old: None,
                new: e(F, &r.blob(&b, ".gitlab-ci.yml")),
            },
        ]
    );
    // The first push of `main` itself to an empty repository: the same.
    let i = insp(&r, &cmd(&r.zero(), &b, "refs/heads/main"), Some(&[]));
    assert!(i.is_change());
    assert_eq!(i.base, Some(Base::Empty));
    assert_eq!(i.changes.len(), 2);
    // An advertisement of unprotected refs only is an empty base too.
    let i = newref(&r, &b, Some(&[]));
    assert_eq!(i.base, Some(Base::Empty));
}

// @spec GATE-PUSH-026, GATE-PUSH-031
#[test]
fn push_026_branch_off_the_tip() {
    let (r, main) = base();
    let ad = adv(&[(&main, "refs/heads/main")]);
    // A new branch with main's CI files: not a change.
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("src/x.rs", b"x\n");
    let f = r.commit("feature");
    assert_eq!(
        newref(&r, &f, Some(&ad)),
        Inspection {
            refname: "refs/heads/feat".into(),
            changes: vec![],
            base: Some(Base::Protected("refs/heads/main".into())),
            base_commit: Some(main.clone()),
            new_commit: Some(f.clone()),
            uninspectable: None,
        }
    );
    // The same commit as main, pushed as a new branch.
    assert!(!newref(&r, &main, Some(&ad)).is_change());
    // A new branch adding a workflow: listed against main.
    r.write(".github/workflows/new.yml", b"on: push\n");
    let g = r.commit("wf");
    let i = newref(&r, &g, Some(&ad));
    assert!(i.is_change());
    assert_eq!(
        kinds(&i),
        vec![(".github/workflows/new.yml".into(), ChangeKind::Added)]
    );
    assert_eq!(i.base, Some(Base::Protected("refs/heads/main".into())));
    assert_eq!(i.base_commit.as_deref(), Some(main.as_str()));
    // A new branch removing main's workflow.
    r.git(&["checkout", "-q", "-b", "rm", &main]);
    r.rm(WF);
    let h = r.commit("rm wf");
    assert_eq!(
        kinds(&newref(&r, &h, Some(&ad))),
        vec![(WF.into(), ChangeKind::Removed)]
    );
}

// @spec GATE-PUSH-026
#[test]
fn push_026_fork_point_of_a_stale_branch() {
    // main: c1 (v1) -> c2 (v2). The branch left at c1 and never touched CI.
    let (r, c1) = base();
    r.write(WF, V2);
    let c2 = r.commit("main moves on");
    r.git(&["checkout", "-q", "-b", "feat", &c1]);
    r.write("src/x.rs", b"x\n");
    let f = r.commit("work");
    let ad = adv(&[(&c2, "refs/heads/main")]);
    let i = newref(&r, &f, Some(&ad));
    assert_eq!(
        i,
        Inspection {
            refname: "refs/heads/feat".into(),
            changes: vec![],
            base: Some(Base::Protected("refs/heads/main".into())),
            base_commit: Some(c1.clone()),
            new_commit: Some(f.clone()),
            uninspectable: None,
        }
    );
    // The same branch changing the workflow itself: listed against the fork point, so the
    // list shows the branch's change (v1 -> v3), not main's since.
    r.write(WF, V3);
    let g = r.commit("own change");
    let i = newref(&r, &g, Some(&ad));
    assert!(i.is_change());
    assert_eq!(
        i.changes,
        vec![Change {
            path: WF.into(),
            kind: ChangeKind::Modified,
            old: e(F, &r.blob(&c1, WF)),
            new: e(F, &r.blob(&g, WF)),
        }]
    );
    assert_eq!(i.base_commit.as_deref(), Some(c1.as_str()));
}

// @spec GATE-PUSH-026, GATE-PUSH-031
#[test]
fn push_026_several_protected_refs() {
    // main moved to v2; release/1.x branched at v1 and moved to v3. A fix branched from
    // release matches neither main's tip (v2) nor its fork point with main (v1), only release.
    let (r, c1) = base();
    r.git(&["branch", "release/1.x"]);
    r.write(WF, V2);
    let m = r.commit("main v2");
    r.git(&["checkout", "-q", "release/1.x"]);
    r.write(WF, V3);
    let rel = r.commit("release v3");
    r.git(&["checkout", "-q", "-b", "fix", &rel]);
    r.write("src/fix.rs", b"x\n");
    let f = r.commit("fix on 1.x");
    // Advertised in any order, matching release is enough.
    for ad in [
        adv(&[(&m, "refs/heads/main"), (&rel, "refs/heads/release/1.x")]),
        adv(&[(&rel, "refs/heads/release/1.x"), (&m, "refs/heads/main")]),
    ] {
        let i = newref(&r, &f, Some(&ad));
        assert!(!i.is_change(), "{i:?}");
        assert_eq!(
            i.base,
            Some(Base::Protected("refs/heads/release/1.x".into()))
        );
        assert_eq!(i.base_commit.as_deref(), Some(rel.as_str()));
    }
    // A branch from the shared fork point (v1) matches main's fork point and release's:
    // main is named, at the fork point.
    r.git(&["checkout", "-q", "-b", "old", &c1]);
    r.write("y", b"y\n");
    let o = r.commit("old work");
    let ad = adv(&[(&rel, "refs/heads/release/1.x"), (&m, "refs/heads/main")]);
    let i = newref(&r, &o, Some(&ad));
    assert!(!i.is_change());
    assert_eq!(i.base, Some(Base::Protected("refs/heads/main".into())));
    assert_eq!(i.base_commit.as_deref(), Some(c1.as_str()));
    // Matching main and release alike: main is named.
    let (r, c) = base();
    r.git(&["branch", "release/2"]);
    r.git(&["branch", "master"]);
    r.git(&["branch", "release/1"]);
    let all = adv(&[
        (&c, "refs/heads/release/2"),
        (&c, "refs/heads/release/1"),
        (&c, "refs/heads/master"),
        (&c, "refs/heads/main"),
    ]);
    assert_eq!(
        newref(&r, &c, Some(&all)).base,
        Some(Base::Protected("refs/heads/main".into()))
    );
    // Without main: master; without both: the first by byte order.
    assert_eq!(
        newref(&r, &c, Some(&all[..3])).base,
        Some(Base::Protected("refs/heads/master".into()))
    );
    assert_eq!(
        newref(&r, &c, Some(&all[..2])).base,
        Some(Base::Protected("refs/heads/release/1".into()))
    );
    // A change against every protected ref is named against the first readable in that order.
    r.write(".github/workflows/x.yml", b"x\n");
    let x = r.commit("x");
    let i = newref(&r, &x, Some(&all[..2]));
    assert!(i.is_change());
    assert_eq!(i.base, Some(Base::Protected("refs/heads/release/1".into())));
}

// @spec GATE-PUSH-026, GATE-PUSH-029
#[test]
fn push_029_protected_refs_missing_locally() {
    let (r, main) = base();
    let ghost = "9".repeat(40);
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    // release/2 moved since the last fetch; main is here and matches: fine.
    let ad = adv(&[(&ghost, "refs/heads/release/2"), (&main, "refs/heads/main")]);
    let i = newref(&r, &f, Some(&ad));
    assert!(!i.is_change());
    assert_eq!(i.base, Some(Base::Protected("refs/heads/main".into())));
    // A branch that changes CI: main is readable but doesn't match, release/2 isn't fetched.
    // It asks with the list against main (a fetch may never bring release/2), not refuses.
    r.write(WF, V3);
    let g = r.commit("ci");
    let i = newref(&r, &g, Some(&ad));
    assert!(i.is_change());
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::Skipped(s(&["refs/heads/release/2"])))
    );
    assert_eq!(
        kinds(&i),
        vec![(WF.into(), ChangeKind::Modified)],
        "listed against main"
    );
    // Nothing skipped: a plain change.
    let ad2 = adv(&[(&main, "refs/heads/main")]);
    assert_eq!(newref(&r, &g, Some(&ad2)).uninspectable, None);
    // Every protected ref missing.
    let ghost2 = "8".repeat(40);
    let ad3 = adv(&[
        (&ghost, "refs/heads/release/2"),
        (&ghost2, "refs/heads/main"),
    ]);
    let i = newref(&r, &f, Some(&ad3));
    assert!(i.is_change());
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::NotFetched(s(&[
            "refs/heads/main",
            "refs/heads/release/2"
        ])))
    );
    // An advertised id of the wrong length for the repository (a SHA-256 host, a SHA-1 clone):
    // no fetch can fix it, so it asks.
    let ad4 = adv(&[(&"9".repeat(64), "refs/heads/main")]);
    assert_eq!(
        newref(&r, &f, Some(&ad4)).uninspectable,
        Some(Uninspectable::Skipped(s(&["refs/heads/main"])))
    );
    // A protected tip that is corrupt is skipped, and still asks: fetching wouldn't help.
    let (r, main) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write(WF, V2);
    let g = r.commit("g");
    let other = r.write_loose("blob", b"zz");
    overwrite(&r.loose(&main), &std::fs::read(r.loose(&other)).unwrap());
    let i = newref(&r, &g, Some(&adv(&[(&main, "refs/heads/main")])));
    assert!(i.is_change());
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::Skipped(s(&["refs/heads/main"])))
    );
}

// @spec GATE-PUSH-026
#[test]
fn push_026_unrelated_history() {
    let (r, main) = base();
    let ad = adv(&[(&main, "refs/heads/main")]);
    // An orphan branch with main's CI files: equal to the tip.
    r.git(&["checkout", "-q", "--orphan", "o1"]);
    r.git(&["rm", "-rqf", "."]);
    r.write(WF, V1);
    let o1 = r.commit("orphan same");
    assert!(!newref(&r, &o1, Some(&ad)).is_change());
    // With different ones: no fork point, compared with the tip.
    r.write(WF, V2);
    let o2 = r.commit("orphan different");
    let i = newref(&r, &o2, Some(&ad));
    assert!(i.is_change());
    assert_eq!(i.base_commit.as_deref(), Some(main.as_str()));
    assert_eq!(kinds(&i), vec![(WF.into(), ChangeKind::Modified)]);
}

// @spec GATE-PUSH-026
#[test]
fn push_026_criss_cross_merge_bases() {
    // c0; main: A1 (wf=a); side: B1 (wf=b); M1 = main + B1 (keeps a); M2 = side + A1 (keeps b).
    // merge-base(M3, M2) = {A1, B1}, where M3 is main moving on (wf=c). The branch at M2 has
    // wf=b, equal to B1: not a change, though A1 (the other merge base) differs.
    let r = Repo::new();
    r.write("README.md", b"0\n");
    let c0 = r.commit("c0");
    r.write(WF, b"a\n");
    let a1 = r.commit("A1");
    r.git(&["checkout", "-q", "-b", "side", &c0]);
    r.write(WF, b"b\n");
    let b1 = r.commit("B1");
    r.git(&["checkout", "-q", "main"]);
    r.git(&["merge", "-q", "--no-ff", "-s", "ours", "-m", "M1", &b1]);
    r.git(&["checkout", "-q", "side"]);
    r.git(&["merge", "-q", "--no-ff", "-s", "ours", "-m", "M2", &a1]);
    let m2 = r.head();
    r.git(&["checkout", "-q", "main"]);
    r.write(WF, b"c\n");
    let m3 = r.commit("M3");
    let bases = r.git(&["merge-base", "--all", &m3, &m2]);
    let mut bases: Vec<&str> = bases.lines().collect();
    bases.sort();
    let mut want = vec![a1.as_str(), b1.as_str()];
    want.sort();
    assert_eq!(bases, want, "the fixture has two merge bases");
    let i = newref(&r, &m2, Some(&adv(&[(&m3, "refs/heads/main")])));
    assert!(!i.is_change(), "{i:?}");
    assert_eq!(i.base_commit.as_deref(), Some(b1.as_str()));
}

// @spec GATE-PUSH-026
#[test]
fn push_026_fork_point_search_limits() {
    // A stale branch whose fork point is past the walk's limits: only the tip is compared.
    let (r, c1) = base();
    for k in 0..10 {
        r.write("n", format!("{k}\n").as_bytes());
        r.commit("main");
    }
    r.write(WF, V2);
    let tip = r.commit("main v2");
    r.git(&["checkout", "-q", "-b", "feat", &c1]);
    r.write("x", b"x\n");
    let f = r.commit("work");
    let ad = adv(&[(&tip, "refs/heads/main")]);
    assert!(
        !newref(&r, &f, Some(&ad)).is_change(),
        "within the default limits"
    );
    let tight = CiLimits {
        walk: WalkLimits {
            max_commits: 3,
            ..WalkLimits::default()
        },
        ..lim()
    };
    let i = inspect(
        &r.gitdir(),
        &cmd(&r.zero(), &f, "refs/heads/feat"),
        &ci(),
        Some(&ad),
        tight,
    )
    .unwrap();
    assert!(i.is_change());
    assert_eq!(i.base_commit.as_deref(), Some(tip.as_str()));
    assert_eq!(i.uninspectable, None);
}

// @spec GATE-PUSH-026
#[test]
fn push_026_shallow_repository() {
    // A shallow clone can't walk to a fork point: up-to-date branches still match the tip.
    let (src, c1) = base();
    src.write(WF, V2);
    let c2 = src.commit("v2");
    let d = tempfile::tempdir().unwrap();
    let dst = d.path().join("shallow");
    let o = Cmd::new("git")
        .args(["clone", "-q", "--depth", "1", "--no-local"])
        .arg(format!("file://{}", src.dir.display()))
        .arg(&dst)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let r = Repo {
        _d: d,
        dir: dst,
        hexlen: 40,
    };
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    let ad = adv(&[(&c2, "refs/heads/main")]);
    assert!(!newref(&r, &f, Some(&ad)).is_change());
    r.write(WF, V3);
    let g = r.commit("g");
    assert!(newref(&r, &g, Some(&ad)).is_change());
    let _ = c1;
}

// @spec GATE-PUSH-026, GATE-PUSH-027
#[test]
fn push_026_tags_on_both_sides() {
    let (r, main) = base();
    // A protected tag pattern whose advertised id is an annotated tag: followed to its commit.
    r.git(&["tag", "-a", "-m", "t", "v1", &main]);
    let v1 = r.rev("refs/tags/v1");
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    let i = newref(&r, &f, Some(&adv(&[(&v1, "refs/tags/v1")])));
    assert!(!i.is_change());
    assert_eq!(i.base, Some(Base::Protected("refs/tags/v1".into())));
    assert_eq!(i.base_commit.as_deref(), Some(main.as_str()));
    // A new annotated tag of main's tip.
    r.git(&["tag", "-a", "-m", "t", "rel", &main]);
    let rel = r.rev("refs/tags/rel");
    let i = insp(
        &r,
        &cmd(&r.zero(), &rel, "refs/tags/rel"),
        Some(&adv(&[(&main, "refs/heads/main")])),
    );
    assert!(!i.is_change());
    assert_eq!(i.new_commit.as_deref(), Some(main.as_str()));
    // A new ref whose commit isn't here.
    let ghost = "9".repeat(40);
    assert_eq!(
        newref(&r, &ghost, Some(&adv(&[(&main, "refs/heads/main")]))).uninspectable,
        Some(Uninspectable::Missing(ghost))
    );
}

// =============================================================================================
// GATE-CH-008: the prompt; GATE-MSG-003: the refusal; GATE-CH-009: the session key;
// GATE-PUSH-030: the audit record

fn ch(path: &str, kind: ChangeKind, old: Option<Entry>, new: Option<Entry>) -> Change {
    Change {
        path: path.into(),
        kind,
        old,
        new,
    }
}

fn changed(
    refname: &str,
    base: Base,
    bc: Option<&str>,
    nc: &str,
    changes: Vec<Change>,
) -> Inspection {
    Inspection {
        refname: refname.into(),
        changes,
        base: Some(base),
        base_commit: bc.map(str::to_string),
        new_commit: Some(nc.into()),
        uninspectable: None,
    }
}

fn short(o: &str) -> &str {
    &o[..7]
}

// @spec GATE-CH-008
#[test]
fn ch_008_line_counts_and_kinds() {
    let r = Repo::new();
    let b3 = r.write_loose("blob", b"a\nb\nc\n");
    let b5 = r.write_loose("blob", b"1\n2\n3\n4\n5\n");
    let b1 = r.write_loose("blob", b"one\n");
    let b0 = r.write_loose("blob", b"");
    let b2nl = r.write_loose("blob", b"a\nb");
    let base = "a".repeat(40);
    let new = "b".repeat(40);
    let i = changed(
        "refs/heads/feat",
        Base::Old,
        Some(&base),
        &new,
        vec![
            ch(
                ".github/workflows/a.yml",
                ChangeKind::Added,
                None,
                e(F, &b1),
            ),
            ch(
                ".github/workflows/b.yml",
                ChangeKind::Added,
                None,
                e(F, &b0),
            ),
            ch(
                ".github/workflows/c.yml",
                ChangeKind::Modified,
                e(F, &b3),
                e(F, &b5),
            ),
            ch(
                ".github/workflows/d.yml",
                ChangeKind::Modified,
                e(F, &b5),
                e(F, &b1),
            ),
            ch(
                ".github/workflows/e.yml",
                ChangeKind::Removed,
                e(F, &b3),
                None,
            ),
            ch(
                ".github/workflows/f.yml",
                ChangeKind::Added,
                None,
                e(F, &b2nl),
            ),
            ch(
                ".github/workflows/g.yml",
                ChangeKind::Modified,
                e(F, &b3),
                e(X, &b3),
            ),
        ],
    );
    assert_eq!(
        prompt_lines(&r.gitdir(), &ci_paths(&[]), &[i]),
        vec![
            format!(
                "feat changes CI definitions (against its current tip {}):",
                short(&base)
            ),
            "  .github/workflows/a.yml  added  1 line".to_string(),
            "  .github/workflows/b.yml  added  0 lines".into(),
            "  .github/workflows/c.yml  modified  3 → 5 lines".into(),
            "  .github/workflows/d.yml  modified  5 → 1 line".into(),
            "  .github/workflows/e.yml  removed  3 lines".into(),
            "  .github/workflows/f.yml  added  2 lines".into(),
            "  .github/workflows/g.yml  modified  3 → 3 lines (mode 100644 → 100755)".into(),
            // The full path list wouldn't fit in 160 characters: the CI directories instead.
            format!("  see: git diff {base}..{new} -- .github/workflows"),
        ]
    );
}

// @spec GATE-CH-008
#[test]
fn ch_008_binary_large_symlink_submodule_unreadable() {
    let r = Repo::new();
    let text = r.write_loose("blob", b"a\nb\nc\n");
    let bin = r.write_loose("blob", b"\x7fELF\x00\x01\x02\x03\x04\x05");
    let bin2 = r.write_loose("blob", &[0u8; 20]);
    let mib = vec![b'x'; 1024 * 1024];
    let at_limit = r.write_loose("blob", &mib);
    let mut over = mib.clone();
    over.push(b'\n');
    let big = r.write_loose("blob", &over);
    let link = r.write_loose("blob", b"../elsewhere");
    let link2 = r.write_loose("blob", b"../other\x1b[2J");
    let ghost = "9".repeat(40);
    let sub1 = "1234567".to_string() + &"0".repeat(33);
    let sub2 = "89abcde".to_string() + &"0".repeat(33);
    let base = "a".repeat(40);
    let new = "b".repeat(40);
    let i = changed(
        "refs/heads/feat",
        Base::Old,
        Some(&base),
        &new,
        vec![
            ch(".github/a", ChangeKind::Modified, e(F, &text), e(F, &bin)),
            ch(
                ".github/actions/b",
                ChangeKind::Modified,
                e(F, &bin),
                e(F, &bin2),
            ),
            ch(".github/actions/c", ChangeKind::Added, None, e(F, &bin)),
            ch(
                ".github/actions/d",
                ChangeKind::Added,
                None,
                e(F, &at_limit),
            ),
            ch(
                ".github/actions/e",
                ChangeKind::Modified,
                e(F, &text),
                e(F, &big),
            ),
            ch(
                ".github/actions/sub",
                ChangeKind::Modified,
                e(G, &sub1),
                e(G, &sub2),
            ),
            ch(".github/actions/sub2", ChangeKind::Added, None, e(G, &sub2)),
            ch(".github/workflows", ChangeKind::Added, None, e(L, &link)),
            ch(
                ".github/workflows/x",
                ChangeKind::Modified,
                e(F, &text),
                e(L, &link2),
            ),
            ch(
                ".gitlab-ci.yml",
                ChangeKind::Modified,
                e(F, &ghost),
                e(F, &text),
            ),
        ],
    );
    let lines = prompt_lines(&r.gitdir(), &ci_paths(&[]), &[i]);
    assert_eq!(
        lines[1..11],
        [
            "  .github/a  modified  3 lines → 10 bytes",
            "  .github/actions/b  modified  10 → 20 bytes",
            "  .github/actions/c  added  10 bytes",
            "  .github/actions/d  added  1 line",
            "  .github/actions/e  modified  3 lines → 1048577 bytes",
            "  .github/actions/sub  modified  submodule 1234567 → 89abcde",
            "  .github/actions/sub2  added  submodule 89abcde",
            "  .github/workflows  added  symlink to ../elsewhere",
            "  .github/workflows/x  modified  3 lines → symlink to ../other\x1b[2J",
            "  .gitlab-ci.yml  modified  unreadable → 3 lines",
        ]
    );
}

// @spec GATE-CH-008
#[test]
fn ch_008_ten_paths_then_and_n_more() {
    let r = Repo::new();
    let b = r.write_loose("blob", b"x\n");
    let base = "a".repeat(40);
    let new = "b".repeat(40);
    let mk = |n: usize| {
        changed(
            "refs/heads/feat",
            Base::Old,
            Some(&base),
            &new,
            (0..n)
                .map(|k| {
                    ch(
                        &format!(".github/workflows/w{k:02}.yml"),
                        ChangeKind::Added,
                        None,
                        e(F, &b),
                    )
                })
                .collect(),
        )
    };
    for (n, more) in [
        (1, None),
        (10, None),
        (11, Some("  and 1 more")),
        (12, Some("  and 2 more")),
        (60, Some("  and 50 more")),
    ] {
        let lines = prompt_lines(&r.gitdir(), &ci_paths(&[]), &[mk(n)]);
        let listed = lines.iter().filter(|l| l.contains("  added  ")).count();
        assert_eq!(listed, n.min(10), "{n}");
        assert_eq!(
            lines
                .iter()
                .find(|l| l.starts_with("  and "))
                .map(String::as_str),
            more,
            "{n}"
        );
        // The diff command names every changed path while the line fits in 160 characters,
        // and the CI directory otherwise.
        let diff = lines.last().unwrap();
        assert!(
            diff.starts_with(&format!("  see: git diff {base}..{new} -- ")),
            "{diff}"
        );
        assert!(diff.chars().count() <= 160, "{diff}");
        if n <= 2 {
            assert_eq!(diff.matches(".github/workflows/w").count(), n, "{n}");
        } else {
            assert!(diff.ends_with(" -- .github/workflows"), "{n}: {diff}");
        }
        assert_eq!(lines.len(), 1 + n.min(10) + usize::from(n > 10) + 1, "{n}");
    }
}

// @spec GATE-CH-008
#[test]
fn ch_008_bases_and_several_refs() {
    let r = Repo::new();
    let b = r.write_loose("blob", b"x\n");
    let base = "a".repeat(40);
    let new = "b".repeat(40);
    let new2 = "c".repeat(40);
    let add = |p: &str| vec![ch(p, ChangeKind::Added, None, e(F, &b))];
    let lines = prompt_lines(
        &r.gitdir(),
        &ci_paths(&[]),
        &[
            changed(
                "refs/heads/feat",
                Base::Protected("refs/heads/main".into()),
                Some(&base),
                &new,
                add(WF),
            ),
            // A command without CI changes adds nothing.
            changed("refs/heads/quiet", Base::Old, Some(&base), &new, vec![]),
            changed(
                "refs/tags/v1",
                Base::Empty,
                None,
                &new2,
                add(".gitlab-ci.yml"),
            ),
            changed(
                "refs/heads/release/2",
                Base::Protected("refs/heads/release/1".into()),
                Some(&base),
                &new,
                add(WF),
            ),
            changed("refs/notes/x", Base::Old, Some(&base), &new, add(WF)),
        ],
    );
    assert_eq!(
        lines,
        vec![
            format!(
                "feat changes CI definitions (against main at {}):",
                short(&base)
            ),
            format!("  {WF}  added  1 line"),
            format!("  see: git diff {base}..{new} -- {WF}"),
            "tag v1 changes CI definitions (against an empty repository):".to_string(),
            "  .gitlab-ci.yml  added  1 line".to_string(),
            format!("  see: git diff {EMPTY_TREE_SHA1}..{new2} -- .gitlab-ci.yml"),
            format!(
                "release/2 changes CI definitions (against release/1 at {}):",
                short(&base)
            ),
            format!("  {WF}  added  1 line"),
            format!("  see: git diff {base}..{new} -- {WF}"),
            format!(
                "refs/notes/x changes CI definitions (against its current tip {}):",
                short(&base)
            ),
            format!("  {WF}  added  1 line"),
            format!("  see: git diff {base}..{new} -- {WF}"),
        ]
    );
    // A SHA-256 repository's empty tree.
    let r = Repo::sha256();
    let b = r.write_loose("blob", b"x\n");
    let n = "d".repeat(64);
    let lines = prompt_lines(
        &r.gitdir(),
        &ci_paths(&[]),
        &[changed(
            "refs/heads/main",
            Base::Empty,
            None,
            &n,
            vec![ch(WF, ChangeKind::Added, None, e(F, &b))],
        )],
    );
    // 64-digit ids leave no room for the path within 160 characters.
    assert_eq!(
        lines.last().unwrap(),
        &format!("  see: git diff {EMPTY_TREE_SHA256}..{n} -- .github/workflows")
    );
}

// @spec GATE-CH-008
#[test]
fn ch_008_uninspectable_in_place_of_the_list() {
    let r = Repo::new();
    let i = Inspection {
        refname: "refs/heads/feat".into(),
        changes: vec![],
        base: None,
        base_commit: None,
        new_commit: None,
        uninspectable: Some(Uninspectable::Missing("9".repeat(40))),
    };
    assert_eq!(
        prompt_lines(&r.gitdir(), &ci_paths(&[]), &[i]),
        vec![format!(
            "feat: couldn't inspect the CI files: object {} isn't in the local repository",
            "9".repeat(40)
        )]
    );
    // Skipped refs: the cause, not the list made against the others.
    let b = r.write_loose("blob", b"x\n");
    let i = Inspection {
        refname: "refs/heads/feat".into(),
        changes: vec![ch(WF, ChangeKind::Added, None, e(F, &b))],
        base: Some(Base::Protected("refs/heads/main".into())),
        base_commit: Some("a".repeat(40)),
        new_commit: Some("b".repeat(40)),
        uninspectable: Some(Uninspectable::Skipped(s(&["refs/heads/release/2"]))),
    };
    assert_eq!(
        prompt_lines(&r.gitdir(), &ci_paths(&[]), &[i]),
        vec!["feat: couldn't inspect the CI files: couldn't check against refs/heads/release/2 (not in the local repository)".to_string()]
    );
}

// @spec GATE-CH-008, GATE-PUSH-029
#[test]
fn ch_008_cause_texts() {
    let o = "9".repeat(40);
    for (u, want) in [
        (Uninspectable::Missing(o.clone()), format!("object {o} isn't in the local repository")),
        (Uninspectable::Corrupt(o.clone()), format!("object {o} failed verification")),
        (Uninspectable::Malformed(o.clone()), format!("object {o} doesn't parse")),
        (Uninspectable::NoAdvertisement, "muzzle didn't see the host's refs for this push".into()),
        (Uninspectable::TooManyEntries, "more than 50000 tree entries to compare".into()),
        (Uninspectable::TooSlow, "the comparison took longer than 200 ms".into()),
        (Uninspectable::NotACommit(o.clone()), format!("{o} doesn't lead to a commit")),
        (
            Uninspectable::Skipped(s(&["refs/heads/main", "refs/heads/release/2"])),
            "couldn't check against refs/heads/main, refs/heads/release/2 (not in the local repository)".into(),
        ),
        (
            Uninspectable::NotFetched(s(&["refs/heads/main"])),
            "couldn't check against refs/heads/main (changed on the host since the last fetch)".into(),
        ),
        (
            Uninspectable::NotFetched(s(&["refs/heads/main", "refs/tags/v1"])),
            "couldn't check against refs/heads/main, refs/tags/v1 (changed on the host since the last fetch)".into(),
        ),
    ] {
        assert_eq!(u.to_string(), want);
    }
}

// @spec GATE-CH-008
#[test]
fn ch_008_quoting_and_patterns() {
    let r = Repo::new();
    let b = r.write_loose("blob", b"x\n");
    let base = "a".repeat(40);
    let new = "b".repeat(40);
    let one = |paths: &[&str]| {
        let i = changed(
            "refs/heads/feat",
            Base::Old,
            Some(&base),
            &new,
            paths
                .iter()
                .map(|p| ch(p, ChangeKind::Added, None, e(F, &b)))
                .collect(),
        );
        prompt_lines(&r.gitdir(), &ci_paths(&[]), &[i])
            .last()
            .unwrap()
            .clone()
    };
    // Shell quoting where a path needs it.
    assert_eq!(
        one(&[".github/workflows/a b", ".github/workflows/it's"]),
        format!(
            r"  see: git diff {base}..{new} -- '.github/workflows/a b' '.github/workflows/it'\''s'"
        )
    );
    assert_eq!(
        one(&[".gitlab-ci.yml"]),
        format!("  see: git diff {base}..{new} -- .gitlab-ci.yml")
    );
    // Too long for the line: the CI paths that matched, `/**` dropped, in built-in order.
    assert_eq!(
        one(&[
            ".github/workflows/a.yml",
            ".github/workflows/b.yml",
            ".github/actions/x/action.yml",
            ".gitlab-ci.yml"
        ]),
        format!(
            "  see: git diff {base}..{new} -- .github/workflows .github/actions .gitlab-ci.yml"
        )
    );
    // A matched glob that still has a wildcard becomes a quoted glob pathspec.
    let i = changed(
        "refs/heads/feat",
        Base::Old,
        Some(&base),
        &new,
        (0..4)
            .map(|k| {
                ch(
                    &format!("a{k}/b/c/Jenkinsfile"),
                    ChangeKind::Added,
                    None,
                    e(F, &b),
                )
            })
            .collect(),
    );
    assert_eq!(
        prompt_lines(&r.gitdir(), &ci_paths(&s(&["**/Jenkinsfile"])), &[i])
            .last()
            .unwrap(),
        &format!("  see: git diff {base}..{new} -- ':(glob)**/Jenkinsfile'")
    );
}

// @spec GATE-CH-008, GATE-UI-004
#[test]
fn ch_008_control_characters_reach_the_screen_escaped() {
    use sandbox_core::gate::Class;
    use sandbox_core::gate::ui::{ActionView, PromptView, render};
    use sandbox_core::policy::LayerKind;
    let r = Repo::new();
    let b = r.write_loose("blob", b"x\n");
    let base = "a".repeat(40);
    let new = "b".repeat(40);
    let i = changed(
        "refs/heads/feat",
        Base::Old,
        Some(&base),
        &new,
        vec![
            ch(
                ".github/workflows/\x1b[31mred.yml",
                ChangeKind::Added,
                None,
                e(F, &b),
            ),
            ch(
                ".github/workflows/\r\nfake: line.yml",
                ChangeKind::Added,
                None,
                e(F, &b),
            ),
            ch(
                ".github/workflows/\u{202e}lmy.yml",
                ChangeKind::Added,
                None,
                e(F, &b),
            ),
        ],
    );
    let details = prompt_lines(&r.gitdir(), &ci_paths(&[]), &[i]);
    let view = PromptView {
        sigil: "K7QF".into(),
        process: None,
        host: "github.com".into(),
        port: 443,
        action: Some(ActionView {
            class: Class::Write,
            method: "POST".into(),
            path: "/o/r.git/git-receive-pack".into(),
            rules: vec![(
                "git-push-ci".into(),
                LayerKind::Builtin,
                "Pushing changes to CI definitions".into(),
            )],
            details,
        }),
        private_addr: None,
        reason: None,
        timeout_secs: 60,
    };
    let out = render(&view);
    let all = out.join("\n");
    for l in &out {
        assert!(
            !l.chars().any(|c| c.is_control()),
            "control character in {l:?}"
        );
    }
    assert!(
        all.contains(r".github/workflows/\u{1b}[31mred.yml  added  1 line"),
        "{all}"
    );
    assert!(
        all.contains(r".github/workflows/\u{d}\u{a}fake: line.yml  added  1 line"),
        "{all}"
    );
    assert!(all.contains(r".github/workflows/\u{202e}lmy.yml"), "{all}");
    // The details follow the rules and come before the choices.
    let rules_at = out
        .iter()
        .position(|l| l.contains("git-push-ci: [builtin]"))
        .unwrap();
    let first = out
        .iter()
        .position(|l| l.contains("feat changes CI definitions"))
        .unwrap();
    let choice = out
        .iter()
        .position(|l| l.contains("[o] allow once"))
        .unwrap();
    assert!(rules_at < first && first < choice, "{all}");
    // No line is wider than the 160-character cap plus the frame.
    assert!(out.iter().all(|l| l.chars().count() <= 164), "{all}");
}

// @spec GATE-UI-004
#[test]
fn ui_004_long_detail_lines_are_cut_in_the_middle() {
    use sandbox_core::gate::Class;
    use sandbox_core::gate::ui::{ActionView, PromptView, render};
    use sandbox_core::policy::LayerKind;
    let long = format!("  {}", "y".repeat(400));
    let view = PromptView {
        sigil: "K7QF".into(),
        process: None,
        host: "github.com".into(),
        port: 443,
        action: Some(ActionView {
            class: Class::Write,
            method: "POST".into(),
            path: "/".into(),
            rules: vec![("git-push-ci".into(), LayerKind::Builtin, "r".into())],
            details: vec![long.clone()],
        }),
        private_addr: None,
        reason: None,
        timeout_secs: 60,
    };
    let out = render(&view);
    let l = out.iter().find(|l| l.contains("yyyy")).unwrap();
    assert!(l.contains('…'), "{l}");
    assert_eq!(l.matches('y').count(), 159 - 2, "{l}");
}

// @spec GATE-MSG-003
#[test]
fn msg_003_ng_action() {
    let b = "1".repeat(40);
    let add = |paths: &[&str]| {
        changed(
            "refs/heads/feat",
            Base::Old,
            Some(&b),
            &b,
            paths
                .iter()
                .map(|p| ch(p, ChangeKind::Added, None, e(F, &b)))
                .collect(),
        )
    };
    assert_eq!(
        ng_action(&add(&[WF])),
        format!("push changing CI definitions ({WF})")
    );
    assert_eq!(
        ng_action(&add(&[
            ".github/workflows/a.yml",
            ".github/workflows/b.yml",
            ".gitlab-ci.yml"
        ])),
        "push changing CI definitions (.github/workflows/a.yml, and 2 more)"
    );
    assert_eq!(
        ng_action(&add(&[
            ".github/workflows/a.yml",
            ".github/workflows/b.yml"
        ])),
        "push changing CI definitions (.github/workflows/a.yml, and 1 more)"
    );
    let mut u = add(&[]);
    u.uninspectable = Some(Uninspectable::NoAdvertisement);
    assert_eq!(
        ng_action(&u),
        "push changing CI definitions (not inspectable)"
    );
    let mut u = add(&[WF]);
    u.uninspectable = Some(Uninspectable::Skipped(s(&["refs/heads/main"])));
    assert_eq!(
        ng_action(&u),
        "push changing CI definitions (not inspectable)"
    );
    // Not fetched: the same action when another rule's refusal is the one shown (a deny rule
    // wins over the fetch hint, GATE-PUSH-033); the hint itself is CiFacts::not_fetched.
    u.uninspectable = Some(Uninspectable::NotFetched(s(&["refs/heads/main"])));
    assert_eq!(
        ng_action(&u),
        "push changing CI definitions (not inspectable)"
    );
    // The agent reads it: no control characters, and a long path is cut.
    assert_eq!(
        ng_action(&add(&[".github/workflows/\x1b[2J\n.yml"])),
        r"push changing CI definitions (.github/workflows/\u{1b}[2J\u{a}.yml)"
    );
    let long = format!(".github/workflows/{}.yml", "x".repeat(300));
    let got = ng_action(&add(&[&long]));
    // Cut to 100 characters in the middle (GATE-UI-004's rule).
    let inner = got
        .strip_prefix("push changing CI definitions (")
        .and_then(|x| x.strip_suffix(')'))
        .unwrap();
    assert_eq!(inner.chars().count(), 100, "{got}");
    assert!(
        inner.starts_with(".github/workflows/xxx")
            && inner.ends_with("xxx.yml")
            && inner.contains('…')
    );
}

// @spec GATE-CH-009
#[test]
fn ch_009_session_key_is_the_change() {
    let repo = repo_from_url("https://github.com/o/r.git").unwrap();
    let other = repo_from_url("https://github.com/o/other.git").unwrap();
    let b1 = "1".repeat(40);
    let b2 = "2".repeat(40);
    let base = "a".repeat(40);
    let mk = |r: &str, base_kind: Base, changes: Vec<Change>| {
        changed(r, base_kind, Some(&base), &"c".repeat(40), changes)
    };
    let add = |p: &str, o: &str, m: u32| ch(p, ChangeKind::Added, None, e(m, o));
    let k = |rp: &RepoId, v: &[Inspection]| session_change_key(rp, v);
    let a = k(
        &repo,
        &[mk("refs/heads/a", Base::Old, vec![add(WF, &b1, F)])],
    );
    assert!(!a.is_empty());
    // Another ref, another base, the same files: the same key.
    assert_eq!(
        a,
        k(
            &repo,
            &[mk(
                "refs/heads/b",
                Base::Protected("refs/heads/main".into()),
                vec![add(WF, &b1, F)]
            )]
        )
    );
    // Modified to the same new entry: the same key (it is keyed on what the files become).
    assert_eq!(
        a,
        k(
            &repo,
            &[mk(
                "refs/heads/c",
                Base::Old,
                vec![ch(WF, ChangeKind::Modified, e(F, &b2), e(F, &b1))]
            )]
        )
    );
    // Same change pushed to two refs at once: the same as one.
    assert_eq!(
        a,
        k(
            &repo,
            &[
                mk("refs/heads/a", Base::Old, vec![add(WF, &b1, F)]),
                mk("refs/heads/b", Base::Old, vec![add(WF, &b1, F)])
            ]
        )
    );
    // Anything else differs.
    for diff in [
        k(
            &other,
            &[mk("refs/heads/a", Base::Old, vec![add(WF, &b1, F)])],
        ),
        k(
            &repo,
            &[mk("refs/heads/a", Base::Old, vec![add(WF, &b2, F)])],
        ),
        k(
            &repo,
            &[mk("refs/heads/a", Base::Old, vec![add(WF, &b1, X)])],
        ),
        k(
            &repo,
            &[mk(
                "refs/heads/a",
                Base::Old,
                vec![add(".github/workflows/other.yml", &b1, F)],
            )],
        ),
        k(
            &repo,
            &[mk(
                "refs/heads/a",
                Base::Old,
                vec![ch(WF, ChangeKind::Removed, e(F, &b1), None)],
            )],
        ),
        k(
            &repo,
            &[mk(
                "refs/heads/a",
                Base::Old,
                vec![add(WF, &b1, F), add(".gitlab-ci.yml", &b1, F)],
            )],
        ),
    ] {
        assert_ne!(a, diff);
    }
    // Order of inspections and changes doesn't matter.
    let x = vec![
        mk("refs/heads/a", Base::Old, vec![add(WF, &b1, F)]),
        mk(
            "refs/heads/b",
            Base::Old,
            vec![add(".gitlab-ci.yml", &b2, F)],
        ),
    ];
    let mut y = x.clone();
    y.reverse();
    assert_eq!(k(&repo, &x), k(&repo, &y));
    // An uninspectable push never shares a key with another push.
    let mut u1 = mk("refs/heads/a", Base::Old, vec![]);
    u1.uninspectable = Some(Uninspectable::NoAdvertisement);
    u1.new_commit = Some(b1.clone());
    let mut u2 = u1.clone();
    u2.new_commit = Some(b2.clone());
    assert_ne!(k(&repo, &[u1.clone()]), k(&repo, &[u2]));
    assert_eq!(k(&repo, &[u1.clone()]), k(&repo, &[u1.clone()]));
    assert_ne!(k(&repo, &[u1]), a);
}

// @spec GATE-PUSH-030
#[test]
fn push_030_audit_fields() {
    let b = "1".repeat(40);
    let base = "a".repeat(40);
    let new = "c".repeat(40);
    let v = vec![
        changed(
            "refs/heads/feat",
            Base::Old,
            Some(&base),
            &new,
            vec![
                ch(WF, ChangeKind::Modified, e(F, &b), e(F, &b)),
                ch(".gitlab-ci.yml", ChangeKind::Added, None, e(F, &b)),
            ],
        ),
        changed("refs/heads/quiet", Base::Old, Some(&base), &new, vec![]),
        changed(
            "refs/heads/x",
            Base::Protected("refs/heads/main".into()),
            Some(&base),
            &new,
            vec![ch(WF, ChangeKind::Removed, e(F, &b), None)],
        ),
        changed(
            "refs/tags/v1",
            Base::Empty,
            None,
            &new,
            vec![ch(WF, ChangeKind::Added, None, e(F, &b))],
        ),
        Inspection {
            refname: "refs/heads/u".into(),
            changes: vec![],
            base: None,
            base_commit: None,
            new_commit: None,
            uninspectable: Some(Uninspectable::NoAdvertisement),
        },
    ];
    assert_eq!(
        audit_fields(&v),
        json!({"commands": [
            {"ref": "refs/heads/feat", "base": "old", "changes": [
                {"path": WF, "change": "modified"},
                {"path": ".gitlab-ci.yml", "change": "added"},
            ]},
            {"ref": "refs/heads/x", "base": "refs/heads/main", "changes": [
                {"path": WF, "change": "removed"},
            ]},
            {"ref": "refs/tags/v1", "base": "empty", "changes": [
                {"path": WF, "change": "added"},
            ]},
            {"ref": "refs/heads/u", "base": null, "changes": [],
             "ci_inspect": "muzzle didn't see the host's refs for this push"},
        ]})
    );
    // At most 50 changed paths, counted across commands.
    let many = |r: &str, n: usize| {
        changed(
            r,
            Base::Old,
            Some(&base),
            &new,
            (0..n)
                .map(|k| {
                    ch(
                        &format!(".github/workflows/{k:03}.yml"),
                        ChangeKind::Added,
                        None,
                        e(F, &b),
                    )
                })
                .collect(),
        )
    };
    let a = audit_fields(&[many("refs/heads/a", 40), many("refs/heads/b", 20)]);
    let n: usize = a["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["changes"].as_array().unwrap().len())
        .sum();
    assert_eq!(n, 50);
    assert_eq!(a["more"], json!(10));
    assert_eq!(a["commands"][1]["changes"].as_array().unwrap().len(), 10);
    assert!(
        audit_fields(&[many("refs/heads/a", 50)])
            .get("more")
            .is_none()
    );
    // Path text is stored as is (the audit log is JSON, escaped), not sanitized.
    let odd = audit_fields(&[changed(
        "refs/heads/a",
        Base::Old,
        Some(&base),
        &new,
        vec![ch("\x1b.gitlab-ci.yml", ChangeKind::Added, None, e(F, &b))],
    )]);
    assert_eq!(
        odd["commands"][0]["changes"][0]["path"],
        json!("\x1b.gitlab-ci.yml")
    );
}

// =============================================================================================
// The session's push facts: GATE-PUSH-004/011/015/022..031, GATE-GQL-007, GATE-BI-004

struct Ctx {
    remotes: Vec<RepoId>,
    push_repos: Vec<String>,
    paths: Vec<String>,
    ledger: PushLedger,
    adverts: AdvertBook,
    protected: Vec<String>,
}

impl Ctx {
    fn new() -> Ctx {
        Ctx {
            remotes: vec![repo_from_url("https://github.com/o/r.git").unwrap()],
            push_repos: vec![],
            paths: ci(),
            ledger: PushLedger::default(),
            adverts: AdvertBook::default(),
            protected: protected(),
        }
    }
    fn facts(&self, r: &Repo, req: &Request) -> sandbox_core::gate::ci::PushFacts {
        let gitdir = r.gitdir();
        request_facts(
            req,
            &PushContext {
                gitdir: &gitdir,
                protected: &self.protected,
                remotes: &self.remotes,
                push_repos: &self.push_repos,
                ci_paths: &self.paths,
                ledger: &self.ledger,
                adverts: &self.adverts,
                limits: lim(),
            },
        )
    }
}

fn receive_pack(path: &str, cmds: &[(&str, &str, &str)]) -> Request {
    let mut r = Request::new("POST", "github.com", 443, path);
    let mut body = vec![];
    for (k, (o, n, refname)) in cmds.iter().enumerate() {
        let caps = if k == 0 {
            "\0report-status side-band-64k"
        } else {
            ""
        };
        body.extend(pkt(format!("{o} {n} {refname}{caps}\n").as_bytes()));
    }
    body.extend_from_slice(b"0000PACK");
    r.body_prefix = Some(BodyPrefix {
        bytes: body,
        complete: false,
        undecodable: false,
    });
    r
}

const RP: &str = "/o/r.git/git-receive-pack";

// @spec GATE-PUSH-022, GATE-CH-008, GATE-CH-009, GATE-MSG-003, GATE-PUSH-030
#[test]
fn facts_push_changing_ci() {
    let (r, a) = base();
    r.write(WF, V2);
    let b = r.commit("v2");
    let x = Ctx::new();
    let f = x.facts(&r, &receive_pack(RP, &[(&a, &b, "refs/heads/feat")]));
    assert_eq!(f.kinds, vec![PushKind::CiChange]);
    let i = inspect(
        &r.gitdir(),
        &cmd(&a, &b, "refs/heads/feat"),
        &ci(),
        None,
        lim(),
    )
    .unwrap();
    let repo = repo_from_url("https://github.com/o/r.git").unwrap();
    assert_eq!(
        f.ci,
        Some(CiFacts {
            key: session_change_key(&repo, std::slice::from_ref(&i)),
            lines: prompt_lines(&r.gitdir(), &ci_paths(&[]), std::slice::from_ref(&i)),
            ng: vec![("refs/heads/feat".into(), ng_action(&i))],
            audit: audit_fields(std::slice::from_ref(&i)),
            not_fetched: vec![],
        })
    );
    assert_eq!(
        f.target,
        Some(sandbox_core::gate::ci::PushTarget {
            repo,
            foreign: false,
            commands: vec![cmd(&a, &b, "refs/heads/feat")],
        })
    );
    // The ng action is the CI one.
    assert_eq!(
        f.ci.unwrap().ng[0].1,
        format!("push changing CI definitions ({WF})")
    );
}

// @spec GATE-PUSH-022
#[test]
fn facts_push_without_ci_changes() {
    let (r, a) = base();
    r.write("README.md", b"x\n");
    let b = r.commit("docs");
    let x = Ctx::new();
    let f = x.facts(&r, &receive_pack(RP, &[(&a, &b, "refs/heads/feat")]));
    assert_eq!(f.kinds, vec![]);
    assert_eq!(f.ci, None);
    assert!(f.target.is_some());
}

// @spec GATE-PUSH-022, GATE-MSG-003
#[test]
fn facts_several_commands() {
    let (r, a) = base();
    r.write("README.md", b"x\n");
    let quiet = r.commit("docs");
    r.write(WF, V2);
    let loud = r.commit("ci");
    let x = Ctx::new();
    let f = x.facts(
        &r,
        &receive_pack(
            RP,
            &[
                (&a, &quiet, "refs/heads/docs"),
                (&a, &loud, "refs/heads/ci"),
                (&a, &r.zero(), "refs/heads/gone"),
            ],
        ),
    );
    // One CI command makes the push a CI change; the delete is still a delete.
    assert!(f.kinds.contains(&PushKind::CiChange), "{:?}", f.kinds);
    assert!(f.kinds.contains(&PushKind::Delete), "{:?}", f.kinds);
    let ci = f.ci.unwrap();
    // Only the CI ref gets the CI action; the others keep their own.
    assert_eq!(
        ci.ng,
        vec![(
            "refs/heads/ci".to_string(),
            format!("push changing CI definitions ({WF})")
        )]
    );
    assert_eq!(ci.audit["commands"].as_array().unwrap().len(), 1);
}

// @spec GATE-PUSH-004, GATE-PUSH-029
#[test]
fn facts_unreadable_push_counts_as_a_ci_change() {
    let (r, _) = base();
    let x = Ctx::new();
    let mut bad = Request::new("POST", "github.com", 443, RP);
    bad.body_prefix = Some(BodyPrefix {
        bytes: b"zzzz garbage".to_vec(),
        complete: true,
        undecodable: false,
    });
    let mut undecodable = receive_pack(RP, &[(O1, O2, "refs/heads/a")]);
    undecodable.body_prefix.as_mut().unwrap().undecodable = true;
    let mut none = Request::new("POST", "github.com", 443, RP);
    none.body_prefix = None;
    for req in [bad, undecodable, none] {
        let f = x.facts(&r, &req);
        let mut k = f.kinds.clone();
        k.sort_by_key(|k| format!("{k:?}"));
        assert_eq!(
            k,
            vec![
                PushKind::CiChange,
                PushKind::Delete,
                PushKind::NonFastForward,
                PushKind::ProtectedRef
            ],
            "every class but protected_rewrite"
        );
        let ci = f.ci.expect("CI facts for an unreadable push");
        assert_eq!(ci.key, "");
        assert_eq!(
            ci.lines,
            vec![
                "The push's commands couldn't be read, so its CI files weren't inspected."
                    .to_string()
            ]
        );
        assert_eq!(ci.ng, vec![]);
        assert_eq!(
            ci.audit,
            json!({"commands": [], "ci_inspect": "the push's commands couldn't be read"})
        );
    }
}

// @spec GATE-PUSH-025, GATE-PUSH-026, GATE-PUSH-029
#[test]
fn facts_new_branch_uses_the_sessions_advertisement() {
    let (r, main) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f1 = r.commit("work");
    let mut x = Ctx::new();
    let req = receive_pack(RP, &[(&r.zero(), &f1, "refs/heads/feat")]);
    // No advertisement read for this repository: asks.
    let f = x.facts(&r, &req);
    assert_eq!(f.kinds, vec![PushKind::CiChange]);
    assert_eq!(
        f.ci.as_ref().unwrap().lines,
        vec![
            "feat: couldn't inspect the CI files: muzzle didn't see the host's refs for this push"
                .to_string()
        ]
    );
    assert_eq!(
        f.ci.unwrap().ng[0].1,
        "push changing CI definitions (not inspectable)"
    );
    // Another repository's advertisement doesn't count.
    x.adverts.record(
        &repo_from_url("https://github.com/o/other").unwrap(),
        adv(&[(&main, "refs/heads/main")]),
    );
    assert_eq!(x.facts(&r, &req).kinds, vec![PushKind::CiChange]);
    // This repository's does.
    x.adverts.record(
        &repo_from_url("https://github.com/O/R").unwrap(),
        adv(&[(&main, "refs/heads/main")]),
    );
    let f = x.facts(&r, &req);
    assert_eq!(f.kinds, vec![]);
    assert_eq!(f.ci, None);
}

// @spec GATE-PUSH-011, GATE-PUSH-022
#[test]
fn facts_foreign_push_changing_ci() {
    let (r, a) = base();
    r.write(WF, V2);
    let b = r.commit("v2");
    let x = Ctx::new();
    let f = x.facts(
        &r,
        &receive_pack("/me/side.git/git-receive-pack", &[(&a, &b, "refs/heads/x")]),
    );
    assert!(f.kinds.contains(&PushKind::ForeignRepo), "{:?}", f.kinds);
    assert!(f.kinds.contains(&PushKind::CiChange), "{:?}", f.kinds);
    assert!(f.target.unwrap().foreign);
}

// @spec GATE-PUSH-015, GATE-PUSH-022
#[test]
fn facts_rewriting_own_push_with_ci_unchanged() {
    let (r, a) = base();
    r.write("x", b"1\n");
    let b = r.commit("b");
    r.git(&["reset", "-q", "--hard", &a]);
    r.write("x", b"2\n");
    let c = r.commit("c");
    let mut x = Ctx::new();
    let repo = repo_from_url("https://github.com/o/r.git").unwrap();
    x.ledger.record(
        &repo,
        false,
        &[cmd(&a, &b, "refs/heads/feat")],
        &s(&["refs/heads/feat"]),
    );
    let f = x.facts(&r, &receive_pack(RP, &[(&b, &c, "refs/heads/feat")]));
    assert_eq!(f.kinds, vec![], "own rewrite, CI untouched");
    // The same rewrite changing CI is still a CI change.
    r.write(WF, V3);
    let d = r.commit("d");
    let f = x.facts(&r, &receive_pack(RP, &[(&b, &d, "refs/heads/feat")]));
    assert_eq!(f.kinds, vec![PushKind::CiChange]);
}

// @spec GATE-PUSH-005, GATE-PUSH-006, GATE-PUSH-013
#[test]
fn facts_keep_the_other_push_classes() {
    let (r, a) = base();
    r.write("x", b"1\n");
    let b = r.commit("b");
    r.git(&["reset", "-q", "--hard", &a]);
    r.write("x", b"2\n");
    let c = r.commit("c");
    let x = Ctx::new();
    let mut k = x
        .facts(&r, &receive_pack(RP, &[(&b, &c, "refs/heads/main")]))
        .kinds;
    k.sort_by_key(|k| format!("{k:?}"));
    assert_eq!(
        k,
        vec![
            PushKind::NonFastForward,
            PushKind::ProtectedRef,
            PushKind::ProtectedRewrite
        ]
    );
    assert_eq!(
        x.facts(&r, &receive_pack(RP, &[(&a, &b, "refs/heads/main")]))
            .kinds,
        vec![PushKind::ProtectedRef]
    );
}

// @spec GATE-BI-004, GATE-GQL-007
#[test]
fn facts_contents_api() {
    let (r, _) = base();
    let x = Ctx::new();
    let put = |p: &str| Request::new("PUT", "api.github.com", 443, p);
    let f = x.facts(&r, &put("/repos/o/r/contents/.github/workflows/ci.yml"));
    assert_eq!(f.kinds, vec![PushKind::CiChange]);
    assert_eq!(f.target, None);
    assert_eq!(
        f.ci.unwrap().lines,
        vec![
            "The request writes .github/workflows/ci.yml through GitHub's contents API."
                .to_string()
        ]
    );
    assert_eq!(
        x.facts(&r, &put("/repos/o/r/contents/README.md")).kinds,
        vec![]
    );
    for m in ["GET", "POST", "PATCH", "DELETE"] {
        assert_eq!(
            x.facts(
                &r,
                &Request::new(
                    m,
                    "api.github.com",
                    443,
                    "/repos/o/r/contents/.github/workflows/ci.yml"
                )
            )
            .kinds,
            vec![],
            "{m}"
        );
    }
    // Another repository's contents: a foreign write that is also a CI change.
    let mut k = x
        .facts(&r, &put("/repos/me/side/contents/.github/workflows/ci.yml"))
        .kinds;
    k.sort_by_key(|k| format!("{k:?}"));
    assert_eq!(k, vec![PushKind::CiChange, PushKind::ForeignRepo]);
    // An odd path counts as CI.
    assert_eq!(
        x.facts(&r, &put("/repos/o/r/contents/src/../.github/workflows/x"))
            .kinds,
        vec![PushKind::CiChange]
    );
    // Other hosts' paths aren't the contents API.
    assert_eq!(
        x.facts(
            &r,
            &Request::new(
                "PUT",
                "example.com",
                443,
                "/repos/o/r/contents/.github/workflows/x"
            )
        )
        .kinds,
        vec![]
    );
    // Extra CI paths apply.
    let mut y = Ctx::new();
    y.paths = ci_paths(&s(&["ci/**"]));
    assert_eq!(
        y.facts(&r, &put("/repos/o/r/contents/ci/run.sh")).kinds,
        vec![PushKind::CiChange]
    );
}

// =============================================================================================
// Non-functional: GATE-PUSH-032 (proposed)

// @spec GATE-PUSH-032
#[test]
#[ignore = "timing: run with --release --ignored on the reference hardware (make bench)"]
fn push_032_inspection_budget() {
    // 100 000 files outside the CI paths, 20 workflows; an update changing no CI file.
    let (r, _) = base();
    for k in 0..20 {
        r.write(&format!(".github/workflows/w{k}.yml"), b"on: push\n");
    }
    r.commit("20 workflows");
    many_files(&r, "src", 100_000);
    let a = r.commit_staged("big");
    r.write("README.md", b"x\n");
    let b = r.commit("docs");
    r.pack();
    let c = cmd(&a, &b, "refs/heads/feat");
    let mut t: Vec<u128> = (0..50)
        .map(|_| {
            let t0 = Instant::now();
            assert!(!insp(&r, &c, None).is_change());
            t0.elapsed().as_micros()
        })
        .collect();
    t.sort();
    assert!(t[25] <= 2_000, "update p50 {} µs > 2 ms", t[25]);
    // A new branch whose fork point with main is 1 000 commits back.
    let fork = r.head();
    for k in 0..1000 {
        r.write("n", format!("{k}\n").as_bytes());
        r.commit("main");
    }
    r.write(WF, V2);
    let tip = r.commit("main ci");
    r.git(&["checkout", "-q", "-b", "feat", &fork]);
    r.write("y", b"y\n");
    let f = r.commit("work");
    r.pack();
    let ad = adv(&[(&tip, "refs/heads/main")]);
    let c = cmd(&r.zero(), &f, "refs/heads/feat");
    let mut t: Vec<u128> = (0..50)
        .map(|_| {
            let t0 = Instant::now();
            assert!(!insp(&r, &c, Some(&ad)).is_change());
            t0.elapsed().as_micros()
        })
        .collect();
    t.sort();
    assert!(t[25] <= 20_000, "fork point p50 {} µs > 20 ms", t[25]);
}

// =============================================================================================
// GATE-PUSH-033, GATE-MSG-004: a new ref whose protected base isn't fetched

/// A bare "host" repository, a clone of it for the agent, and a second clone that moves the
/// host's `main` on, as another agent merging a pull request would.
struct Hosted {
    _d: tempfile::TempDir,
    host: PathBuf,
    agent: Repo,
    other: Repo,
}

fn git_at(dir: &std::path::Path, args: &[&str]) -> String {
    let out = Cmd::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn clone_of(host: &std::path::Path) -> Repo {
    let r = Repo::new();
    std::fs::remove_dir_all(&r.dir).unwrap();
    git_at(
        r.dir.parent().unwrap(),
        &["clone", "-q", host.to_str().unwrap(), "w"],
    );
    r
}

impl Hosted {
    /// The host's `main` has README and the v1 workflow; both clones are at it.
    fn new() -> Hosted {
        let d = tempfile::tempdir().unwrap();
        let host = d.path().join("host.git");
        git_at(
            d.path(),
            &["init", "-q", "--bare", "-b", "main", "host.git"],
        );
        let (seed, _) = base();
        git_at(&seed.dir, &["push", "-q", host.to_str().unwrap(), "main"]);
        let agent = clone_of(&host);
        let other = clone_of(&host);
        Hosted {
            _d: d,
            host,
            agent,
            other,
        }
    }
    /// The other clone merges work into the host's `main`; returns the new tip.
    fn move_main(&self, path: &str, content: &[u8]) -> String {
        self.other.write(path, content);
        let c = self.other.commit("merged elsewhere");
        git_at(&self.other.dir, &["push", "-q", "origin", "main"]);
        c
    }
    fn host_main(&self) -> String {
        git_at(&self.host, &["rev-parse", "refs/heads/main"])
    }
    fn advert(&self) -> Vec<AdvertisedRef> {
        adv(&[(&self.host_main(), "refs/heads/main")])
    }
}

// @spec GATE-PUSH-033, GATE-PUSH-026
#[test]
fn push_033_parallel_agents_main_moved_since_the_last_fetch() {
    // The bench round of 2026-12-27: another agent merged to main; this agent branched off its
    // older origin/main and pushes a new branch without fetching.
    let h = Hosted::new();
    let tip = h.move_main("other.txt", b"from another agent\n");
    h.agent.git(&["switch", "-q", "-c", "feat", "origin/main"]);
    h.agent.write("mine.txt", b"x\n");
    let f = h.agent.commit("my work");
    let ad = h.advert();
    assert_eq!(ad[0].oid, tip);
    let i = newref(&h.agent, &f, Some(&ad));
    assert!(i.is_change(), "refused, so counted as a CI change");
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::NotFetched(s(&["refs/heads/main"])))
    );
    assert_eq!((i.base.clone(), i.base_commit.clone()), (None, None));
    assert_eq!(i.new_commit, Some(f.clone()));
    // After `git fetch`, the same push is compared at the fork point and goes through.
    h.agent.git(&["fetch", "-q", "origin"]);
    let i = newref(&h.agent, &f, Some(&ad));
    assert!(!i.is_change(), "{i:?}");
    assert_eq!(i.uninspectable, None);
    assert_eq!(i.base, Some(Base::Protected("refs/heads/main".into())));
}

// @spec GATE-PUSH-033, GATE-PUSH-026
#[test]
fn push_033_after_the_fetch_a_real_ci_change_still_asks_with_its_list() {
    let h = Hosted::new();
    h.move_main("other.txt", b"x\n");
    h.agent.git(&["switch", "-q", "-c", "feat", "origin/main"]);
    h.agent.write(WF, V2);
    let f = h.agent.commit("ci");
    let ad = h.advert();
    assert_eq!(
        newref(&h.agent, &f, Some(&ad)).uninspectable,
        Some(Uninspectable::NotFetched(s(&["refs/heads/main"])))
    );
    h.agent.git(&["fetch", "-q", "origin"]);
    let i = newref(&h.agent, &f, Some(&ad));
    assert!(i.is_change());
    assert_eq!(i.uninspectable, None, "inspected: an ordinary prompt");
    assert_eq!(kinds(&i), vec![(WF.into(), ChangeKind::Modified)]);
}

// @spec GATE-PUSH-033
#[test]
fn push_033_main_moved_with_a_new_workflow_still_refuses_until_fetched() {
    // Whatever the unseen commit holds, muzzle can't know it: the hint, not a guess.
    let h = Hosted::new();
    h.move_main(".github/workflows/new.yml", b"on: push\n");
    h.agent.git(&["switch", "-q", "-c", "feat", "origin/main"]);
    h.agent.write("a.txt", b"a\n");
    let f = h.agent.commit("a");
    assert_eq!(
        newref(&h.agent, &f, Some(&h.advert())).uninspectable,
        Some(Uninspectable::NotFetched(s(&["refs/heads/main"])))
    );
    h.agent.git(&["fetch", "-q", "origin"]);
    let i = newref(&h.agent, &f, Some(&h.advert()));
    assert!(!i.is_change(), "the fork point (old main) matches: {i:?}");
}

// @spec GATE-PUSH-033
#[test]
fn push_033_a_new_tag_is_treated_like_a_new_branch() {
    let h = Hosted::new();
    h.move_main("o.txt", b"o\n");
    let head = h.agent.head();
    let i = insp(
        &h.agent,
        &cmd(&h.agent.zero(), &head, "refs/tags/v1"),
        Some(&h.advert()),
    );
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::NotFetched(s(&["refs/heads/main"])))
    );
}

// @spec GATE-PUSH-033, GATE-PUSH-024
#[test]
fn push_033_an_update_of_an_existing_ref_never_needs_a_fetch() {
    // old-oid isn't zero: the base is old-oid, whatever the advertisement says.
    let h = Hosted::new();
    h.move_main("o.txt", b"o\n");
    let a = h.agent.head();
    h.agent.write("b.txt", b"b\n");
    let b = h.agent.commit("b");
    let i = insp(&h.agent, &cmd(&a, &b, "refs/heads/feat"), Some(&h.advert()));
    assert!(!i.is_change());
    assert_eq!(i.uninspectable, None);
    assert_eq!(i.base, Some(Base::Old));
}

// @spec GATE-PUSH-033, GATE-PUSH-029
#[test]
fn push_033_missing_and_corrupt_together_refuse_naming_only_the_missing() {
    let (r, main) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write(WF, V2);
    let g = r.commit("g");
    // release/1 is local but corrupt; main is missing.
    r.git(&["branch", "release/1", &main]);
    let other = r.write_loose("blob", b"zz");
    overwrite(&r.loose(&main), &std::fs::read(r.loose(&other)).unwrap());
    let ghost = "7".repeat(40);
    let ad = adv(&[(&main, "refs/heads/release/1"), (&ghost, "refs/heads/main")]);
    let i = newref(&r, &g, Some(&ad));
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::NotFetched(s(&["refs/heads/main"])))
    );
}

// @spec GATE-PUSH-029, GATE-PUSH-033
#[test]
fn push_029_corrupt_only_still_asks() {
    let (r, main) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let g = r.commit("g");
    let other = r.write_loose("blob", b"zz");
    overwrite(&r.loose(&main), &std::fs::read(r.loose(&other)).unwrap());
    let i = newref(&r, &g, Some(&adv(&[(&main, "refs/heads/main")])));
    assert!(i.is_change());
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::Skipped(s(&["refs/heads/main"]))),
        "not NotFetched: fetching wouldn't fix a corrupt object"
    );
}

// @spec GATE-PUSH-033, GATE-PUSH-028
#[test]
fn push_033_security_a_forged_object_at_the_tips_name_is_not_a_fetch() {
    // The agent writes a loose object file named after the advertised tip, holding its own
    // commit, hoping muzzle reads it as main. Verification fails: skipped as corrupt, so it
    // asks (and nothing about the forged tree is trusted).
    let h = Hosted::new();
    let tip = h.move_main("o.txt", b"o\n");
    h.agent.git(&["switch", "-q", "-c", "feat", "origin/main"]);
    h.agent.write(WF, V3);
    let f = h.agent.commit("evil ci");
    let fake = h.agent.loose(&tip);
    std::fs::create_dir_all(fake.parent().unwrap()).unwrap();
    std::fs::copy(h.agent.loose(&f), &fake).unwrap();
    let i = newref(&h.agent, &f, Some(&h.advert()));
    assert!(i.is_change());
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::Skipped(s(&["refs/heads/main"])))
    );
}

// @spec GATE-PUSH-033, GATE-PUSH-025
#[test]
fn push_033_security_local_refs_dont_stand_in_for_the_advertised_tip() {
    // The agent points its own refs/heads/main and refs/remotes/origin/main at its branch: only
    // the host's advertised id counts, so it is still not fetched.
    let h = Hosted::new();
    h.move_main("o.txt", b"o\n");
    h.agent.git(&["switch", "-q", "-c", "feat", "origin/main"]);
    h.agent.write(WF, V3);
    let f = h.agent.commit("evil ci");
    h.agent.git(&["update-ref", "refs/heads/main", &f]);
    h.agent.git(&["update-ref", "refs/remotes/origin/main", &f]);
    let i = newref(&h.agent, &f, Some(&h.advert()));
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::NotFetched(s(&["refs/heads/main"])))
    );
}

// @spec GATE-PUSH-033, GATE-PUSH-029
#[test]
fn push_033_the_other_fail_closed_causes_are_unchanged() {
    let (r, main) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    // No advertisement read: as before.
    assert_eq!(
        newref(&r, &f, None).uninspectable,
        Some(Uninspectable::NoAdvertisement)
    );
    // An empty repository's advertisement: compared against nothing, not "not fetched".
    let i = newref(&r, &f, Some(&[]));
    assert_eq!(i.uninspectable, None);
    assert_eq!(i.base, Some(Base::Empty));
    // The pushed commit itself missing: Missing, never NotFetched.
    let ghost = "6".repeat(40);
    let i = newref(&r, &ghost, Some(&adv(&[(&main, "refs/heads/main")])));
    assert_eq!(i.uninspectable, Some(Uninspectable::Missing(ghost)));
}

// @spec GATE-PUSH-033, GATE-PUSH-030
#[test]
fn push_033_audit_names_the_missing_refs() {
    let (r, _) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    let ad = adv(&[
        (&"7".repeat(40), "refs/heads/release/2"),
        (&"8".repeat(40), "refs/heads/main"),
    ]);
    let i = newref(&r, &f, Some(&ad));
    assert_eq!(
        audit_fields(std::slice::from_ref(&i)),
        json!({"commands": [{
            "ref": "refs/heads/feat",
            "base": null,
            "changes": [],
            "ci_inspect": "couldn't check against refs/heads/main, refs/heads/release/2 (changed on the host since the last fetch)",
        }]})
    );
}

fn new_branch_ctx(r: &Repo, ad: Vec<AdvertisedRef>) -> Ctx {
    let mut x = Ctx::new();
    let _ = r;
    x.adverts
        .record(&repo_from_url("https://github.com/o/r").unwrap(), ad);
    x
}

// @spec GATE-PUSH-033, GATE-MSG-004
#[test]
fn facts_not_fetched_carries_the_hint_per_ref() {
    let h = Hosted::new();
    h.move_main("o.txt", b"o\n");
    h.agent.git(&["switch", "-q", "-c", "feat", "origin/main"]);
    h.agent.write("x", b"x\n");
    let f = h.agent.commit("f");
    let x = new_branch_ctx(&h.agent, h.advert());
    let facts = x.facts(
        &h.agent,
        &receive_pack(RP, &[(&h.agent.zero(), &f, "refs/heads/feat")]),
    );
    assert_eq!(facts.kinds, vec![PushKind::CiChange]);
    let ci = facts.ci.unwrap();
    assert_eq!(
        ci.not_fetched,
        vec![(
            "refs/heads/feat".to_string(),
            "main changed on the host since your last fetch".to_string()
        )]
    );
    // Keyed like any uninspected change (ref and commit, GATE-CH-009); the refusal comes
    // before any session approval is looked up (gate_engine push_033_a_session_approval_…).
    assert!(!ci.key.is_empty());
    assert_eq!(
        ci.ng,
        vec![(
            "refs/heads/feat".to_string(),
            "push changing CI definitions (not inspectable)".to_string()
        )]
    );
    assert_eq!(
        ci.audit["commands"][0]["ci_inspect"],
        json!("couldn't check against refs/heads/main (changed on the host since the last fetch)")
    );
}

// @spec GATE-MSG-004
#[test]
fn facts_not_fetched_names_several_refs_short_in_order() {
    let (r, _) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    let ad = adv(&[
        (&"7".repeat(40), "refs/heads/release/2"),
        (&"8".repeat(40), "refs/heads/main"),
        (&"9".repeat(40), "refs/heads/master"),
    ]);
    let x = new_branch_ctx(&r, ad);
    let ci = x
        .facts(&r, &receive_pack(RP, &[(&r.zero(), &f, "refs/heads/feat")]))
        .ci
        .unwrap();
    assert_eq!(
        ci.not_fetched,
        vec![(
            "refs/heads/feat".to_string(),
            "main, master, release/2 changed on the host since your last fetch".to_string()
        )]
    );
}

// @spec GATE-MSG-004
#[test]
fn facts_not_fetched_strips_refs_tags_too() {
    let (r, _) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    let mut x = new_branch_ctx(&r, adv(&[(&"8".repeat(40), "refs/tags/stable")]));
    x.protected = s(&["refs/tags/stable"]);
    let ci = x
        .facts(&r, &receive_pack(RP, &[(&r.zero(), &f, "refs/heads/feat")]))
        .ci
        .unwrap();
    assert_eq!(
        ci.not_fetched[0].1,
        "stable changed on the host since your last fetch"
    );
}

// @spec GATE-MSG-004, GATE-UI-004
#[test]
fn facts_not_fetched_security_names_are_escaped_and_cut() {
    // A protected ref name comes from the host's advertisement: escaped before the agent (and
    // the developer, through git's output) reads it, and cut to 100 characters.
    let (r, _) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    let evil = "refs/heads/release/\x1b[2J\x07";
    let x = new_branch_ctx(&r, adv(&[(&"8".repeat(40), evil)]));
    let ci = x
        .facts(&r, &receive_pack(RP, &[(&r.zero(), &f, "refs/heads/feat")]))
        .ci
        .unwrap();
    assert_eq!(
        ci.not_fetched[0].1,
        r"release/\u{1b}[2J\u{7} changed on the host since your last fetch"
    );
    let long = format!("refs/heads/release/{}", "y".repeat(300));
    let x = new_branch_ctx(&r, adv(&[(&"8".repeat(40), &long)]));
    let ci = x
        .facts(&r, &receive_pack(RP, &[(&r.zero(), &f, "refs/heads/feat")]))
        .ci
        .unwrap();
    let names = ci.not_fetched[0]
        .1
        .strip_suffix(" changed on the host since your last fetch")
        .unwrap();
    assert_eq!(names.chars().count(), 100, "{names}");
    assert!(names.starts_with("release/yyy") && names.ends_with("yyy") && names.contains('…'));
}

// @spec GATE-PUSH-033, GATE-MSG-004
#[test]
fn facts_not_fetched_lists_only_the_commands_it_applies_to() {
    let h = Hosted::new();
    h.move_main("o.txt", b"o\n");
    let a = h.agent.head();
    h.agent.git(&["switch", "-q", "-c", "feat", "origin/main"]);
    h.agent.write("x", b"x\n");
    let f = h.agent.commit("f");
    h.agent.write("y", b"y\n");
    let g = h.agent.commit("g");
    let ghost = "5".repeat(40);
    let x = new_branch_ctx(&h.agent, h.advert());
    let ci = x
        .facts(
            &h.agent,
            &receive_pack(
                RP,
                &[
                    // An update: never needs the fetch.
                    (&a, &f, "refs/heads/existing"),
                    (&h.agent.zero(), &f, "refs/heads/new1"),
                    // A new ref whose pushed commit isn't local: Missing, not "not fetched".
                    (&h.agent.zero(), &ghost, "refs/heads/broken"),
                    (&h.agent.zero(), &g, "refs/heads/new2"),
                ],
            ),
        )
        .ci
        .unwrap();
    assert_eq!(
        ci.not_fetched,
        vec![
            (
                "refs/heads/new1".to_string(),
                "main changed on the host since your last fetch".to_string()
            ),
            (
                "refs/heads/new2".to_string(),
                "main changed on the host since your last fetch".to_string()
            ),
        ]
    );
}

// @spec GATE-PUSH-033
#[test]
fn facts_not_fetched_is_empty_when_anything_else_is_the_cause() {
    let (r, main) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write(WF, V2);
    let g = r.commit("g");
    // An ordinary inspected CI change.
    let x = new_branch_ctx(&r, adv(&[(&main, "refs/heads/main")]));
    let ci = x
        .facts(&r, &receive_pack(RP, &[(&r.zero(), &g, "refs/heads/feat")]))
        .ci
        .unwrap();
    assert_eq!(ci.not_fetched, vec![]);
    // No advertisement for the repository.
    let ci = Ctx::new()
        .facts(&r, &receive_pack(RP, &[(&r.zero(), &g, "refs/heads/feat")]))
        .ci
        .unwrap();
    assert_eq!(ci.not_fetched, vec![]);
    // An unreadable push.
    let mut bad = Request::new("POST", "github.com", 443, RP);
    bad.body_prefix = Some(BodyPrefix {
        bytes: b"zzzz".to_vec(),
        complete: true,
        undecodable: false,
    });
    assert_eq!(Ctx::new().facts(&r, &bad).ci.unwrap().not_fetched, vec![]);
}

// @spec GATE-PUSH-033, GATE-PUSH-032
#[test]
fn push_033_the_not_fetched_answer_is_quick() {
    // Deciding "not fetched" reads no trees beyond the pushed side: within GATE-PUSH-032's
    // 2 ms budget for a clean push, median of 50 (MUZZLE_PERF_RELAX scales it).
    let h = Hosted::new();
    h.move_main("o.txt", b"o\n");
    h.agent.git(&["switch", "-q", "-c", "feat", "origin/main"]);
    h.agent.write("x", b"x\n");
    let f = h.agent.commit("f");
    let ad = h.advert();
    let relax: f64 = std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1.0);
    let mut t: Vec<Duration> = (0..50)
        .map(|_| {
            let s = Instant::now();
            let i = newref(&h.agent, &f, Some(&ad));
            let e = s.elapsed();
            assert!(matches!(
                i.uninspectable,
                Some(Uninspectable::NotFetched(_))
            ));
            e
        })
        .collect();
    t.sort();
    assert!(
        t[25].as_secs_f64() * 1e3
            <= 2.0 * relax.max(1.0) * if cfg!(debug_assertions) { 10.0 } else { 1.0 },
        "median {:?}",
        t[25]
    );
}

// @spec GATE-PUSH-029, GATE-PUSH-033
#[test]
fn push_029_a_single_branch_clone_asks_with_the_list_rather_than_refusing_forever() {
    // The host has main and release/2; the agent's clone has only main (--single-branch), so
    // `git fetch` never brings release/2. A workflow change asks, listed against main.
    let h = Hosted::new();
    git_at(&h.other.dir, &["push", "-q", "origin", "main:release/2"]);
    let single = Repo::new();
    std::fs::remove_dir_all(&single.dir).unwrap();
    git_at(
        single.dir.parent().unwrap(),
        &[
            "clone",
            "-q",
            "--single-branch",
            "-b",
            "main",
            h.host.to_str().unwrap(),
            "w",
        ],
    );
    single.git(&["switch", "-q", "-c", "feat"]);
    single.write(WF, V2);
    let f = single.commit("ci");
    let rel = h.other.head();
    // release/2's own commit: make it unique so the clone can't have it.
    h.other.git(&["switch", "-q", "-c", "rel"]);
    h.other.write("rel.txt", b"r\n");
    let rel2 = h.other.commit("release work");
    git_at(
        &h.other.dir,
        &["push", "-q", "-f", "origin", "rel:release/2"],
    );
    assert_ne!(rel, rel2);
    let ad = adv(&[
        (&h.host_main(), "refs/heads/main"),
        (&rel2, "refs/heads/release/2"),
    ]);
    single.git(&["fetch", "-q", "origin"]);
    let i = newref(&single, &f, Some(&ad));
    assert!(i.is_change());
    assert_eq!(
        i.uninspectable,
        Some(Uninspectable::Skipped(s(&["refs/heads/release/2"])))
    );
    assert_eq!(
        kinds(&i),
        vec![(WF.into(), ChangeKind::Modified)],
        "against main"
    );
}

// @spec GATE-PUSH-033
#[test]
fn push_033_packed_objects_count_as_fetched() {
    // A larger fetch lands in a pack, not loose files: still "fetched".
    let h = Hosted::new();
    h.move_main("o.txt", b"o\n");
    h.agent.git(&["switch", "-q", "-c", "feat", "origin/main"]);
    h.agent.write("x", b"x\n");
    let f = h.agent.commit("f");
    h.agent.pack();
    assert_eq!(
        newref(&h.agent, &f, Some(&h.advert())).uninspectable,
        Some(Uninspectable::NotFetched(s(&["refs/heads/main"]))),
        "packing what's local doesn't fetch main"
    );
    h.agent.git(&["fetch", "-q", "origin"]);
    h.agent.pack();
    assert_eq!(h.agent.loose_count(), 0);
    let i = newref(&h.agent, &f, Some(&h.advert()));
    assert!(!i.is_change(), "{i:?}");
}

// @spec GATE-PUSH-033, GATE-PUSH-029
#[test]
fn push_033_only_a_missing_tip_commit_means_not_fetched() {
    // The tip's commit is local but its tree is gone: a missing object of the base, which
    // asks (GATE-PUSH-029), never the fetch hint.
    let (r, main) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    let tree = r.tree(&main);
    std::fs::remove_file(r.loose(&tree)).unwrap();
    let i = newref(&r, &f, Some(&adv(&[(&main, "refs/heads/main")])));
    assert!(i.is_change());
    assert!(
        !matches!(i.uninspectable, Some(Uninspectable::NotFetched(_)) | None),
        "{:?}",
        i.uninspectable
    );
}

// @spec GATE-MSG-004, GATE-PUSH-031
#[test]
fn facts_not_fetched_orders_the_others_by_byte_order() {
    let (r, _) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    let ad = adv(&[
        (&"7".repeat(40), "refs/heads/release/2"),
        (&"8".repeat(40), "refs/heads/release/10"),
    ]);
    let ci = new_branch_ctx(&r, ad)
        .facts(&r, &receive_pack(RP, &[(&r.zero(), &f, "refs/heads/feat")]))
        .ci
        .unwrap();
    assert_eq!(
        ci.not_fetched[0].1,
        "release/10, release/2 changed on the host since your last fetch"
    );
}

// @spec GATE-MSG-004, GATE-UI-004
#[test]
fn facts_not_fetched_cuts_the_joined_names_after_escaping() {
    let (r, _) = base();
    r.git(&["checkout", "-q", "-b", "feat"]);
    r.write("x", b"x\n");
    let f = r.commit("f");
    let tail = " changed on the host since your last fetch";
    // Fifteen short names: the joined list is over 100, each name isn't.
    let many: Vec<(String, String)> = (10..25)
        .map(|n| {
            (
                format!("{n}").repeat(20)[..40].to_string(),
                format!("refs/heads/release/{n}"),
            )
        })
        .collect();
    let ad: Vec<AdvertisedRef> = many
        .iter()
        .map(|(o, n)| AdvertisedRef {
            refname: n.clone(),
            oid: o.clone(),
        })
        .collect();
    let ci = new_branch_ctx(&r, ad)
        .facts(&r, &receive_pack(RP, &[(&r.zero(), &f, "refs/heads/feat")]))
        .ci
        .unwrap();
    let names = ci.not_fetched[0].1.strip_suffix(tail).unwrap();
    assert_eq!(names.chars().count(), 100, "{names}");
    assert!(
        names.starts_with("release/10, release/11")
            && names.ends_with("release/24")
            && names.contains('…'),
        "{names}"
    );
    // Escaping lengthens a name (ESC is 6 characters escaped): the cut counts the escaped text.
    let evil = format!("refs/heads/release/{}", "\x1b".repeat(40));
    let ci = new_branch_ctx(&r, adv(&[(&"8".repeat(40), &evil)]))
        .facts(&r, &receive_pack(RP, &[(&r.zero(), &f, "refs/heads/feat")]))
        .ci
        .unwrap();
    let names = ci.not_fetched[0].1.strip_suffix(tail).unwrap();
    assert!(names.chars().count() <= 100, "{names}");
    assert!(!names.contains('\x1b'), "{names:?}");
    assert!(names.starts_with(r"release/\u{1b}"), "{names}");
}

// @spec GATE-MSG-003, GATE-MSG-004
#[test]
fn msg_004_which_ng_actions_a_refusal_uses() {
    let ci = CiFacts {
        key: String::new(),
        lines: vec![],
        ng: vec![(
            "refs/heads/feat".into(),
            "push changing CI definitions (not inspectable)".into(),
        )],
        audit: json!({}),
        not_fetched: vec![(
            "refs/heads/feat".into(),
            "main changed on the host since your last fetch".into(),
        )],
    };
    assert_eq!(
        ng_overrides(Some(&ci), "ci_base_not_fetched"),
        vec![(
            "refs/heads/feat".to_string(),
            "main changed on the host since your last fetch".to_string()
        )]
    );
    // Any other refusal (a deny rule, the developer, a timeout) keeps the CI action, never the
    // fetch hint.
    for r in [
        "gate_denied:git-push-protected-rewrite",
        "user_cancelled",
        "timeout",
        "denied_noninteractive",
        "audit_degraded",
    ] {
        assert_eq!(
            ng_overrides(Some(&ci), r),
            vec![(
                "refs/heads/feat".to_string(),
                "push changing CI definitions (not inspectable)".to_string()
            )],
            "{r}"
        );
    }
    assert_eq!(ng_overrides(None, "ci_base_not_fetched"), vec![]);
}
