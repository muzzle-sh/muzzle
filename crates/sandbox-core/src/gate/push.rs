//! Git push classification and the forgery-resistant ancestry walk (GATE-PUSH).

use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};

use super::PushKind;

/// The body prefix limit (GATE-BUF-001, GATE-PUSH-004).
pub const SECTION_LIMIT: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub old: String,
    pub new: String,
    pub refname: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformed {
    Malformed,
    TooLarge,
}

fn is_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn zero(oid: &str) -> bool {
    oid.bytes().all(|c| c == b'0')
}

/// `<old> SP <new> SP <ref>`, with `NUL <caps>` allowed on the first.
fn command(line: &[u8], first: bool, width: &mut Option<usize>) -> Result<Command, Malformed> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = match line.iter().position(|c| *c == 0) {
        Some(n) if first => &line[..n],
        Some(_) => return Err(Malformed::Malformed),
        None => line,
    };
    let text = std::str::from_utf8(line).map_err(|_| Malformed::Malformed)?;
    let mut it = text.splitn(3, ' ');
    let (Some(old), Some(new), Some(refname)) = (it.next(), it.next(), it.next()) else {
        return Err(Malformed::Malformed);
    };
    if !is_oid(old)
        || !is_oid(new)
        || old.len() != new.len()
        || refname.is_empty()
        || refname.contains(' ')
    {
        return Err(Malformed::Malformed);
    }
    if *width.get_or_insert(old.len()) != old.len() {
        return Err(Malformed::Malformed);
    }
    Ok(Command {
        old: old.into(),
        new: new.into(),
        refname: refname.into(),
    })
}

/// Parse the decoded body's command section (GATE-PUSH-001 to -004). `complete` says whether
/// `body` holds the whole body or only a prefix.
// @spec GATE-PUSH-001, GATE-PUSH-002, GATE-PUSH-003, GATE-PUSH-004
pub fn parse_commands(body: &[u8], complete: bool) -> Result<Vec<Command>, Malformed> {
    // Split pkt-lines up to the first flush.
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut i = 0;
    loop {
        if i > SECTION_LIMIT {
            return Err(Malformed::TooLarge);
        }
        let Some(h) = body.get(i..i + 4) else {
            return Err(if complete && body.len() <= SECTION_LIMIT {
                Malformed::Malformed
            } else {
                Malformed::TooLarge
            });
        };
        let len = std::str::from_utf8(h)
            .ok()
            .filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
            .and_then(|h| usize::from_str_radix(h, 16).ok());
        let Some(len) = len else {
            return Err(Malformed::Malformed);
        };
        if len == 0 {
            break;
        }
        if len < 4 {
            return Err(Malformed::Malformed);
        }
        if i + len > SECTION_LIMIT {
            return Err(Malformed::TooLarge);
        }
        let Some(data) = body.get(i + 4..i + len) else {
            return Err(if complete {
                Malformed::Malformed
            } else {
                Malformed::TooLarge
            });
        };
        lines.push(data);
        i += len;
    }
    let mut width = None;
    let mut out = Vec::new();
    let cert = lines
        .first()
        .is_some_and(|l| l.starts_with(b"push-cert\0") || *l == b"push-cert\n");
    if !cert {
        for (n, l) in lines.iter().enumerate() {
            out.push(command(l, n == 0, &mut width)?);
        }
        return Ok(out);
    }
    // A signed push: header lines, a blank line, commands, the signature, `push-cert-end`.
    let mut it = lines.iter().skip(1);
    for l in it.by_ref() {
        if *l == b"\n" {
            break;
        }
    }
    let mut ended = false;
    let mut in_sig = false;
    for l in it.by_ref() {
        if *l == b"push-cert-end\n" {
            ended = true;
            break;
        }
        if l.starts_with(b"-----BEGIN ") {
            in_sig = true;
        }
        if !in_sig {
            out.push(command(l, false, &mut width)?);
        }
    }
    if !ended || it.next().is_some() {
        return Err(Malformed::Malformed);
    }
    Ok(out)
}

/// Limits for the ancestry walk (GATE-PUSH-008).
#[derive(Debug, Clone, Copy)]
pub struct WalkLimits {
    pub max_commits: usize,
    pub max_time: Duration,
}

impl Default for WalkLimits {
    fn default() -> Self {
        WalkLimits {
            max_commits: 100_000,
            max_time: Duration::from_millis(200),
        }
    }
}

/// Whether `old` is an ancestor of `new` in the repository whose git dir is `gitdir`, reading
/// only hash-verified loose and packed objects. `None` when it can't be decided (missing or
/// corrupt object, shallow repository, limits hit).
// @spec GATE-PUSH-007
pub fn is_ancestor(gitdir: &Path, old: &str, new: &str, limits: WalkLimits) -> Option<bool> {
    let start = Instant::now();
    if !is_oid(old) || !is_oid(new) || old.len() != new.len() {
        return None;
    }
    if std::fs::metadata(gitdir.join("shallow")).is_ok_and(|m| m.len() > 0) {
        return None;
    }
    let mut odb = odb::Odb::open(&gitdir.join("objects"), old.len());
    let old_id = hex::decode(old).ok()?;
    // The old commit has to exist and verify.
    odb.commit_parents(&old_id)?;
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut queue: VecDeque<Vec<u8>> = VecDeque::from([hex::decode(new).ok()?]);
    while let Some(id) = queue.pop_front() {
        if start.elapsed() >= limits.max_time || seen.len() >= limits.max_commits {
            return None;
        }
        if id == old_id {
            return Some(true);
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        for p in odb.commit_parents(&id)? {
            if !seen.contains(&p) {
                queue.push_back(p);
            }
        }
    }
    Some(false)
}

/// The push classes of `commands` (GATE-PUSH-005/006/008/013).
// @spec GATE-PUSH-005, GATE-PUSH-006, GATE-PUSH-008, GATE-PUSH-013
pub fn classify(
    commands: &[Command],
    gitdir: &Path,
    protected: &[String],
    limits: WalkLimits,
) -> Vec<PushKind> {
    let mut out = Vec::new();
    let mut add = |k: PushKind| {
        if !out.contains(&k) {
            out.push(k);
        }
    };
    for c in commands {
        let delete = zero(&c.new);
        let protected = protected.iter().any(|p| super::glob_match(p, &c.refname));
        let forced =
            !zero(&c.old) && !delete && is_ancestor(gitdir, &c.old, &c.new, limits) != Some(true);
        if delete {
            add(PushKind::Delete);
        }
        if protected {
            add(PushKind::ProtectedRef);
        }
        if forced {
            add(PushKind::NonFastForward);
        }
        if protected && (delete || forced) {
            add(PushKind::ProtectedRewrite);
        }
    }
    out
}

/// A read-only object reader over loose objects and pack files that verifies every object's
/// hash. It never reads the commit graph, grafts, replace refs, alternates or the shallow file.
mod odb {
    use std::collections::HashMap;
    use std::fs::File;
    use std::io::Read;
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};

    use sha1::Digest as _;

    struct Pack {
        idx: Vec<u8>,
        pack: File,
        count: usize,
    }

    pub struct Odb {
        dir: PathBuf,
        hash_len: usize,
        packs: Vec<Pack>,
        cache: HashMap<Vec<u8>, Vec<Vec<u8>>>,
    }

    const MAX_OBJECT: usize = 64 << 20;

    fn inflate(r: impl Read, limit: usize) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(r)
            .take(limit as u64 + 1)
            .read_to_end(&mut out)
            .ok()?;
        (out.len() <= limit).then_some(out)
    }

    struct At<'a> {
        f: &'a File,
        pos: u64,
    }
    impl Read for At<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.f.read_at(buf, self.pos)?;
            self.pos += n as u64;
            Ok(n)
        }
    }

    fn apply_delta(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
        let mut i = 0;
        let varint = |i: &mut usize| -> Option<usize> {
            let (mut v, mut shift) = (0usize, 0);
            loop {
                let b = *delta.get(*i)?;
                *i += 1;
                v |= ((b & 0x7f) as usize).checked_shl(shift)?;
                shift += 7;
                if b & 0x80 == 0 || shift > 63 {
                    return Some(v);
                }
            }
        };
        if varint(&mut i)? != base.len() {
            return None;
        }
        let size = varint(&mut i)?;
        if size > MAX_OBJECT {
            return None;
        }
        let mut out = Vec::with_capacity(size);
        while i < delta.len() {
            let op = delta[i];
            i += 1;
            if op & 0x80 != 0 {
                let (mut off, mut len) = (0usize, 0usize);
                for k in 0..4 {
                    if op & (1 << k) != 0 {
                        off |= (*delta.get(i)? as usize) << (8 * k);
                        i += 1;
                    }
                }
                for k in 0..3 {
                    if op & (0x10 << k) != 0 {
                        len |= (*delta.get(i)? as usize) << (8 * k);
                        i += 1;
                    }
                }
                if len == 0 {
                    len = 0x10000;
                }
                out.extend_from_slice(base.get(off..off.checked_add(len)?)?);
            } else if op != 0 {
                out.extend_from_slice(delta.get(i..i + op as usize)?);
                i += op as usize;
            } else {
                return None;
            }
        }
        (out.len() == size).then_some(out)
    }

    impl Odb {
        pub fn open(dir: &Path, hex_len: usize) -> Odb {
            let hash_len = hex_len / 2;
            let mut packs = Vec::new();
            if let Ok(rd) = std::fs::read_dir(dir.join("pack")) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.extension().is_some_and(|x| x == "idx")
                        && let (Ok(idx), Ok(pack)) =
                            (std::fs::read(&p), File::open(p.with_extension("pack")))
                        && idx.len() >= 8 + 1024
                        && idx.starts_with(b"\xfftOc\0\0\0\x02")
                    {
                        let count = u32::from_be_bytes(
                            idx[8 + 255 * 4..8 + 256 * 4].try_into().expect("4 bytes"),
                        ) as usize;
                        if idx.len() >= 8 + 1024 + count * (hash_len + 8) {
                            packs.push(Pack { idx, pack, count });
                        }
                    }
                }
            }
            Odb {
                dir: dir.to_path_buf(),
                hash_len,
                packs,
                cache: HashMap::new(),
            }
        }

        fn hash(&self, kind: &str, data: &[u8]) -> Vec<u8> {
            let header = format!("{kind} {}\0", data.len());
            if self.hash_len == 20 {
                let mut h = sha1::Sha1::new();
                h.update(header.as_bytes());
                h.update(data);
                h.finalize().to_vec()
            } else {
                let mut h = sha2::Sha256::new();
                sha2::Digest::update(&mut h, header.as_bytes());
                sha2::Digest::update(&mut h, data);
                sha2::Digest::finalize(h).to_vec()
            }
        }

        fn loose(&self, id: &[u8]) -> Option<(String, Vec<u8>)> {
            let hx = hex::encode(id);
            let f = File::open(self.dir.join(&hx[..2]).join(&hx[2..])).ok()?;
            let raw = inflate(f, MAX_OBJECT + 64)?;
            let nul = raw.iter().position(|c| *c == 0)?;
            let header = std::str::from_utf8(&raw[..nul]).ok()?;
            let (kind, len) = header.split_once(' ')?;
            let data = raw[nul + 1..].to_vec();
            (len.parse::<usize>().ok()? == data.len()).then(|| (kind.to_string(), data))
        }

        fn find_in_pack(&self, id: &[u8]) -> Option<(usize, u64)> {
            for (n, p) in self.packs.iter().enumerate() {
                let fan = |i: usize| {
                    u32::from_be_bytes(p.idx[8 + i * 4..12 + i * 4].try_into().expect("4 bytes"))
                        as usize
                };
                let (mut lo, mut hi) = (
                    if id[0] == 0 {
                        0
                    } else {
                        fan(id[0] as usize - 1)
                    },
                    fan(id[0] as usize),
                );
                let names = 8 + 1024;
                while lo < hi {
                    let mid = (lo + hi) / 2;
                    let name =
                        &p.idx[names + mid * self.hash_len..names + (mid + 1) * self.hash_len];
                    match name.cmp(id) {
                        std::cmp::Ordering::Equal => {
                            let offs = names + p.count * (self.hash_len + 4);
                            let o = u32::from_be_bytes(
                                p.idx[offs + mid * 4..offs + mid * 4 + 4].try_into().ok()?,
                            );
                            let off = if o & 0x8000_0000 != 0 {
                                let large = offs + p.count * 4 + (o & 0x7fff_ffff) as usize * 8;
                                u64::from_be_bytes(p.idx.get(large..large + 8)?.try_into().ok()?)
                            } else {
                                o as u64
                            };
                            return Some((n, off));
                        }
                        std::cmp::Ordering::Less => lo = mid + 1,
                        std::cmp::Ordering::Greater => hi = mid,
                    }
                }
            }
            None
        }

        /// The (type, data) of the entry at `off`, resolving deltas.
        fn pack_entry(&self, pack: usize, off: u64, depth: u32) -> Option<(u8, Vec<u8>)> {
            if depth > 64 {
                return None;
            }
            let f = &self.packs[pack].pack;
            let mut head = [0u8; 32];
            let n = f.read_at(&mut head, off).ok()?;
            let head = &head[..n];
            let mut i = 0;
            let b = *head.first()?;
            let kind = (b >> 4) & 7;
            let mut size = (b & 0x0f) as usize;
            let mut shift = 4;
            let mut c = b;
            while c & 0x80 != 0 {
                i += 1;
                c = *head.get(i)?;
                size |= ((c & 0x7f) as usize).checked_shl(shift)?;
                shift += 7;
            }
            i += 1;
            if size > MAX_OBJECT {
                return None;
            }
            match kind {
                1..=4 => {
                    let data = inflate(
                        At {
                            f,
                            pos: off + i as u64,
                        },
                        size,
                    )?;
                    (data.len() == size).then_some((kind, data))
                }
                6 => {
                    let mut c = *head.get(i)?;
                    i += 1;
                    let mut rel = (c & 0x7f) as u64;
                    while c & 0x80 != 0 {
                        c = *head.get(i)?;
                        i += 1;
                        rel = ((rel + 1) << 7) | (c & 0x7f) as u64;
                    }
                    let base_off = off.checked_sub(rel)?;
                    let (bk, base) = self.pack_entry(pack, base_off, depth + 1)?;
                    let delta = inflate(
                        At {
                            f,
                            pos: off + i as u64,
                        },
                        size,
                    )?;
                    Some((bk, apply_delta(&base, &delta)?))
                }
                7 => {
                    let base_id = head.get(i..i + self.hash_len)?.to_vec();
                    let (bk, base) = self.raw(&base_id, depth + 1)?;
                    let delta = inflate(
                        At {
                            f,
                            pos: off + (i + self.hash_len) as u64,
                        },
                        size,
                    )?;
                    Some((bk, apply_delta(&base, &delta)?))
                }
                _ => None,
            }
        }

        fn raw(&self, id: &[u8], depth: u32) -> Option<(u8, Vec<u8>)> {
            let kinds = ["", "commit", "tree", "blob", "tag"];
            let (kind, data) = match self.loose(id) {
                Some((k, d)) => (kinds.iter().position(|x| *x == k)? as u8, d),
                None => {
                    let (p, off) = self.find_in_pack(id)?;
                    self.pack_entry(p, off, depth)?
                }
            };
            if !(1..=4).contains(&kind) {
                return None;
            }
            // Every object is verified against its name.
            (self.hash(kinds[kind as usize], &data) == id).then_some((kind, data))
        }

        /// The parents of commit `id`, read from a verified object.
        pub fn commit_parents(&mut self, id: &[u8]) -> Option<Vec<Vec<u8>>> {
            if let Some(p) = self.cache.get(id) {
                return Some(p.clone());
            }
            let (kind, data) = self.raw(id, 0)?;
            if kind != 1 {
                return None;
            }
            let mut parents = Vec::new();
            for line in data.split(|c| *c == b'\n') {
                if line.is_empty() {
                    break;
                }
                if let Some(p) = line.strip_prefix(b"parent ") {
                    let p = hex::decode(p).ok()?;
                    if p.len() != self.hash_len {
                        return None;
                    }
                    parents.push(p);
                }
            }
            self.cache.insert(id.to_vec(), parents.clone());
            Some(parents)
        }
    }
}

/// Hosts whose owner and repository names are case-insensitive (GATE-PUSH-010).
const CASELESS_HOSTS: [&str; 3] = ["github.com", "gitlab.com", "bitbucket.org"];

/// A repository reduced to host (with a non-default port) and path (GATE-PUSH-010).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RepoId {
    pub host: String,
    pub path: String,
}

impl std::fmt::Display for RepoId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.host, self.path)
    }
}

/// `path` is already percent-decoded.
fn repo(host: &str, port: Option<&str>, path: &str) -> Option<RepoId> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains(['/', '@', ' ', ':']) {
        return None;
    }
    let host = match port {
        Some(p) if !p.is_empty() && p != "443" => format!("{host}:{p}"),
        _ => host,
    };
    let p = path.trim_start_matches('/');
    let p = p.strip_suffix('/').unwrap_or(p);
    let p = p.strip_suffix(".git").unwrap_or(p);
    if p.is_empty() {
        return None;
    }
    let path = if CASELESS_HOSTS.contains(&host.as_str()) {
        p.to_ascii_lowercase()
    } else {
        p.to_string()
    };
    Some(RepoId { host, path })
}

/// A remote URL in any of git's network forms; `None` for local paths (GATE-PUSH-010).
// @spec GATE-PUSH-010
pub fn repo_from_url(url: &str) -> Option<RepoId> {
    let url = url.trim();
    let decode = |p: &str| String::from_utf8_lossy(&super::percent_decode(p)).into_owned();
    if let Some((scheme, rest)) = url.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(
            scheme.as_str(),
            "https" | "http" | "ssh" | "git+ssh" | "ssh+git" | "git"
        ) {
            return None;
        }
        let (auth, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let hostport = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) if p.bytes().all(|c| c.is_ascii_digit()) => (h, Some(p)),
            _ => (hostport, None),
        };
        // muzzle rewrites SSH remotes to HTTPS on the same host, so an SSH port never reaches
        // the proxy.
        let port = if scheme.starts_with("http") {
            port
        } else {
            None
        };
        return repo(host, port, &decode(path));
    }
    // scp-like `[user@]host:path`.
    if url.starts_with(['/', '.', '~']) {
        return None;
    }
    let (left, path) = url.split_once(':')?;
    if left.contains('/') {
        return None;
    }
    let host = left.rsplit_once('@').map_or(left, |(_, h)| h);
    repo(host, None, &decode(path))
}

/// The repository a `POST .../git-receive-pack` targets; `None` for any other path.
// @spec GATE-PUSH-010
pub fn repo_from_request(host: &str, port: u16, raw_path: &str) -> Option<RepoId> {
    let (path, _) = super::normalize_path(raw_path.split('?').next().unwrap_or(""));
    let repo_path = path.strip_suffix("/git-receive-pack")?;
    let port = (port != 443).then(|| port.to_string());
    repo(host, port.as_deref(), repo_path)
}

/// Whether a push to `target` goes outside the project's remotes and `[gating] push_repos`
/// (GATE-PUSH-011).
// @spec GATE-PUSH-011
pub fn is_foreign(target: &RepoId, remotes: &[RepoId], push_repos: &[String]) -> bool {
    if remotes.contains(target) {
        return false;
    }
    !push_repos.iter().any(|g| {
        let Some((host, path)) = g.split_once('/') else {
            return false;
        };
        if host.to_ascii_lowercase() != target.host {
            return false;
        }
        let path = if CASELESS_HOSTS.contains(&target.host.as_str()) {
            path.to_ascii_lowercase()
        } else {
            path.to_string()
        };
        super::glob_match(&path, &target.path)
    })
}

/// The repository a GitHub REST path (`/repos/{owner}/{repo}[/…]`) names (GATE-GQL-007).
// @spec GATE-GQL-007
pub fn repo_from_api_path(raw_path: &str) -> Option<RepoId> {
    let (path, _) = super::normalize_path(raw_path.split('?').next().unwrap_or(""));
    let mut it = path.trim_start_matches('/').split('/');
    if it.next()? != "repos" {
        return None;
    }
    let (owner, name) = (it.next()?, it.next()?);
    if owner.is_empty() || name.is_empty() {
        return None;
    }
    repo("github.com", None, &format!("{owner}/{name}"))
}
