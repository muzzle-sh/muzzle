# Policy Model & Providers

**EARS prefix:** `POL` · **Crate:** `sandbox-core` · **HLD:** System Design → Components (`sandbox-core`), Key Design Decisions (policy file, extension traits)

## Context and Design Philosophy

Policy is the only input that says what a session may do. Every other component consumes one immutable `ResolvedPolicy` value, and none reads files or flags of its own. The consumers are the sandboxes, the egress proxy, the credential broker, gating and audit. This LLD owns:

- where policy comes from (providers),
- how layers combine (resolution),
- the file syntax framework and validation,
- the trust model for policy files,
- the integrity of muzzle's own configuration,
- the `PolicyProvider` extension seam.

It does **not** own the meaning of each section. `[filesystem]` and `[network]` are interpreted by the sandbox and egress LLDs, `[[credentials]]` by CRED, and `[[gate]]` by GATE. POL parses them, validates their shape, merges them, applies the trust restrictions, and records where every rule came from.

Guiding principles:

1. **Fail closed.** Any error in reading, parsing, validating, verifying or trusting a policy is fatal to session start. There is no partial policy and no best-effort layer skipping.
2. **Same syntax, same meaning on both OSes.** A rule either means the same thing on macOS and Linux, or it is rejected on both.
3. **The project file is untrusted input.** A project's `muzzle.toml` arrives with whatever repo was cloned. The agent can also write it, because it sits in the writable project directory. It must be reviewed before use, and even after review it is barred from the dangerous grants.
4. **No ambient authority over policy.** Where policy lives is not decided by anything the agent can influence: environment variables, symlinks, or files in writable trees.
5. **Pure after load.** Loading touches the filesystem (reading files, canonicalizing paths). Everything after load is a pure function from layers to a `ResolvedPolicy`, which makes it testable and explainable.
6. **Startup budget.** POL's share of the < 5 ms startup is **≤ 200 µs** for a typical policy (built-ins, one preset, user config, project file). No network I/O and no subprocesses.

## Layers and Providers

A session's policy is the merge of ordered **layers**, each produced by a `PolicyProvider`:

| Order | Layer | Provider (v1 default) | Source | Trust class |
|---|---|---|---|---|
| 0 | Built-in base | `BuiltinProvider` | compiled into the binary | trusted |
| 1 | Presets | `BuiltinProvider` | compiled-in named presets referenced via `extends` (from any layer) or the CLI's preset hint | trusted |
| 2 | Managed | `SignedFileProvider` (opt-in) | signed policy bundle configured in user config | trusted (signature-verified) |
| 3 | User | `UserFileProvider` | `<config dir>/config.toml` | trusted |
| 4 | Project | `ProjectFileProvider` | `muzzle.toml` at the project root | **untrusted until reviewed, and always restricted** |

Runtime flags such as `--non-interactive` and `--unsafe-no-kernel-sandbox` are **not policy**. They are session options owned by the CLI LLD and never appear in a `ResolvedPolicy`.

### `PolicyProvider` trait

```rust
pub trait PolicyProvider: Send + Sync {
    /// Stable identifier, recorded in provenance and audit (e.g. "builtin", "user-file", "acme-cloud").
    fn id(&self) -> &str;
    /// Trust class of the layers this provider yields.
    fn trust(&self) -> TrustClass;           // Trusted | Untrusted
    /// Produce zero or more layers. Errors are fatal to session start.
    fn load(&self, ctx: &LoadContext) -> Result<Vec<PolicyLayer>, PolicyError>;
}
```

- `LoadContext` is read-only. It carries:
  - the project root,
  - the resolved home, config and state dirs (see *Resolved locations*),
  - the platform,
  - an optional **preset hint**. When no project `muzzle.toml` exists, the CLI may pass a preset detected from the wrapped command (e.g. `claude` → `claude-code`). It is applied as an implicit `extends` of the built-in layer.
- `PolicyLayer` is the parsed, shape-valid, token-expanded content of one source. It carries provenance: the provider id, the source path or URI, and `line:col` for each rule.
- The resolver takes an ordered `Vec<Box<dyn PolicyProvider>>`. The CLI builds the default list, and an enterprise build supplies a different list. Core resolution code is untouched. That is the whole extension seam.
- Providers may not do blocking network I/O during `load` (startup budget). A remote provider serves from a local cache that it refreshes out of band.

### Resolved locations

muzzle's own directories are resolved before any policy is loaded, without trusting the agent-influenced environment:

- **Home** comes from the password database (`getpwuid(getuid())`), never from `$HOME`.
- **Config dir** is `$XDG_CONFIG_HOME/muzzle`, or `<home>/.config/muzzle` by default. **State dir** is `$XDG_STATE_HOME/muzzle`, or `<home>/.local/state/muzzle`. **Cache dir** is `$XDG_CACHE_HOME/muzzle`, or `<home>/.cache/muzzle`; it holds only the public trust files the agent must read (EGR). These rules apply on both OSes. An `XDG_*` value is honored only if it is absolute. The resulting paths are normalized lexically (repeated `/`, `.` components, trailing `/`), so a value such as `"$TMPDIR/x"` with macOS's trailing-slash `$TMPDIR` still yields valid policy paths.
- After resolution, all three dirs are canonicalized. Resolution **fails** if any of them lies inside `{project}`, `{tmp}`, or any path the resolved policy grants for writing.
- The protected and persistence sets (below) are built from these **resolved** dirs, not from literal `~/.config/muzzle`.

### Integrity of muzzle's own files

Landlock does not mediate `chmod`, `chown`, `utimes` or `setxattr`, and path-based `truncate(2)` is mediated only from Landlock ABI v3. The Linux sandbox LLD denies path-based `truncate` via seccomp. Before loading, POL verifies:

- The config dir, the state dir, the cache dir and its `trust/` subdirectory (when present), `config.toml`, the trust store and the managed bundle are owned by the current uid and are not world-writable. They may be group-writable only when the group is the user's private group: the user's primary group, nobody else's primary group, and no other members. Ubuntu gives every user such a group and a `0002` umask, so a folder or file the user makes there is group-writable without anyone else being able to write it; Debian's OpenSSH accepts `~/.ssh` on the same rule. macOS's shared `staff` group never qualifies. When only the mode is wrong, the error gives the `chmod` that fixes it.
- None of them is a symlink. Each is the expected file type.
- Any violation aborts the session with a message naming the file and the expected owner and mode. A `chmod 000` by an agent therefore becomes a fail-closed refusal, never a silent fallback to defaults.
- muzzle's own writes pass these checks whatever the user's umask. Many Linux systems run `umask 002`, under which a plain `mkdir` makes a group-writable directory that the next session would refuse. So every directory muzzle creates under the config, state and cache dirs, parents included, is made `0700`, and files it writes there get an explicit mode (`0600`, or `0644` for the CA and trust bundle that other programs read).

Under `--unsafe-no-kernel-sandbox`, none of muzzle's files are kernel-protected from the agent. The CLI's warning banner states this, and so does the audit header.

### Project root discovery

`{project}` is resolved once at session start. Walk up from the canonical current directory. At each directory:

1. If it contains `muzzle.toml`, it is the root. Stop.
2. Otherwise, if it contains a `.git` entry (directory or file), it is the root. Stop.

The walk ends *before* the canonical home and at `/`. If neither marker is found, the current directory is the root. A root equal to the canonical home, to `/`, or to an ancestor of home fails resolution. An `muzzle.toml` above a repository's `.git` therefore never captures sibling repositories.

### Linked worktrees

A checkout made with `git worktree add ../x` keeps almost nothing of git in `{project}`. Its `.git` is a one-line file pointing at an admin dir `<common>/worktrees/<name>/` inside the main repository's git dir (the **common dir**), and git reads and writes objects, refs, the index and config there. Without access to it, every git command in the session fails, and GATE can read neither the remotes nor the hooks. One agent per worktree is the guide's own recipe for running many agents on one repository (REL), so a worktree must work like an ordinary checkout.

- **When the project is a linked worktree,** the built-in base layer grants `write` on its canonical common dir. A linked worktree is recognized by the same test as trust sharing (POL-TRUST-012): `{project}/.git` is a file naming a gitdir under `<common>/worktrees/`, and that gitdir's `gitdir` file names `{project}/.git`. Only `git worktree add` in the real repository writes that pair, so a cloned repository can't name an arbitrary directory with a `.git` file and get it granted. The common dir is the parent of `worktrees/` in that verified path; git's `commondir` file is not consulted. Either file may hold a relative path (git 2.48+ with `worktree.useRelativePaths`); each resolves against the directory holding its file, and the comparison is between canonical paths, so a checkout reached through a symlink passes and a moved one fails. A symlinked entry in the common dir can't widen the grant: the back-pointer must sit where the agent couldn't write it, so the grant lands only on a directory the agent can already write.
- **The whole common dir, not parts of it.** git creates lock files (`config.lock`, `packed-refs.lock`) in the common dir's root, and a Landlock grant on a directory covers everything below it, so on Linux any grant that lets git work also covers `hooks/` and `config`. The same grant on both OSes keeps them identical. A checkout's own `.git` inside `{project}` is already fully writable, so this matches the ordinary case: GATE's Project Guard covers the common dir's hooks and config exactly as it covers an in-project `.git`. Other worktrees' admin dirs and local branches are writable too. An agent can disturb another worktree's git state, as it could in a single checkout; it can't reach another worktree's files.
- **A worktree that can't be granted stops the session before spawn** (exit 125, with the reason and the fix). This happens when `{project}/.git` names a gitdir under a `worktrees/` dir but the back-pointer check fails (the repository or the worktree was moved: `git worktree repair`), or when the common dir can't be granted: it is, lies inside or contains a protected or persistence path (a write grant above a sealed path is rejected for every grant), contains muzzle's own dirs, or is the home or an ancestor of it. A common dir under `/tmp` is granted like any other: on Linux, a grant under `/tmp` turns the private `/tmp` off (LNX § Private `/tmp`), so the repository stays visible (user decision 2026-12-22). git can't work there, every push would count as foreign, and an unattended run would spend a whole agent run finding that out. A `.git` file that names no `worktrees/` dir (a submodule) is left as before: no grant, and the session starts.
- **Fixed for the session.** The grant is decided once at session start. Rewriting `{project}/.git` during the session changes no grant (GATE re-resolves only what it guards).
- **No denies inside it.** Like `{project}`, the common dir can't hold `deny` or `deny_write` entries (POL-MERGE-006), because Landlock can't revoke access beneath a granted directory.
- **Nothing else of the main checkout.** Only the common dir is granted: the main checkout's working tree and other worktrees' working trees are not.
- `policy explain` lists the grant with its provenance (`builtin: linked worktree`).
- **Submodules are not covered.** A submodule checkout's `.git` file points into `<superproject>/.git/modules/`, with no back-pointer pair to verify. Open question.

## File Syntax

TOML, with `deny_unknown_fields` everywhere. The file size limit is 256 KiB. An empty file is an empty layer. A leading UTF-8 byte-order mark is rejected rather than silently stripped, because the trusted bytes and the parsed bytes must be the same.

```toml
version = 1
extends = ["claude-code"]

[filesystem]
read       = ["/opt/homebrew/Cellar"]
write      = ["{project}", "{tmp}"]
deny       = ["~/Documents"]          # never inside {project} (POL-MERGE-006)

[network]
allow   = ["github.com", "registry.npmjs.org", "pypi.org:443"]
unknown = "deny"                      # project layer: "deny" only

[[gate]]            # fields owned by GATE
id = "no-force-push"

[gating]
protected_refs = ["refs/heads/prod"]  # union; any layer may add

[guard]
review_paths = ["scripts/git-hooks/**"]
```

### Schema stability

`muzzle.toml` is meant to be committed to many repositories, so its schema is a compatibility contract, independent of the binary's version:

- A `version = 1` file (or one with no `version`) parses with the same meaning in every 0.x and 1.x release.
- Keys are only added. None is renamed, removed or repurposed, and no default is loosened.
- Unknown keys are rejected (`deny_unknown_fields`). Typos fail loudly, and a file using a newer key fails closed on an older binary instead of running without the rule. This is also why no namespace needs reserving: adding a section later breaks no v1 file.
- A breaking change requires `version = 2`, which a file opts into; until then any other value is an error.

The user-facing reference is `docs/muzzle-toml.md`.

### Top-level keys

| Key | Type | Rule |
|---|---|---|
| `version` | integer | Optional, default `1`. Any other value is an error. |
| `extends` | array of preset names | Each must be a compiled-in preset. Unknown names are an error. Presets cannot themselves `extends`. Multiple presets merge in listed order, under the normal merge rules. |
| `[filesystem]` | `read`, `write`, `deny`, `deny_write` (arrays of paths) | Shape here; semantics in LNX/MAC. |
| `[network]` | `allow` (domain patterns), `loopback_ports` (integers), `unix_sockets` (paths), `unknown` (`"prompt"` \| `"deny"`) | Shape here; semantics in EGR/LNX/MAC/GATE. |
| `[[credentials]]` | array of tables keyed by `name`: `name`, `source`, `placeholder_env`, `prefix`, `destinations` (host strings or `{ host, inject, git_inject }` tables), `inject` | Shape here; semantics in CRED. |
| `[[gate]]` | array of tables keyed by `id`: `id`, `match` (`host`, `methods`, `path`, `graphql`, `git_push`), `class`, `action`, `reason` | Shape here; semantics in GATE. |
| `[gating]` | `prompt_timeout` (integer seconds, 10–600; user layer only), `git_hosts` (exact hosts; user and managed layers), `protected_refs` (ref patterns; any layer), `ci_paths` (path globs relative to the repository root; any layer) | Semantics in GATE. |
| `[guard]` | `review_paths` (globs relative to `{project}`; any layer) | Semantics in GATE. |
| `[env]` | `pass` (environment variable names) | User and managed layers only. Semantics in CRED. |
| `[warnings]` | `env_credential`, `ancestor_env`, `agent_credential_files` (booleans, default `true`) | User layer only. Semantics in CRED. |
| `[session]` | `shutdown_grace` (integer seconds, 0–30) | User layer only. Semantics in PROC. |
| `[audit]` | `retention_days` (≥ 7), `retention_sessions` (≥ 20), `retention_max_bytes`, `internal_domains` (domain patterns) | User layer only. Semantics in AUD. |
| `[ipc]` | `posix_shm` (boolean, default `false`) | Every layer except the project layer. Semantics in LNX/MAC. |
| `[terminal]` | `new_ptys` (boolean, default `false`) | User layer only: it exposes the developer's other terminals, so only the developer can opt in. Semantics in LNX/MAC. |
| `[managed]` | `path`, `pubkey` | User layer only (see *Signed Managed Policy*). |

**Duplicates within one layer**, such as a repeated path in one list, or a repeated credential `name` or gate `id`, are an error.

### Access modes

| Mode | Grants | Notes |
|---|---|---|
| `read` | read and execute | |
| `write` | read, write, create, delete, rename | |
| `deny` | nothing | Removes read and write. |
| `deny_write` | read only | Removes write. Read stays available if otherwise granted. |

### Path grammar

- Tokens: `~` and `{home}` stand for the resolved home, `{project}` for the project root, and `{tmp}` for the per-session temp directory the supervisor creates. `{cache_home}` and `{data_home}` stand for the XDG user cache and data dirs, resolved like muzzle's own dirs: `$XDG_CACHE_HOME` / `$XDG_DATA_HOME` from the inherited environment when set and absolute, otherwise `<home>/.cache` / `<home>/.local/share`, on both platforms (tools such as uv follow XDG on macOS too). They exist because many toolchains put their caches there, and a literal `~/.cache/…` grant misses the real cache when the developer sets the variable. **General environment-variable expansion is not supported.** A grant built from these tokens is checked like any other: one that lands inside a protected or persistence path is rejected (POL-MERGE-004/005).
- After token expansion, paths must be absolute. A relative path, an empty component, or a `..` component is an error.
- **Canonicalization.** The longest existing prefix of the path is canonicalized (symlinks resolved; on macOS this maps `/tmp` → `/private/tmp`, `/var` → `/private/var`, `/etc` → `/private/etc`). The non-existent remainder is appended literally. A grant whose path doesn't exist at session start is **inert for that whole session on both OSes** (LNX and MAC skip it), so the meaning doesn't depend on whether the platform could follow a later-created path. This applies to protected paths too. Each protected path is kept in **both** its literal and canonical forms, so a symlinked `~/.ssh` is protected at its target.
- **Comparison** is by path component, never by string prefix: `~/.ssh2` is not inside `~/.ssh`. On case-insensitive volumes (the macOS default, detected per volume) components are compared case-insensitively and with Unicode normalization.
- Canonicalization of **every** layer runs only *after* the trust gate passes and after the CLI's seed hook. An unreviewed file can't trigger automounts or slow network-filesystem lookups, and preset grants see the files and directories the seed hook just created.

### Domain grammar (`network.allow`)

- `host` matches that exact host. `*.host` matches subdomains at any depth but **not** the apex. A bare `*` is an error.
- An optional `:port` (1–65535) may follow. With no port, only 443 is allowed. Port 80 and every other port must be listed explicitly. IPv6 literals use brackets: `[2001:db8::1]:443`.
- Normalization: lowercase, IDNA → punycode, strip any trailing dot. Empty labels are an error. Labels must be LDH (letters, digits, hyphen).
- **Wildcards on public suffixes.** `*.<suffix>` is an error in every layer when `<suffix>` is an ICANN-section public suffix (`*.com`, `*.co.uk`). It is an error in the **project layer** when `<suffix>` is a private-section public suffix (`*.amazonaws.com`, `*.githubusercontent.com`, `*.ngrok-free.app`). In **credential `destinations`**, a private-section wildcard is an error in **every** layer: a credential must never go to shared hosting. A domain counts as a suffix when it is listed, and also when suffixes are listed beneath it without it being one: `amazonaws.com` itself is not on the list, but `s3.amazonaws.com` and hundreds of other names under it are, so `*.amazonaws.com` covers shared hosting all the same. The public suffix list is compiled in; a build step derives these parent domains from the same list as the pinned `psl` crate.
- The same grammar applies to `[[credentials]]` `destinations` hosts, `[[gate]]` `match.host`, and `[gating] git_hosts` (exact hosts only).
- **IP literals.** Only canonical dotted-quad IPv4 and RFC 5952 IPv6 are accepted. Non-canonical forms such as `127.1`, `0x7f000001` or `2130706433` are errors.
- **Banned in the project layer:** loopback, link-local (`169.254.0.0/16`, `fe80::/10`), cloud-metadata (`169.254.169.254`, `fd00:ec2::254`), and private-range (RFC 1918, `fc00::/7`) addresses.

### `loopback_ports` grammar

An array of integers in 1–65535. Each entry lets the agent connect *directly* to that TCP port on loopback (`127.0.0.1`, `::1`), bypassing the proxy. Typical uses are a dev server the agent tests, or a local database the developer opts into. The proxy port is always reachable and is never listed.

**Project layer:** ports are allowed but shown in review as effective grants. Ports on the built-in **sensitive-service list** are rejected in the project layer: databases, caches, container and orchestration APIs, secret stores, local model servers, SSH, printing and file sharing. A cloned repo cannot silently reach Postgres, Redis or the Docker API. The user layer may list any port.

### `unix_sockets` grammar

Absolute filesystem paths, canonicalized like other paths. Linux abstract sockets (`@name`) are an error, because they have no macOS meaning. **Banned in the project layer.**

## Merge Semantics

- **Allows are a union** across layers: `filesystem.read`, `filesystem.write`, `network.allow`, `network.loopback_ports`, `network.unix_sockets`.
- **Denies are a union and always win**: `filesystem.deny` and `filesystem.deny_write`.
- **Other lists are a union**: `[gating] git_hosts`, `[gating] protected_refs`, `[gating] ci_paths`, `[guard] review_paths`, `[env] pass`.
- **Scalars:**
  - `network.unknown` resolves to `"prompt"` only when a layer sets `"prompt"` and none sets `"deny"`, otherwise `"deny"` (the default: no prompts for unknown hosts);
  - `[gating] prompt_timeout`, the `[warnings]` flags, and the `[session]` and `[audit]` keys exist only in the user layer, which sets them;
  - `[ipc] posix_shm` resolves to `true` if any layer sets it.
  - `[terminal] new_ptys` resolves to `true` if the user layer sets it.
- **Named entries** are `[[credentials]]` by `name` and `[[gate]]` by `id`. When the same name or id appears in two layers:
  - The user layer may replace an entry from the built-in or preset layers.
  - Any other collision is an error. The project layer can replace nothing, and nothing can replace a managed entry.
  - Otherwise entries are concatenated in layer order. Consumers define evaluation order beyond that.
- **Nesting rule (parity).** Landlock can only grant, so an allow cannot be carved out on Linux. Resolution therefore **rejects**, on both OSes:
  - any `read` or `write` path that equals, is an ancestor of, or is a descendant of a `deny` or protected path;
  - any `write` path that equals, is an ancestor of, or is a descendant of a `deny_write` or persistence path.

- **No denies inside `{project}`.** Landlock can't revoke access beneath a granted directory (LNX), so `deny` and `deny_write` entries located inside `{project}` are rejected. Files inside the project that run code outside the sandbox are covered by GATE's project guard instead (D7).

## Protected and Persistence Paths (built-in, non-removable)

Two built-in categories that no layer, including user and managed, can lift. The exact lists are owned by the EARS specs.

**Protected (`deny`: no read, no write):**
- SSH and GPG: `~/.ssh`, `~/.gnupg`
- Cloud credentials: `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube`, `~/.docker/config.json`, `~/.docker/contexts/tls` (Docker contexts' client keys and certificates), `~/.docker/.token_seed` (Docker Desktop), `~/.oci`
- Tool tokens: `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials.toml`, `~/.config/gh`
- Password stores and keychains: `~/.password-store`, `~/Library/Keychains`
- Browser profiles: Chrome, Chromium, Firefox, Safari and Brave profile dirs on both OSes
- **muzzle's own resolved config and state dirs** (policy, trust store, audit logs, anti-rollback state)

**Persistence (`deny_write`: readable, never writable).** These are files and dirs where a write plants code that later runs *outside* the sandbox:
- Shell startup files: `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.config/fish`
- Login and service autostart: `~/Library/LaunchAgents`, `~/.config/systemd/user`, `~/.config/autostart`
- Directories on PATH: `~/.local/bin`, `~/.cargo/bin`, `~/go/bin`, `/usr/local/bin`, `/opt/homebrew/bin`
- Plugin directories whose executables the developer's tools run: `~/.docker/cli-plugins` (Docker CLI plugins; the base layer grants it read, CLI LLD § Docker CLI plugins)
- Git and direnv: `~/.gitconfig`, `~/.config/git`, the direnv allow store (`~/.local/share/direnv`)
- muzzle's resolved **cache dir**, whose trust files decide what the agent's TLS clients trust. The built-in base layer also grants `<cache dir>/trust` as `read`, so the agent can load them (EGR).

**Other built-in base-layer content:**
- The **credential catalog** (CRED). The built-in provider emits a catalog entry only when its source environment variable is present at load time, so the merge sees only active entries.
- The built-in **gate rules** (GATE).

Consequence: commands that install into those PATH dirs (`cargo install`, `go install`, `pip install --user`) fail inside a session. That is intended.

### The old name (airlock)

muzzle shipped as airlock in 0.1.0 and 0.1.1. Its files are handled so that an upgrade can never loosen policy or expose a key:

- **Sealed.** The old config, state and cache dirs (`airlock` beside muzzle's own under each XDG home) are protected in the base layer (POL-LEG-001). The old state dir holds the old CA's private key, which may still be trusted in the login Keychain, plus the placeholder key and every old audit log.
- **Fail closed, never ignored.** A project with `airlock.toml` and no `muzzle.toml` refuses to load and says to rename it (POL-LEG-002); a user config left at the old path refuses to load and says to move it (POL-LEG-003). Ignoring either would run the agent without rules the developer wrote. `airlock.toml` still marks the project root, so the refusal fires from subdirectories too (POL-LEG-004).
- **Not migrated automatically.** Trust approvals, Keychain secrets (service `airlock`) and the CA are left where they are: a moved file is a policy change the developer should see, a re-approval costs one prompt, and a missing secret only means nothing is injected. The 0.2.0 release notes give the steps.

## Trust Model for Project Policy

### Trust store

- The trust store lives at `<state dir>/trust/`, which is a protected path. It holds **one current entry per (canonical project root, `muzzle.toml`)**. Each entry records the SHA-256 of the trusted bytes and a **snapshot** of those bytes, so later changes can be shown as a diff.
- Entries are replaced atomically (temp file and rename), so concurrent sessions in the same project never read a half-written entry. Approving a new version **replaces** the entry. Older versions are not kept as trusted, so a rollback to a previously approved looser file counts as a change.
- **Git worktrees share approval.** When the project root is a git checkout, approving also writes a **repository entry**, keyed by the canonical git common dir. A checkout of the same repository whose `muzzle.toml` is byte-identical to the repository entry is trusted without review, so `git worktree add` followed by an unattended run works. Any other bytes need review as usual. Same bytes mean the same grants, because project grants are relative to `{project}`.
  - A linked worktree counts only when git's own back-pointer agrees: `{project}/.git` is a file naming a gitdir under `<common dir>/worktrees/`, and that gitdir's `gitdir` file names `{project}/.git`. Only `git worktree add` in the real repository writes that pair, so an unpacked archive with a forged `.git` file can't claim another repository's approval.
  - The repository entry holds one version, like a project entry. Approving in any checkout replaces it. Confirming a removal removes only that checkout's own entry.
- **Pinned approval for CI and scripts.** `muzzle run --trust-policy <sha256>` trusts the project file for this run only when its SHA-256 equals the pin, without review and without writing the store. A different hash, or no `muzzle.toml`, aborts with exit 125 naming the file's actual hash. The pin lives in the workflow, which is reviewed code. Protecting the workflow file is the developer's job, as it already is for every other step a workflow runs.

### Loading the project file

1. Open `muzzle.toml` with `O_NOFOLLOW`. It must be a regular file of at most 256 KiB. A symlink, directory, FIFO or oversized file aborts the session.
2. Read the bytes **once**. Those same bytes are displayed, hashed and parsed.
3. Compare the hash with the trust entry:
   - **Pinned** (`--trust-policy`): load on a match, abort otherwise. The store is not consulted.
   - **Match:** load.
   - **No match, but the repository entry matches:** load.
   - **No entry, or a different hash:** go to *Review*.
   - **Entry exists but the file is gone:** treat it as a change, and ask the developer to confirm that the project layer was removed. Interactive: confirm, or abort. Non-interactive: abort.

### Review

- **Interactive.** muzzle shows:
  - the file (first-time trust) or a diff against the trusted snapshot;
  - the layer's **effective grants**, i.e. what the file adds after restrictions: write paths, domains, gates;
  - non-ASCII, control, bidi and zero-width characters, escaped and flagged.

  The developer answers yes or no. Yes replaces the trust entry. No aborts the session.
- **Non-interactive** (not interactive as defined by CLI-INT-001: stdin and stdout are terminals, muzzle is in the foreground process group, and `--non-interactive` is unset): abort, with an error naming `muzzle policy trust`.

### Project-layer restrictions (apply even after review)

The project layer may **not**:
1. Declare `[[credentials]]`. A repo must never pick the destination for your token.
2. Declare `[managed]`.
3. Grant `write` outside `{project}` and `{tmp}`.
4. Declare `network.unix_sockets`. `docker.sock` is root-equivalent, and `ssh-agent` would hand over your keys.
5. List a `network.loopback_ports` entry that is on the sensitive-service list.
6. Use banned domain forms: private-section wildcards, or loopback, link-local, metadata and private IPs.
7. Replace any named entry from another layer.
8. Set `network.unknown = "prompt"`. Only `"deny"` is accepted, so a repo can tighten unknown-host handling but never loosen it.
9. Declare `[env]`, `[warnings]`, `[session]`, `[audit]`, `[ipc]`, `[gating] prompt_timeout` or `[gating] git_hosts`. It may add `[gating] protected_refs`, `[gating] ci_paths` and `[guard] review_paths`, which only tighten.

Each violation is an error that names the file, line and rule. Nothing is silently dropped. Presets referenced via `extends` keep their own trusted class, because they are compiled in and vetted. **Presets never contain `[[credentials]]`.**

### Changes during a session

A session resolves its policy once at start. Changes to `muzzle.toml` while it runs have no effect on it. They surface at the next session start as "changed since last trusted".

## Signed Managed Policy

`SignedFileProvider` satisfies the brief's remote-policy-ingestion requirement within the OSS binary.

- It is configured only in the user layer:

  ```toml
  [managed]
  path = "/abs/path/bundle.toml"
  pubkey = "<minisign Ed25519 public key>"
  ```
- The bundle path must not lie inside any writable grant, `{project}` or `{tmp}`. It is subject to the same ownership and mode checks as muzzle's own files.
- The bundle is a policy file with a required top-level `bundle_version` (u64), signed with a detached **minisign** signature in prehashed mode (`ED`), stored at `<path>.minisig`. Legacy `Ed` signatures are rejected.
- **Anti-rollback.** The state dir records the highest `bundle_version` accepted per public key. A lower version fails closed.
- Allowed sections in a bundle: `extends`, `[filesystem]`, `[network]`, `[[credentials]]`, `[[gate]]`, `[gating]` (`git_hosts`, `protected_refs`, `ci_paths`), `[guard]`, `[env]`, `[ipc]`. `[managed]`, `[warnings]`, `[session]` and `[audit]` are not allowed.
- A missing bundle, a missing or bad signature, a rollback, or a disallowed section fails closed.
- Merge rules are the same as for other layers. A managed layer can add allows and denies, and its named entries can't be replaced. It **cannot restrict** allows that other layers grant (no ceilings in v1).

## Resolution Pipeline

```
resolve locations (home via getpwuid, config/state dirs) ─▶ integrity checks on muzzle's own files
  ─▶ discover {project} ─▶ providers load layers (parse, shape-validate, expand tokens; no canonicalization yet)
  ─▶ trust gate (project layer approved, or abort) ─▶ seed hook (CLI creates applied presets' seed files and dirs)
  ─▶ canonicalize every layer's paths
  ─▶ project-layer restrictions ─▶ merge (union allows/denies; named-entry collision rules)
  ─▶ validate (nesting rule, protected/persistence rules, dir-not-in-writable-grant, cross-references)
  ─▶ ResolvedPolicy { rules + provenance, policy_hash }
```

- `policy_hash` is the SHA-256 of a canonical serialization of the `ResolvedPolicy`. It is recorded in the audit session header.
- Every rule carries its provenance (`provider`, `source`, `line:col`). Consumers include it in their audit events. `muzzle policy explain` (CLI LLD) prints the resolved policy with provenance.
- Errors name `file:line:col` and the rule that was violated.

## Persisting Break-Glass Allowlists

When the developer chooses "allowlist permanently" in a break-glass prompt (GATE), POL's writer:

1. **Checks trust first.** It reads `muzzle.toml` (`O_NOFOLLOW`, regular file) and requires its hash to equal the current trust entry. A missing file counts as matching only when the trust store has no entry for this project. If the file was changed since it was trusted, persisting is refused: the grant degrades to approve-once, the developer sees the diff, and an audit event records it.
2. Opens the project root as a directory handle (`O_DIRECTORY|O_NOFOLLOW`) and checks that its device and inode still match the session's `{project}`.
3. Edits the content with a format-preserving TOML editor, so comments, ordering and line endings (LF or CRLF) survive, whether `allow` sits in a `[network]` table or an inline table.
4. Writes to a random temp name with `openat(O_CREAT|O_EXCL|O_NOFOLLOW, 0600)`, then `fsync`, then `renameat` over `muzzle.toml`, then `fsync`s the directory.
5. Replaces the trust entry (hash and snapshot) with the new content, and emits an audit event.

When the writer **creates** `muzzle.toml` during a session that used a preset hint (POL-PROV-005), the new file also contains `extends = ["<hinted preset>"]`. Otherwise the hint would stop applying from the next session on, because the file now exists.

`muzzle init` writes `muzzle.toml` with the same procedure. The running session receives the grant through GATE's in-memory overlay, not by re-resolving.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|----------|--------|------------------------|-----------|
| Format | TOML, `deny_unknown_fields`, 256 KiB cap | YAML; JSON; Rego/CEL | Rust-ecosystem norm; strict unknown-key rejection is fail-closed; a policy language is overkill and slows startup. |
| Layer merge | Union of allows; denies win; named-entry collisions are errors except user over built-in/preset | Last-layer-wins; per-key override | Denies can only tighten. Collision errors stop a lower-trust layer from silently widening a gate. |
| Allow nested with a deny | Rejected on both OSes in both directions (ancestor and descendant) | Allow on macOS only; emulate on Linux | Landlock can only grant, and parity forbids OS-specific meaning. |
| Project file integrity | Review-before-use trust store with one current hash and a snapshot per project | Read-only file in sandbox; ignore project files | Read-only is impossible with Landlock inside a writable tree. Ignoring the file breaks shared team config. |
| Project-layer powers | No credentials, unix sockets or managed config; writes only in `{project}`/`{tmp}`; no private-suffix wildcards or sensitive IPs | Allow all, gated only by review | One tired "yes" must not hand over a token, root-equivalent sockets, or a persistent escape. |
| Persistence protection | Built-in, non-removable `deny_write` category | Rely on users not granting it | Delayed escapes through shell rc, autostart or PATH files are the same severity as credential theft. |
| Home / config location | `getpwuid` home; XDG honored only if absolute and outside writable grants | Trust `$HOME`/`$XDG_*` | Environment variables are agent-influenced (e.g. via `.envrc`). |
| Managed signature | minisign prehashed Ed25519 + signed `bundle_version` anti-rollback | X.509/PKCS#7; Sigstore | Small, fast, well-known. Sigstore needs network and is enterprise machinery. Anti-rollback closes the replay-old-bundle hole. |
| Env var expansion in paths | Not supported | `$VAR` | Policy must not depend on ambient state. |
| Hot reload | None; policy fixed per session | Watch and re-resolve | No disagreement between the sandbox's and proxy's views of policy. Break-glass covers changes within a session. |
| Config location on macOS | XDG on both OSes | `~/Library/Application Support` | One documented path for both platforms. |
| Linked worktree's git dir | Built-in `write` on the whole verified common dir, guarded by GATE like an in-project `.git` | Only `objects/`, `refs/`, `logs/` and the own admin dir; whole dir on Linux and a deny on other worktrees' admin dirs on macOS; no grant (worktrees unsupported) | Lock files in the common dir's root and Landlock's inheritance make any working Linux grant the whole dir; the same grant on both OSes keeps parity; an in-project `.git` is already writable and guarded. User decision 2026-12-22 (bench smoke lanes found every git step failing in worktrees). |

## Open Questions & Future Decisions

### Resolved
1. ✅ Policy file name and location: `muzzle.toml` at the project root plus the user config file (HLD).
2. ✅ Extension seam: an ordered `PolicyProvider` list with local-file defaults (HLD).
3. ✅ Project-layer powers restricted, and a persistence `deny_write` category added (probe P5, user decision 2026-12-10).
4. ✅ Presets stay trusted when a project references them, and never contain credentials (probe P11).
5. ✅ Denies inside `{project}` stay rejected; `.git/hooks` and `.git/config` are covered by GATE's project guard (Batch 2, D7).
6. ✅ Batch 3 schema: `network.unknown`, `[gating]`, `[guard]`, `[env]`, `[warnings]`, credential destination tables, the cache dir, and the conditional credential catalog (2026-12-10).
7. ✅ Batch 4 settings: `[session]`, `[audit]`, `[ipc] posix_shm` (C3, 2026-12-10).

### Deferred
1. **Allow ceilings for managed layers** ("only these domains, whatever local allows say"). Not in v1 merge. The enterprise build will need a resolver strategy, or a later POL change.
2. **Presets referencing presets** (`extends` chains). Disallowed in v1 to keep resolution flat.
3. **Submodule checkouts as the project.** A submodule's `.git` file points into `<superproject>/.git/modules/<name>` with no back-pointer pair to verify, so its git dir gets no grant and git fails there. Needs its own verification rule before any grant.

## References

- HLD: `docs/high-level-design.md` — Approach §5, Threat model boundary, Key Design Decisions
- Consumers: LNX, MAC, EGR, CRED, GATE, AUD, CLI
- direnv `allow` model; minisign; Public Suffix List; RFC 5952 (IPv6 text form)
