# Policy Model & Providers — EARS Specs

**LLD:** `docs/llds/policy-model.md` · **Prefix:** `POL`

Terms used throughout:
- **Suffix base of a section**: a domain that is a public suffix in that section of the compiled-in Public Suffix List, or that has public suffixes of that section beneath it without being one itself (e.g. `amazonaws.com`, under which `s3.amazonaws.com` is listed). A domain with suffixes of both sections beneath it counts as ICANN-section.
- **Project layer**: policy loaded from the project's `muzzle.toml`.
- **Interactive**: stdin is a terminal, stdout is a terminal, muzzle is in the terminal's foreground process group at start, and `--non-interactive` is not set (CLI-INT-001). **Non-interactive** means not interactive. (Term owned by the CLI LLD.)
- **Protected paths** and **persistence paths**: the built-in categories in POL-PROT.

## Resolved Locations & Integrity

- [x] **POL-LOC-001**: The system shall determine the user's home directory from the password-database entry for the current uid, and shall not read `$HOME` to locate any policy, trust, or audit file.
- [x] **POL-LOC-002**: On both macOS and Linux, the system shall resolve the config dir as `$XDG_CONFIG_HOME/muzzle` when `XDG_CONFIG_HOME` is set to an absolute path, and as `<home>/.config/muzzle` otherwise.
- [x] **POL-LOC-003**: On both macOS and Linux, the system shall resolve the state dir as `$XDG_STATE_HOME/muzzle` when `XDG_STATE_HOME` is set to an absolute path, and as `<home>/.local/state/muzzle` otherwise.
- [x] **POL-LOC-004**: If the canonical config dir, state dir or cache dir lies inside `{project}`, inside `{tmp}`, or inside any path the resolved policy grants for writing, then the system shall abort session start with an error naming the directory.
- [x] **POL-LOC-005**: Before loading policy, the system shall verify that each of the following is owned by the current uid, is not world-writable, is not group-writable unless its group is the current user's private group (POL-LOC-009), is not a symlink, and has the expected file type: the config dir, the state dir, the cache dir and its `trust/` subdirectory (if present), the user `config.toml` (if present), the trust store, and the configured managed bundle with its signature (if configured).
- [x] **POL-LOC-007**: The system shall create each directory it makes under the config, state and cache dirs, including missing parents, with mode `0700`, and each file it writes there with an explicit mode of `0600` or `0644`, so that its own writes pass POL-LOC-005 under any umask.
- [x] **POL-LOC-006**: If any check in POL-LOC-005 fails, then the system shall abort session start with an error naming the file, its observed owner, mode and type, and the expected values; when only the mode is wrong, the error shall also give the command that fixes it (`chmod go-w <path>`).
- [x] **POL-LOC-009**: The system shall treat a group as the current user's private group only when it is the user's primary group in the password database, no other password-database entry has it as its primary group, and its member list names no user other than the current user. (Ubuntu's default per-user groups with umask `0002`; macOS's shared `staff` group never qualifies.)
- [x] **POL-LOC-008**: The system shall normalize the home directory and the resolved config, state and cache dirs lexically, collapsing repeated separators and removing `.` components and a trailing separator, before using them in any path or policy rule.
- [x] **POL-LOC-007**: On both macOS and Linux, the system shall resolve the cache dir as `$XDG_CACHE_HOME/muzzle` when `XDG_CACHE_HOME` is set to an absolute path, and as `<home>/.cache/muzzle` otherwise.

## Providers

- [x] **POL-PROV-001**: The system shall resolve policy from an ordered list of `PolicyProvider` implementations. Each provider reports a stable id and a trust class (trusted or untrusted), and yields zero or more policy layers.
- [x] **POL-PROV-002**: The default provider list shall be, in order: built-in base, presets, managed signed file (only when configured), user config file, project file.
- [x] **POL-PROV-003**: If any provider returns an error while loading, then the system shall abort session start.
- [x] **POL-PROV-004**: The system shall record provenance for every rule in the resolved policy: provider id, source path or URI, and line and column.
- [x] **POL-PROV-005**: Where no project `muzzle.toml` exists and the CLI supplies a preset hint, the system shall apply that preset, followed by `registries` when the hint is an agent preset (CLI-PRE-009), as though the built-in base layer had listed them in `extends`.
- [x] **POL-PROV-006**: Session options (`--non-interactive`, `--unsafe-no-kernel-sandbox`) shall not be represented in the resolved policy and shall not contribute to `policy_hash`.
- [x] **POL-PROV-007**: The built-in base layer shall contain a credential-catalog entry (CRED) only when that entry's source environment variable is present in muzzle's launching environment.

## Legacy Name (airlock)

muzzle was released as airlock (0.1.0 and 0.1.1). Its files must never be silently ignored where that would loosen policy, and never be readable by a sandboxed agent.

- [x] **POL-LEG-001**: The built-in base layer shall declare as protected (`deny`) the legacy dirs `airlock` under the resolved XDG config, state and cache homes (the paths POL-LOC-002, POL-LOC-003 and POL-LOC-007 give with `airlock` in place of `muzzle`).
- [x] **POL-LEG-002**: If the project root contains `airlock.toml` and no `muzzle.toml`, then the system shall refuse to load policy with an error saying to rename `airlock.toml` to `muzzle.toml`.
- [x] **POL-LEG-003**: If the legacy user config (`config.toml` in the legacy config dir) exists and `<config dir>/config.toml` doesn't, then the system shall refuse to load policy with an error naming both paths and saying to move the file.
- [x] **POL-LEG-004**: The project-root walk (POL-ROOT-001) shall also accept a directory containing `airlock.toml` as a marker, so POL-LEG-002 applies from subdirectories.

## Project Root Discovery

- [x] **POL-ROOT-001**: When resolving the project root, the system shall walk upward from the canonical current directory and select the first directory that contains either `muzzle.toml` or a `.git` entry (file or directory).
- [x] **POL-ROOT-002**: The project-root walk shall stop before the canonical home directory and at the filesystem root. If no marker was found, the system shall use the canonical current directory as the project root.
- [x] **POL-ROOT-003**: If the selected project root equals the canonical home directory, equals `/`, or is an ancestor of the canonical home directory, then the system shall abort session start.
- [x] **POL-ROOT-004**: When `{project}/.git` is a file naming a gitdir whose parent directory is named `worktrees`, and that gitdir's `gitdir` file names `{project}/.git` (the POL-TRUST-012 test), the system shall add a built-in `write` grant, with provenance `builtin: linked worktree`, on the canonical parent of that `worktrees` directory (the common dir), without reading git's `commondir` file, and no grant on any other path of the repository. It shall resolve a relative path in either file against the directory holding that file, and compare canonical paths.
- [x] **POL-ROOT-005**: If `{project}/.git` is a file naming a gitdir whose parent directory is named `worktrees` and the back-pointer test of POL-ROOT-004 fails, then the system shall abort session start with exit 125 and a message naming the gitdir and `git worktree repair`.
- [x] **POL-ROOT-006**: If the common dir of POL-ROOT-004 is, lies inside or contains a protected or persistence path, contains one of muzzle's resolved config, state or cache dirs, or is the canonical home or an ancestor of it, then the system shall abort session start with exit 125 and a message naming the common dir and the reason.
- [x] **POL-ROOT-007**: When `{project}/.git` is a file naming a gitdir whose parent directory is not named `worktrees`, the system shall add no grant for that gitdir and shall start the session.
- [x] **POL-ROOT-008**: The system shall decide the POL-ROOT-004 grant once at session start and shall not change it during the session.

## File Syntax

- [x] **POL-FILE-001**: The system shall parse every policy file (user, project, managed bundle) as TOML, and shall reject any unknown key at any nesting level. An empty or whitespace-only file shall parse as an empty layer. A file starting with a UTF-8 byte-order mark shall be rejected.
- [x] **POL-FILE-002**: If any policy file exceeds 256 KiB, then the system shall reject it.
- [x] **POL-FILE-003**: The system shall accept a policy file whose `version` key is absent or equal to `1`, and shall reject any other value.
- [x] **POL-FILE-004**: The system shall reject any `extends` entry that does not name a compiled-in preset.
- [x] **POL-FILE-005**: The system shall reject duplicates within a single layer: a repeated path in the same filesystem list, a repeated domain pattern, a repeated loopback port, a repeated unix-socket path, a repeated `[[credentials]]` `name`, or a repeated `[[gate]]` `id`.
- [x] **POL-FILE-006**: If any policy file fails to parse or validate, then the system shall report the file path, line, column, and the violated rule, and shall abort session start.
- [x] **POL-FILE-007**: Compiled-in presets shall contain neither `extends` nor `[[credentials]]`.
- [x] **POL-FILE-008**: The system shall accept `[warnings]`, `[session]`, `[audit]` and `[gating] prompt_timeout`, `[dash] prompt_timeout` and `[terminal]` only in the user layer, `[env]` only in the user and managed layers, and `[ipc]` in every layer except the project layer. It shall reject them in any other layer.
- [x] **POL-FILE-009**: The system shall require `[gating] prompt_timeout` to be an integer from 10 to 600, `[dash] prompt_timeout` to be an integer from 10 to 3600, `[gating] git_hosts` entries to be exact hostnames, `[gating] push_repos` entries to be `host/path` globs with an exact hostname, `[gating] ci_paths` entries to be non-empty relative path globs without a leading `/`, a `.` or `..` component, an empty component, a backslash or a NUL, `network.unknown` to be `"prompt"` or `"deny"`, `[session] shutdown_grace` to be an integer from 0 to 30, `[audit] retention_days` to be at least 7, `[audit] retention_sessions` to be at least 20, `[audit] internal_domains` entries to follow the domain grammar, and `[ipc] posix_shm` to be a boolean.

## Path Grammar

- [x] **POL-PATH-001**: In policy paths, the system shall expand `~` and `{home}` to the resolved home directory, `{project}` to the project root, `{tmp}` to the per-session temp directory, and `{cache_home}` and `{data_home}` per POL-PATH-008. It shall not expand environment variables.
- [x] **POL-PATH-002**: The system shall reject a policy path that, after token expansion, is relative or contains an empty or `..` component.
- [x] **POL-PATH-003**: The system shall canonicalize each policy path by resolving symlinks in its longest existing prefix and appending the non-existent remainder literally.
- [x] **POL-PATH-004**: The system shall compare policy paths component by component, never by string prefix. On volumes that report case-insensitivity, it shall compare components case-insensitively after Unicode normalization.
- [x] **POL-PATH-005**: The system shall treat both the literal expanded form and the canonical form of each protected and persistence path as covered by that category.
- [x] **POL-PATH-006**: The system shall interpret filesystem access modes as follows: `read` grants read and execute; `write` grants read, write, create, delete and rename; `deny` removes all access; `deny_write` removes write access only.
- [x] **POL-PATH-007**: On both macOS and Linux, a `read` or `write` grant whose path does not exist at session start shall confer no access at any point during that session, and the system shall list it as skipped in `sandbox.applied`.
- [x] **POL-PATH-008**: The system shall resolve `{cache_home}` to `$XDG_CACHE_HOME` and `{data_home}` to `$XDG_DATA_HOME` from the inherited environment when the variable is set to an absolute path, and otherwise to `<home>/.cache` and `<home>/.local/share`, on both macOS and Linux.

## Domain and Socket Grammar

- [x] **POL-NET-001**: The system shall interpret a `network.allow` entry `host` as matching exactly that host, and `*.host` as matching any subdomain of `host` at any depth but not `host` itself.
- [x] **POL-NET-002**: The system shall reject a bare `*` domain pattern. It shall treat a pattern without a port as allowing port 443 only, accept an explicit port in 1–65535, and require brackets around IPv6 literals that carry a port.
- [x] **POL-NET-003**: The system shall normalize domain patterns by lowercasing, IDNA-to-punycode conversion and trailing-dot removal, and shall reject patterns with empty labels or non-LDH characters.
- [x] **POL-NET-004**: In every layer, the system shall reject a wildcard pattern `*.<base>` where `<base>` is an ICANN-section suffix base.
- [x] **POL-NET-005**: In the project layer, the system shall reject a wildcard pattern `*.<base>` where `<base>` is a private-section suffix base.
- [x] **POL-NET-006**: The system shall accept IP literals only in canonical dotted-quad IPv4 or RFC 5952 IPv6 form, and shall reject other IP notations (e.g. `127.1`, `0x7f000001`, `2130706433`).
- [x] **POL-NET-007**: In the project layer, the system shall reject IP literals in loopback, link-local (`169.254.0.0/16`, `fe80::/10`), cloud-metadata (`169.254.169.254`, `fd00:ec2::254`), and private (RFC 1918, `fc00::/7`) ranges.
- [x] **POL-NET-008**: The system shall require `network.unix_sockets` entries to be absolute filesystem paths, and shall reject Linux abstract-socket names (`@…`).
- [x] **POL-NET-009**: The system shall require each `network.loopback_ports` entry to be an integer between 1 and 65535.
- [x] **POL-NET-010**: In every layer, the system shall reject a `[[credentials]]` destination host pattern `*.<base>` where `<base>` is a suffix base of either section.
- [x] **POL-NET-011**: The system shall apply the domain grammar (POL-NET-001 to POL-NET-007) to `[[credentials]]` destination hosts, `[[gate]]` `match.host` patterns and `[gating] git_hosts` entries.

## Merge

- [x] **POL-MERGE-001**: The system shall merge `filesystem.read`, `filesystem.write`, `network.allow`, `network.loopback_ports` and `network.unix_sockets` as the union across all layers.
- [x] **POL-MERGE-002**: The system shall merge `filesystem.deny` and `filesystem.deny_write` as the union across all layers. A deny takes precedence over any allow, whichever layer either came from.
- [x] **POL-MERGE-003**: When a `[[credentials]]` `name` or `[[gate]]` `id` appears in more than one layer, the system shall let a user-layer entry replace a built-in or preset entry, and shall reject every other cross-layer collision.
- [x] **POL-MERGE-004**: The system shall reject any resolved `read` or `write` path that equals, is an ancestor of, or is a descendant of a `deny` path or protected path. One exemption: a `write` grant equal to the session temp dir (`{tmp}`), in its literal or canonical form, that lies strictly inside the state dir is not checked against the state dir's own protection (macOS slot temp dirs, MAC-SLOT-003); every other deny still applies to it.
- [x] **POL-MERGE-005**: The system shall reject any resolved `write` path that equals, is an ancestor of, or is a descendant of a `deny_write` path or persistence path.
- [x] **POL-MERGE-006**: The system shall reject `deny` and `deny_write` entries located inside `{project}` or inside a common dir granted by POL-ROOT-004.
- [x] **POL-MERGE-007**: The system shall compute `policy_hash` as the SHA-256 of a canonical serialization of the resolved policy.
- [x] **POL-MERGE-008**: The resolved policy shall not change during a session. Changes to any policy source made while a session runs shall not affect that session.
- [x] **POL-MERGE-009**: The system shall merge `[gating] git_hosts`, `[gating] protected_refs`, `[gating] push_repos`, `[gating] ci_paths`, `[guard] review_paths` and `[env] pass` as the union across the layers that may declare them.
- [x] **POL-MERGE-010**: The system shall resolve `network.unknown` to `"prompt"` only when some layer sets `"prompt"` and no layer sets `"deny"`, and to `"deny"` otherwise.
- [x] **POL-MERGE-011**: The system shall resolve `[ipc] posix_shm` to `true` if any layer sets it to `true`, and to `false` otherwise.
- [x] **POL-MERGE-013**: The system shall resolve `[terminal] new_ptys` to `true` if the user layer sets it to `true`, and to `false` otherwise.

## Protected and Persistence Paths

- [x] **POL-PROT-001**: The built-in base layer shall declare as protected (`deny`): `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube`, `~/.docker/config.json`, `~/.docker/contexts/tls`, `~/.docker/.token_seed`, `~/.oci`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials.toml`, `~/.config/gh`, `~/.password-store`, `~/Library/Keychains`, and the Chrome, Chromium, Firefox, Safari and Brave profile directories for the host OS.
- [x] **POL-PROT-002**: The built-in base layer shall declare the resolved config dir and the resolved state dir as protected (`deny`).
- [x] **POL-PROT-003**: The built-in base layer shall declare as persistence (`deny_write`): `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.config/fish`, `~/Library/LaunchAgents`, `~/.config/systemd/user`, `~/.config/autostart`, `~/.local/bin`, `~/.cargo/bin`, `~/go/bin`, `/usr/local/bin`, `/opt/homebrew/bin`, `~/.docker/cli-plugins`, `~/.gitconfig`, `~/.config/git`, and `~/.local/share/direnv`.
- [x] **POL-PROT-004**: The built-in base layer shall declare the resolved cache dir as persistence (`deny_write`), and shall grant `<cache dir>/trust` as `read`.

## Project Policy Trust

- [x] **POL-TRUST-001**: The system shall keep the trust store under `<state dir>/trust/`, with at most one entry per (canonical project root, `muzzle.toml`). Each entry holds the SHA-256 of the trusted bytes and a snapshot of those bytes. Each entry shall be replaced atomically (temp file and rename), so concurrent sessions never read a partial entry.
- [x] **POL-TRUST-002**: When loading the project file, the system shall open `muzzle.toml` without following symlinks, and shall abort session start unless it is a regular file of at most 256 KiB.
- [x] **POL-TRUST-003**: When loading the project file, the system shall read its bytes once and use those same bytes for review display, hashing and parsing.
- [x] **POL-TRUST-004**: When the project file's SHA-256 equals its trust entry's hash, the system shall load the project layer without prompting.
- [x] **POL-TRUST-005**: When the project file has no trust entry or its hash differs from the entry, and the session is interactive, the system shall show the developer, then ask for approval:
  - the file, or a diff against the trusted snapshot;
  - the effective grants the project layer adds.

  On approval it shall replace the trust entry and load the layer. On refusal it shall abort session start.
- [x] **POL-TRUST-006**: When showing a project file or diff for review, the system shall display non-ASCII, control, bidi-override and zero-width characters as visible escapes, and flag them.
- [x] **POL-TRUST-007**: When a trust entry exists for the project but `muzzle.toml` is absent, and the session is interactive, the system shall ask the developer to confirm removal of the project layer. On confirmation it shall delete the entry and continue. On refusal it shall abort session start.
- [x] **POL-TRUST-008**: If project-policy review (POL-TRUST-005 or POL-TRUST-007) is required while the session is non-interactive, then the system shall abort session start with an error naming `muzzle policy trust`.
- [x] **POL-TRUST-009**: The system shall canonicalize the paths of every layer only after the project layer has passed the trust gate and after the CLI's seed step (CLI-SEED-001) has run.
- [x] **POL-TRUST-010**: When a new version of a project file is approved, the system shall replace the previous trust entry so that no earlier version remains trusted.
- [x] **POL-TRUST-011**: When a project file is approved in a git checkout, the system shall also replace the repository trust entry keyed by the canonical git common dir. When no project entry matches, the system shall trust a project file whose bytes equal the repository entry's snapshot.
- [x] **POL-TRUST-012**: The system shall treat a project root as a checkout of a repository only when `{project}/.git` is a directory (common dir: itself) or a file naming a gitdir under `<common dir>/worktrees/` whose `gitdir` file names `{project}/.git`. Otherwise no repository entry shall be read or written. Relative paths in either file resolve against the directory holding that file, and paths are compared canonical.
- [x] **POL-TRUST-013**: Where `--trust-policy <sha256>` is given, the system shall trust the project file for that session when its SHA-256 equals the value, without review and without writing the trust store, and shall otherwise abort session start, including when there is no `muzzle.toml`, with an error naming the file's actual hash.

## Project-Layer Restrictions

- [x] **POL-PROJ-001**: The system shall reject a `[[credentials]]` entry in the project layer.
- [x] **POL-PROJ-002**: The system shall reject a `[managed]` table in any layer other than the user layer.
- [x] **POL-PROJ-003**: The system shall reject a project-layer `filesystem.write` path that is not `{project}`, not `{tmp}`, and not a descendant of either.
- [x] **POL-PROJ-004**: The system shall reject a `network.unix_sockets` entry in the project layer.
- [x] **POL-PROJ-005**: When the project layer lists a preset in `extends`, the system shall load that preset's contents with the trusted class of the preset layer.
- [x] **POL-PROJ-006**: The system shall reject a project-layer `network.loopback_ports` entry that is on the sensitive-service list: 22, 25, 111, 135, 139, 445, 631, 1433, 1521, 2375, 2376, 2379, 2380, 3306, 5432, 5672, 5984, 6379, 6443, 7474, 7687, 8086, 8200, 8500, 9042, 9092, 9200, 9300, 10250, 11211, 11434, 15672, 27017.
- [x] **POL-PROJ-007**: The system shall reject `network.unknown = "prompt"` in the project layer.
- [x] **POL-PROJ-008**: The system shall reject `[env]`, `[warnings]`, `[session]`, `[audit]`, `[ipc]`, `[gating] prompt_timeout` and `[gating] git_hosts` in the project layer.

## Signed Managed Policy

- [x] **POL-MGD-001**: Where `[managed]` is configured in the user layer, the system shall load the bundle at `path` and verify its detached minisign signature at `<path>.minisig` against `pubkey`.
- [x] **POL-MGD-002**: The system shall accept only prehashed (`ED`) minisign signatures for managed bundles, and shall reject legacy (`Ed`) signatures.
- [x] **POL-MGD-003**: If a configured managed bundle or its signature is missing, or the signature is invalid, then the system shall abort session start.
- [x] **POL-MGD-004**: The system shall require a top-level `bundle_version` (u64) in a managed bundle. It shall reject a bundle whose `bundle_version` is lower than the highest version recorded in the state dir for the same public key. After a successful load it shall record the accepted version as the new highest.
- [x] **POL-MGD-005**: The system shall reject a managed bundle path located inside `{project}`, inside `{tmp}`, or inside any path the resolved policy grants for writing.
- [x] **POL-MGD-006**: The system shall accept only `bundle_version`, `version`, `extends`, `[filesystem]`, `[network]`, `[[credentials]]`, `[[gate]]`, `[gating]` (`git_hosts`, `protected_refs` and `ci_paths` only), `[guard]`, `[env]` and `[ipc]` at the top level of a managed bundle.

## Persisting Policy Writes

- [x] **POL-PERSIST-001**: When writing `muzzle.toml` (break-glass permanent allowlist, or `muzzle init`), the system shall first verify one of two conditions. Either the file's current SHA-256 equals the project's trust entry, or the file is absent and no trust entry exists.
- [x] **POL-PERSIST-002**: If the verification in POL-PERSIST-001 fails, then the system shall not modify `muzzle.toml`. It shall return a refusal carrying the diff against the trusted snapshot, and record a `policy.persisted` audit event with outcome `refused_untrusted_change`.
- [x] **POL-PERSIST-003**: When writing `muzzle.toml`, the system shall take these steps:
  1. open the project root as a directory without following symlinks, and verify its device and inode match the session's `{project}`;
  2. create a randomly named temp file in it, exclusively, without following symlinks, with mode `0600`;
  3. write and `fsync` the temp file;
  4. rename it over `muzzle.toml`;
  5. `fsync` the directory.
- [x] **POL-PERSIST-004**: When editing an existing `muzzle.toml`, the system shall preserve existing comments, key order, formatting and line endings (LF or CRLF) outside the changed entry, whether `network.allow` is in a `[network]` table, a multi-line array or an inline table.
- [x] **POL-PERSIST-005**: After writing `muzzle.toml`, the system shall replace the project's trust entry with the new content's hash and snapshot, and record a `policy.persisted` audit event.
- [x] **POL-PERSIST-006**: When the writer creates `muzzle.toml` during a session that applied a preset hint, the new file shall contain `extends` listing the presets the hint applied (POL-PROV-005), in the same order.

## Performance

- [x] **POL-PERF-001**: Policy resolution shall complete in at most 200 µs on the reference benchmark hardware, for a policy made of the built-in base, one preset, a user config file, and a trusted project file.
