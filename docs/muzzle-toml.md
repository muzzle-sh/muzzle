# `muzzle.toml` reference

muzzle's policy is plain TOML. A project's `muzzle.toml` is usually a few lines long, because
the built-in presets carry the details. This page lists every key, which file may set it, and the
requests muzzle refuses on purpose.

The design behind it is in [docs/llds/policy-model.md](llds/policy-model.md). For the policy a
session will actually use, with each rule's source, run `muzzle policy explain`.

## Stability

- A file with `version = 1` (or no `version`) keeps parsing, with the same meaning, in every
  later 0.x and 1.x release.
- Keys are only ever added. None is renamed, removed or given a new meaning.
- Unknown keys are errors, at every level. A typo fails loudly instead of being ignored. A file
  that uses a newer key fails closed on an older muzzle, rather than running without the rule
  it asked for.
- A breaking change would need `version = 2`, which a file opts into. Today any `version` other
  than 1 is an error.

## Where policy comes from

A session's policy merges these layers, in order:

| Layer | File | Who controls it |
|---|---|---|
| Built-in base | compiled in | muzzle: the sandbox basics, protected paths, the credential catalog, the built-in gate rules |
| Presets | compiled in, named in `extends` | muzzle: tested grants for an agent or a toolchain |
| Managed (opt-in) | a signed bundle named in your user config | your organization, signature-checked |
| User | `~/.config/muzzle/config.toml` (`$XDG_CONFIG_HOME/muzzle/config.toml` if set) | you |
| Project | `muzzle.toml` at the project root | the repo, after you approve it |

Allows are a union across layers. Denies are a union and always win. A project file is untrusted:
muzzle shows it with the grants it adds and runs it only after you approve it
(`muzzle policy trust`, or the prompt at the first interactive run). Approval is per version: if
the file changes, it needs approval again, and a run with no terminal stops with exit 125 until it
gets it.

With no file at all, an agent can read and write the project, write a private per-session temp
dir (`{tmp}`), read system tools, and reach only the hosts its preset and the credential catalog
allow.

## A typical project file

```toml
# file: muzzle.toml
version = 1
extends = ["claude-code", "rust"]

[network]
allow = ["api.example.com"]
```

## Top-level keys

| Key | Type | Files |
|---|---|---|
| `version` | integer, default `1` | all |
| `extends` | array of preset names | all |
| `[filesystem]` | `read`, `write`, `deny`, `deny_write` | all; project `write` only inside the project or `{tmp}` |
| `[network]` | `allow`, `unknown`, `loopback_ports`, `unix_sockets` | all, with project limits below |
| `[[gate]]` | rules for HTTP requests and git pushes | all |
| `[gating]` | `protected_refs`, `push_repos`, `git_hosts`, `prompt_timeout` | project: `protected_refs`, `push_repos` |
| `[guard]` | `review_paths` | all |
| `[[credentials]]` | secrets and where they may be sent | user and managed only |
| `[env]` | `pass` | user and managed only |
| `[warnings]`, `[session]`, `[audit]`, `[terminal]`, `[managed]` | see below | user only |
| `[ipc]` | `posix_shm` | not project |

### `extends`

Presets: `claude-code`, `codex`, `cursor-agent` (an agent's config dirs, API hosts and credential
binding), `rust`, `node`, `python`, `go`, `java` (a toolchain's installs, caches and registries), and
`registries` (package downloads from npm, PyPI, crates.io and the Go proxy; network only).
`muzzle run` applies the agent preset by itself for `claude`, `codex` and `cursor-agent`, with
`registries` after it; `muzzle init` writes both, then adds toolchain presets from `Cargo.toml`, `package.json`, `pyproject.toml`,
`go.mod`, `pom.xml` and Gradle build files. Unknown names are errors.

### `[filesystem]`

| Key | Grants |
|---|---|
| `read` | read and execute |
| `write` | read, write, create, delete, rename |
| `deny` | nothing; removes read and write |
| `deny_write` | read only; removes write |

Paths are absolute after these tokens expand: `~` or `{home}`, `{project}`, `{tmp}` (the session's
private temp dir, mode 0700), `{cache_home}` and `{data_home}` (XDG cache and data dirs). Other
environment variables are not expanded. Symlinks are resolved, and a path that doesn't exist when
the session starts grants nothing for that session.

```toml
# file: ~/.config/muzzle/config.toml
version = 1

[filesystem]
read = ["/opt/homebrew/Cellar"]
write = ["~/.openclaw"]
deny = ["~/Documents"]
```

### `[network]`

| Key | Meaning |
|---|---|
| `allow` | Hosts the agent may reach: `host` exactly, or `*.host` for its subdomains (not the apex). Port 443 unless `:port` is given. |
| `unknown` | `"deny"` (default) refuses other hosts at once, shows a short notice at your terminal and lists them at the end of the session. `"prompt"` asks instead, in an interactive session; only your user config can set it. Without a terminal they are always refused. |
| `loopback_ports` | TCP ports on 127.0.0.1 and ::1 the agent may connect to that something outside the session listens on, such as a database you run. The agent's own servers need no entry (below). |
| `unix_sockets` | Unix socket paths the agent may connect to. |

The agent has no other route out: it can't open its own sockets or send its own DNS queries.
Loopback, link-local, cloud-metadata and private (RFC 1918) addresses are refused unless your user
config allows one exactly.

A server the agent starts in the session (`uvicorn`, `vite`, `npm run dev`) is reachable at
`localhost` with no entry, including from another of its servers, such as a Vite dev proxy in
front of an API. Services already running on your machine are not: on Linux muzzle checks every
connect for a listener inside the session; on macOS every port that was in use when the session
started is closed, and so are database, cache, Docker and other sensitive service ports. On macOS
a service you start during the session on another port is reachable, so start such services
before the agent. Anything refused on loopback comes with a message naming `loopback_ports`.

```toml
# file: muzzle.toml
[network]
allow = ["api.example.com", "*.docs.example.com", "staging.example.com:8443"]
unknown = "deny"
loopback_ports = [3000]
```

To be asked about unlisted hosts instead of having them refused:

```toml
# file: ~/.config/muzzle/config.toml
[network]
unknown = "prompt"
```

### `[[gate]]`

Rules for individual requests, on hosts muzzle inspects. `match` takes `host` (required) and
optionally `methods`, `path` (`*` within a segment, `**` across), `graphql` (`"mutation"` or
`"query"`) and `git_push` (`"delete"`, `"protected_ref"`, `"non_fast_forward"` or `"protected_rewrite"`, a force
push or delete on a protected branch). `class` is
`read`, `write` or `destructive`. `action` is `allow`, `prompt` or `deny`.

When several rules match, the strictest wins: deny, then prompt, then allow. An `allow` rule never
overrides another rule's `prompt` or `deny`. With no terminal, `prompt` acts as `deny`.

```toml
# file: muzzle.toml
[[gate]]
id = "no-prod-deploys"
match = { host = "api.example.com", methods = ["POST"], path = "/deploy/**" }
class = "destructive"
action = "deny"
reason = "deploys go through CI"
```

The built-in rules gate force-pushes, branch deletion by push, pushes and REST writes to repos
that aren't the project's, and on GitHub: REST deletes, REST merges, GraphQL mutations, repo
creation and settings, Actions secrets and access grants. They refuse, without asking, rewriting
or deleting `main`, `master` and `release/**`, and creating gists. A fast-forward push to a
protected branch isn't gated. A force push isn't gated when the branch's tip on the remote is the
commit this session last pushed there (and the branch isn't protected): the agent is redoing its
own work.

Routine GraphQL work on the project's own repositories doesn't ask: opening and editing pull
requests, reviews, comments, issues, labels, assignees and reactions, and merging a pull request
whose head is the commit this session last pushed to that branch. muzzle checks which repository
each object in the mutation belongs to, and a pull request's head, with a read-only GitHub query
of its own; closing, other merges and anything it can't place still ask. The project's repositories are its git
remotes plus `[gating] push_repos`.

To loosen a rule, replace it by `id` in your user config. For example, to let unattended agents
run any GitHub GraphQL mutation:

```toml
# file: ~/.config/muzzle/config.toml
[[gate]]
id = "github-graphql-mutation"
match = { host = "api.github.com", path = "/graphql", graphql = "mutation" }
class = "write"
action = "allow"
reason = "agents manage the repos"
```

That allows every GitHub GraphQL mutation the token's scope permits, so pair it with a
fine-grained token limited to the repos the agent works on.

### `[gating]` and `[guard]`

```toml
# file: muzzle.toml
[gating]
protected_refs = ["refs/heads/prod"]
push_repos = ["github.com/acme-forks/*"]

[guard]
review_paths = ["scripts/git-hooks/**"]
```

`protected_refs` adds branches that can't be rewritten or deleted. A push to a repository that isn't one of the
project's git remotes (as they were when the session started) asks first; `push_repos` lists more
repositories pushes may go to without asking, as `host/path` globs (`*` within one path segment,
`**` across). `git_hosts` adds self-hosted git servers to
the push rules, and `prompt_timeout` (10–600 s) sets how long a prompt waits; both are user-only.
`review_paths` adds project files that can run code outside the sandbox, such as an editor's task
file. The guard lists agent changes to them for your review at session end, as it does for
`.vscode/tasks.json` and `.envrc`. Writes to git hooks and code-running git config keys go
further: they are quarantined or reverted until you restore them.

### `[[credentials]]` (user and managed only)

Real secrets stay in muzzle. The agent gets a placeholder, which muzzle replaces with the real
value only on requests to the listed destinations, and removes from responses.

```toml
# file: ~/.config/muzzle/config.toml
[[credentials]]
name = "internal-api"
source = "os-store:muzzle/internal-api"
placeholder_env = ["INTERNAL_API_TOKEN"]
destinations = ["api.internal.example.com"]
inject = { header = "Authorization", scheme = "bearer" }
```

`source` is `env:VAR`, `file:/absolute/path` (owner-only permissions, outside every grant) or
`os-store:<service>/<account>` (the macOS Keychain or the Linux Secret Service; `muzzle secret
set <name>` stores one). Common API keys in your environment (`ANTHROPIC_API_KEY`,
`OPENAI_API_KEY`, `GITHUB_TOKEN` and others) are bound to their providers by the built-in catalog
with no configuration.

### `[env]` (user and managed only)

The agent inherits your environment, except credentials: variables bound to a credential become
placeholders, and variables that look like secrets (by name and by value) are withheld. `pass`
lists variables to keep anyway.

```toml
# file: ~/.config/muzzle/config.toml
[env]
pass = ["DEPLOY_ENV"]
```

### User-only settings

| Key | Meaning |
|---|---|
| `[warnings]` `env_credential`, `ancestor_env`, `agent_credential_files` | turn off individual startup warnings (default on) |
| `[session]` `shutdown_grace` | seconds (0–30) the agent gets to exit after muzzle asks it to stop |
| `[audit]` `retention_days`, `retention_sessions`, `retention_max_bytes`, `internal_domains` | how long audit logs are kept; domains that `muzzle export --redact-hosts` replaces with pseudonyms |
| `[terminal]` `new_ptys` | let the agent create pseudo-terminals; this also exposes your other terminals |
| `[ipc]` `posix_shm` | allow POSIX shared memory (also allowed in managed bundles) |
| `[managed]` `path`, `pubkey` | load a signed policy bundle |

## Design guarantees and explicit refusals

These are deliberate. Each refusal is an error naming the file, line and rule. Nothing is
silently ignored.

- **Some paths are never reachable.** No layer, including yours, can grant `~/.ssh`, `~/.gnupg`,
  `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube`, `~/.docker/config.json`, `~/.netrc`,
  `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.config/gh`, password stores, the Keychain,
  browser profiles, or muzzle's own config and state (its policy, trust store and audit logs). A
  grant that overlaps one is an error.
- **Some paths are never writable.** Shell startup files (`~/.zshrc`, `~/.bashrc` and the rest),
  login autostart, directories on `PATH` such as `~/.local/bin`, and git's global config. A write
  there would plant code that runs outside the sandbox.
- **A project file can't route your secrets.** `[[credentials]]` and `[env]` are refused in
  `muzzle.toml`. A cloned repo must never choose where your token goes, or un-hide a variable.
- **A project file can't reach your machine's private services.** It can't allow loopback,
  link-local, cloud-metadata or private addresses, list Unix sockets (`docker.sock` is
  root-equivalent), or open loopback ports of databases, caches, container APIs and other
  sensitive services.
- **A project file can tighten unknown-host handling but not loosen it.** `unknown = "deny"` is
  accepted; `"prompt"` is refused. It also can't replace any rule from another layer.
- **No deny rules inside the project, such as `**/.env*`.** On Linux, Landlock can grant access but
  can't take it back beneath a directory it has granted, and the agent needs the project. A
  `deny` there would look enforced on one OS and not be enforced on another, so muzzle refuses it
  on both. Keep secrets out of the project tree: store them with `muzzle secret set` and bind
  them with `[[credentials]]`, so the agent only ever sees a placeholder. Project files that run
  code outside the sandbox, such as `.git/hooks`, are covered by the guard instead.
- **No allowlist-only environment.** Passing only `PATH`, `HOME` and a few others would break
  compilers, version managers and package managers, while the secrets in your environment are
  already replaced or withheld. muzzle removes credentials and keeps the rest.
- **Sub-agents get exactly their parent's limits.** Everything an agent starts runs in its
  sandbox, enforced by the kernel. There is no per-sub-agent narrowing yet; to give a worker its
  own policy, start it with its own `muzzle run` from outside the session.
