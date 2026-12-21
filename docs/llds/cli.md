# CLI, Presets & Session Orchestration

**EARS prefix:** `CLI` · **Crate:** `muzzle` (binary; crate `muzzle-cli` with `[[bin]] name = "muzzle"` if the name is taken) · **HLD:** Goals 1, 5, 7; System Design → Components (CLI); Launch requirements (3-line quickstart, presets)

## Context and Design Philosophy

The CLI is the only user-facing surface. It parses commands, builds the default `PolicyProvider` list, orders the session start-up across components, renders what the components decide, and maps outcomes to exit codes. It owns:

- the command surface and its options;
- the term **interactive** (D8);
- session orchestration (the order components start and stop in);
- muzzle's own exit codes;
- everything printed to the developer's terminal outside GATE's overlays: startup line, banners, notices, session-end summary;
- the preset hint (POL-PROV-005), the built-in base-layer content, and the compiled-in presets;
- `init`, `secret`, `trust`, `guard review`, `policy`, `sessions`, `doctor`, and the presentation of `replay`/`verify`/`export`.

It does **not** own any enforcement or decision logic. Every command is a thin call into `sandbox-core` or a component crate.

Guiding principles:

1. **Three lines to protected.** `install → muzzle init → muzzle run -- claude`. Every other command is optional.
2. **The terminal belongs to the agent once it starts.** After spawn, muzzle writes to the developer's terminal only through GATE's overlay, or after the agent has exited. Nothing muzzle prints may corrupt a full-screen agent.
3. **No security configuration from the environment.** Flags and files decide. No `MUZZLE_*` variable changes policy, protection or prompting (POL principle 4).
4. **Fail closed, loudly, distinguishably.** muzzle's own failures have their own exit code and a one-line reason naming the fix.
5. **Budget.** The CLI's share of start-up (argument parsing, provider list, orchestration, startup line) is **≤ 50 µs**. All work not needed before `exec` runs after it. The HLD's start-up bar is muzzle's **pre-spawn setup**: from entering `run` orchestration (after argument parsing and the password-database lookup) to just before the agent is spawned, **< 1.5 ms** at p50, warm. It is recorded per session as `setup_ns` in `session.end`, so `make bench` and tests read it from the log. Work that is needed before `exec` but not by the next step runs beside the steps that are: the per-session tool dirs in `{tmp}` (`gh`'s config dir, uv's tool dirs; CLI-BASE-002, CLI-BASE-003) are a handful of file-system creations, about 0.2 ms on macOS, so a worker thread makes them while the proxy and the guard start (once threads are allowed, CLI-RUN-002) and the agent's environment is built only after it is joined. If the thread fails, the same work runs inline. Costs outside it, which muzzle can't remove, are measured and published by REL instead: loading the binary (on macOS about 0.5 ms of it is Security.framework and CoreFoundation), the password-database lookup (0.75–1 ms on macOS), the agent's fork and `exec` (a second process launch), and session-end work (the seal's durable sync, about 5 ms on macOS; closing the guard's inotify instance, about 16 ms on Linux 5.15).

## Command Surface

```
muzzle run [--non-interactive] [--unsafe-no-kernel-sandbox] [--preset <name>] [--trust-policy <sha256>] [--quiet] [--] <cmd> [args…]
muzzle init [--preset <name>] [--yes] [--force]
muzzle sessions [--limit N] [--json]
muzzle replay <id> [--type T] [--denied] [--since D]
muzzle verify <id>
muzzle export <id> [--format jsonl|md] [--redact-hosts] [--force] [-o FILE]
muzzle trust install | uninstall | refresh | rotate
muzzle secret set <name> [--stdin] | rm <name> | list | reset-placeholders
muzzle guard review [<id>]
muzzle policy explain [--all | --json] | trust | check
muzzle setup
muzzle doctor
muzzle completions <bash|zsh|fish>
muzzle version
```

- **`<id>`** is any unique prefix of a session ULID, or `last` (AUD).
- **`run` argument handling.** Everything after `--`, or after the first non-option argument, is the command and its arguments, passed through byte for byte. muzzle never interprets them.
- **`--trust-policy <sha256>`** trusts the project's `muzzle.toml` for this run only when its SHA-256 (64 hex digits, any case) equals the value. It's for CI and scripts, where nobody can answer a review. A mismatch or a missing file aborts with exit 125, and the error names the file's actual hash. Get the value with `shasum -a 256 muzzle.toml` or `sha256sum muzzle.toml`. See POL § Trust store.
- **Unknown options and subcommands** are errors (exit 2, usage). No abbreviation matching.
- `--help` and `-h` work on every command. `version` prints the version, the target triple, the git commit and whether the binary is a signed release build. The commit comes from `MUZZLE_BUILD_COMMIT` at build time when set (a Nix flake build has no `.git`), otherwise from `.git`, otherwise `unknown`.

## Interactive (D8)

**Interactive** ≡ stdin is a terminal **and** stdout is a terminal **and** muzzle is in the terminal's foreground process group at start (`tcgetpgrp(0) == getpgrp()`) **and** `--non-interactive` is not set.

A background job (`muzzle run … &`) is therefore non-interactive: it gets no pty (PROC-PTY-002), no prompts, and no project-file review.

- `CI=true`, `CI=1` or a missing controlling terminal do **not** silently change this. They only matter through the two terminal tests.
- Consumers: POL (project review), PROC (pty relay), GATE (prompts, guard review), CLI (notices, init prompts).
- When `run` is non-interactive, the startup line says so (`non-interactive: unknown hosts and gated actions are denied`).

## User Settings Read by the CLI

Session settings live in the user config file alongside policy (POL schema), never in the environment:

| Key | Meaning |
|---|---|
| `[session] shutdown_grace` | Seconds of PROC's graceful shutdown phase (0–30, default 2). |
| `[audit] retention_days`, `retention_sessions`, `retention_max_bytes` | AUD retention limits (floor 7 days / 20 sessions). |
| `[audit] internal_domains` | Extra domains `export --redact-hosts` treats as internal. |
| `[gating] prompt_timeout` | GATE prompt timeout. |
| `[warnings] …` | CRED warning switches. |

## `muzzle run`: Session Orchestration

### Start-up order

```
── single-threaded ──────────────────────────────────────────────────────────────
parse args ─▶ nested-session check ─▶ block signals (PROC)
  ─▶ snapshot the inherited environment (one copy, read by EGR and CRED)
  ─▶ platform detection (LNX-DET / macOS version) ─▶ resolve locations + integrity (POL)
  ─▶ open audit sinks (records held in memory) ─▶ preset hint
  ─▶ load policy layers ─▶ trust gate (may review the project file) ─▶ seed files and dirs ─▶ finish resolution (POL)
  ─▶ credentials: strip, own-environment scrub (CRED-ENV-007)
── threads may start from here ──────────────────────────────────────────────────
  ─▶ audit writer starts: session.start (complete), then the held records
  ─▶ sandbox preparation (LNX / MAC) ─▶ proxy listener + token; trust files check (EGR) ─▶ guard snapshot + watches (GATE)
  ─▶ startup line ─▶ spawn agent (PROC) ─────────────▶ [agent runs]
  ─▶ deferred work: background trust rebuild, git-config conflict scan, ancestor-env scan
```

- **Why this order.**
  - CRED-ENV-007 must overwrite muzzle's environment block while no other thread can read it, and PROC must block signals before any thread exists. Nothing before the credential step starts a thread.
  - **One environment snapshot (E1).** Everything any component needs from the inherited environment (proxy settings and `NO_PROXY`, CA file variables, `GIT_CONFIG_*`, `env:` credential sources) is copied once, into supervisor memory, before anything is stripped or zeroed. Components read only the snapshot, so zeroing a secret-looking `HTTPS_PROXY=http://user:pass@…` can't break corporate proxy chaining.
  - **`session.start` is complete (E2).** Detection runs before the sinks open, and `session.start` is written when the writer starts, after resolution. It always carries the kernel features and, when resolution succeeded, `policy_hash`. On a pre-spawn abort it is written with what is known, followed by `session.abort`.
  - **Seeding after review (E6).** Seed files and dirs are created only for presets applied by trusted sources (the hint, the user and managed layers, built-ins) and by a project file that has passed the trust gate. Paths are canonicalized afterwards (POL-TRUST-009), so the new files and dirs are covered by the grants.
- **Randomness fails loudly.** The session sigil and the install nonce come from the OS random source. If it fails, session start aborts before anything else is set up, naming the error. A fallback value would be predictable: a sigil an agent could guess, or a marker it could forge.
- **Signals before spawn (E4).** SIGINT and the other signals are blocked from the start (PROC-SPAWN-001). While waiting for the developer (project-file review, Keychain-free prompts), the CLI waits on terminal input and the blocked signals together (`signalfd` on Linux, `kqueue` `EVFILT_SIGNAL` on macOS). Ctrl-C delivered as a byte, or SIGINT/SIGTERM/SIGHUP as signals, cancels with `user_cancelled`.
- **Before spawn**, any failure aborts with exit **125** and a `session.abort` record (AUD-EVT-005).
- **Deferred work** runs after `exec` succeeds, so it never counts against the start-up budget.
- **Ctrl-C** before spawn (e.g. during project-file review) aborts with reason `user_cancelled`.

### Preset hint (POL-PROV-005)

Used only when the project has no `muzzle.toml`:

| Wrapped command | Hint |
|---|---|
| basename `claude` | `claude-code` |
| basename `codex` | `codex` |
| basename `cursor-agent` | `cursor-agent` |
| `npx`/`pnpm dlx`/`bunx` followed by `@anthropic-ai/claude-code` or `@openai/codex` | the matching preset |

- `--preset <name>` overrides detection. With an `muzzle.toml` present, `--preset` is an error naming the file's `extends` key instead, so a flag can never silently widen a reviewed project policy.
- With no `muzzle.toml` and no hint, the session runs on the built-in base layer alone, and the startup line suggests `muzzle init`.

### First run

Goal: `cd project && muzzle run -- claude` works on the first try, and every run after it needs no setup. Two things can't be done for the developer silently, because they need the developer's own login or password. muzzle asks for each at the point it would otherwise fail, once.

- **Claude sign-in.** Claude Code keeps a subscription login in the macOS Keychain, which every session seals off. On Linux it keeps it in `~/.claude/.credentials.json`, readable inside but unprotected (CRED-WARN-003). A token made by `claude setup-token` and stored by muzzle works on both, with the agent seeing only a placeholder. When an interactive `run` wraps `claude` (detected as in the preset hint, even when `muzzle.toml` exists) and no `anthropic`, `anthropic-auth` or `claude-oauth` credential would be active, muzzle asks before start-up:

  ```
  Claude Code isn't signed in for muzzle yet. Sign in now? [Y/n]
  ```

  Yes runs the **sign-in**:
  1. `claude setup-token` runs outside any sandbox, on a pty relayed to the developer's terminal. The pty is 1000 columns wide, so the token is never wrapped across lines.
  2. muzzle strips escape sequences from what it printed and takes the token: the one distinct `sk-ant-oat01-…` string. With none, or more than one, muzzle asks the developer to paste it, with echo off.
  3. The token is stored exactly as `muzzle secret set claude-oauth` stores it (CLI-SEC-001 to 004, 009), and the run continues with it.

  No continues the run unchanged (on macOS, Claude then reports it isn't logged in), records `setup-declined-claude` in the state dir, and the question isn't asked again; `muzzle setup` still offers it.

  "Would be active" means usable. A credential stored in the OS secret store counts only if this build can read it, by the same dialog-free probe `doctor` uses (CLI-DOC-004). On macOS a Keychain item is readable only by the binary that stored it, or by a later build with the same Developer ID signature. A source build (`cargo install`, Nix) after an update can't read what its predecessor stored. Without this check the run would start Claude with a credential muzzle can't supply. Instead the question names the cause:

  ```
  Claude Code's sign-in for muzzle can't be read by this muzzle build (reinstalled?). Sign in again now? [Y/n]
  ```
- **Certificate trust (macOS).** `gh` and `go` trust only the Keychain, so without muzzle's CA installed they fail with a certificate error on every intercepted host. When an interactive `run` starts on macOS with `gh` or `go` on `PATH`, the CA not installed, and no earlier decline, muzzle asks:

  ```
  Install muzzle's certificate so gh and go work through muzzle? macOS will ask for your password. [Y/n]
  ```

  Yes runs `muzzle trust install` (EGR-CMD-001). No records the decline in the state dir (`setup-declined-ca`) and the question isn't asked again; `muzzle setup` still offers it.
- **No secret store** (a Linux machine without a Secret Service, such as a server or container): muzzle can't keep a token, so it asks nothing and Claude signs in with its own `/login`, keeping its login in `~/.claude/.credentials.json` (CRED-WARN-003). `muzzle setup` says so.
- **Unattended runs** can't ask. When a non-interactive `run` wraps `claude` with no Anthropic credential, muzzle prints one line before the startup line and continues: `muzzle: Claude Code isn't signed in for muzzle: run muzzle setup once at a terminal`.
- **`muzzle setup`** does both steps on demand, interactive only (non-interactive: exit 1). It offers each step that is still needed, says which are already done, and exits 0. It is the one command a script, a CI image or a README can name.

### Nested sessions

muzzle sets `MUZZLE_SESSION=<id>` in the agent's environment (PROC-SPAWN-009). The session grants read and execute on the muzzle binary itself, so an orchestrator script that always wraps its workers in `muzzle run` keeps working when it is itself started inside a session.

An `muzzle run` started with `MUZZLE_SESSION` present is a **pass-through**. It prints one line, even with `--quiet`:

```
muzzle: already inside session <id>; running under its sandbox and policy, this run's own policy and flags are ignored
```

It then execs the command directly. The command stays under the outer session's sandbox, proxy, credentials and audit log. It gains nothing and is narrowed by nothing. **Nested runs never narrow privileges**: the inner `--preset`, `--trust-policy`, the inner project's `muzzle.toml` and every other flag are ignored. Exec failures exit 127 (not found) or 126 (any other error), as a shell does.

The variable alone is not trusted. A stray `MUZZLE_SESSION` outside any session must never run a command unsandboxed, so before passing through muzzle proves it is inside a muzzle sandbox:

- muzzle's own state dir must refuse to open with a permission error. Every session denies it, and outside a session the developer owns it;
- on macOS, `sandbox_check` must report the process sandboxed;
- on Linux, `/proc/self/status` must show `NoNewPrivs: 1` and a seccomp filter.

If any check fails, muzzle exits 125: `MUZZLE_SESSION is set, but this process is not inside a muzzle sandbox; unset it to start a new session`. A session run with `--unsafe-no-kernel-sandbox` fails the proof, so nested runs inside one are refused.

Running the binary inside a session gives the agent nothing new. Every subcommand runs under the agent's sandbox: the Keychain is unreachable (MAC-BASE-012), and muzzle's config and state are protected paths.

**Intended use** is one muzzle session per head agent, many in parallel. Sub-agents a head agent spawns inherit its sandbox. Nesting is supported so scripts don't break, not as a way to narrow privileges.

### Terminal output discipline

Components never write to the terminal after start-up begins. They emit **notices** (a severity, a one-line text, an optional fix hint) to the CLI's notice sink, and the CLI decides when to print them:

| When | What | Where |
|---|---|---|
| Before spawn | startup line; unsafe banner; errors; pre-spawn notices (e.g. CRED-ENV-006 withheld variables) | stderr |
| After spawn, interactive | nothing, except GATE overlays | — |
| After spawn, non-interactive | post-spawn notices (CRED-WARN, EGR-GIT-003, GATE-GRD-008) as they occur | stderr |
| After the agent exits and the terminal is restored | session-end summary, including notices deferred from the interactive session | stderr |

- **Startup line** (one line, unless `--quiet`):
  `muzzle: session 01JF… [K7QF] · preset claude-code · net 14 hosts · credentials github→github.com,api.github.com · replay: muzzle replay last`
  It shows the session sigil that GATE prompts carry (GATE-UI-002).
- **`--quiet`** shortens the startup line to `muzzle [K7QF]`, so the sigil is still shown before any prompt can appear, and drops the session-end summary when the session had no denials, prompts, guard actions or warnings. Errors and the unsafe banner are never suppressed.
- **Unsafe banner** (`--unsafe-no-kernel-sandbox`): a framed, multi-line stderr block naming each lost protection (LNX-UNSAFE-002), printed before the startup line and repeated in the summary. It can't be silenced.
- Colors only when stderr is a terminal and `NO_COLOR` is unset.

### Session-end summary

Printed after PROC restores the terminal (PROC-STOP-011), before exiting:
- session id, duration, the agent's exit status;
- counts: requests (allowed, denied), prompts (by outcome), credential injections;
- the top denied hosts (up to 5) with the `network.allow` fix: hosts refused at admission only (not in the allowlist, a denied prompt, a private address);
- denied actions (up to 5), listed apart from hosts, each as method, host and path with its rule ids, for example `DELETE api.github.com/repos/acme/app (github-rest-delete)`. Their host is already allowed, so the `network.allow` fix doesn't apply;
- foreign-credential hints (CRED-CHK-005);
- guard items and `muzzle guard review` (GATE-GRD-015);
- notices deferred during the interactive session;
- the seal status, and `muzzle replay <id>`.

### Exit codes

| Code | Meaning |
|---|---|
| agent's code, or the agent's death signal re-raised | the agent ran (PROC Exit Status) |
| 126, 127 | the command couldn't be executed (PROC) |
| **125** | muzzle failed before the agent started: policy invalid or untrusted, kernel unsupported, integrity check, sink failure, nested session, user cancelled. The reason is printed and recorded in `session.abort`. |
| 2 | usage error (any command) |

- **After spawn, muzzle's own failures don't replace the agent's exit code.** A degraded audit or a seal failure is reported in the summary and in `sessions`, and the session's index status records it. Scripts that need a guarantee run `muzzle verify last`, whose exit codes are AUD's.
- Other commands: 0 success, 1 failure, 2 usage, and `verify` uses AUD's 0–4.

## `muzzle init`

Goal: a working, reviewed `muzzle.toml` in under 30 s, with no network access.

1. **Find the project root** (POL-ROOT). If `muzzle.toml` exists, stop with a pointer to `policy explain`. `--force` rewrites it after showing a diff, but only when the existing file matches its trust entry (POL-PERSIST-001). An untrusted or changed file must first be reviewed with `muzzle policy trust` or deleted.
2. **Detect the agent**: `--preset`, else agents on `PATH` (`claude`, `codex`, `cursor-agent`). More than one: ask (interactive) or require `--preset` (non-interactive).
3. **Detect toolchains** by marker files in the project root: `Cargo.toml`, `package.json` (+ lockfile flavor), `pyproject.toml`/`requirements*.txt`/`uv.lock`, `go.mod`. Each adds a toolchain preset to `extends`.
4. **Show** the proposed file and its effective grants (same rendering as POL review, but read grants of paths missing on this machine, such as the install locations of Node managers the developer doesn't use, are left out and counted), printed in full **before** the question `Write muzzle.toml? [y/N]`, asked once. Interactive: confirm (`--yes` skips). Non-interactive without `--yes`: print and exit 1.
5. **Write** it with POL's persist procedure, which also records the trust entry (POL-PERSIST-005). The developer reviewed what they wrote, so the next `run` doesn't prompt.
6. **Credential walkthrough** (interactive; printed only in non-interactive):
   - list catalog credentials that will be active (names and hosts, from the current environment);
   - **Claude Code subscription (B3-8):** for the `claude-code` preset, when no `anthropic`, `anthropic-auth` or `claude-oauth` credential would be active, say in one line that the first `muzzle run -- claude` will offer to sign Claude in (or `muzzle setup` now);
   - **API key bound while a subscription is in use:** if `ANTHROPIC_API_KEY` is set, state that it takes precedence and blocks subscription auth (CRED-CHK-004);
   - on macOS, for each `env:` credential, offer to move it to the Keychain (`muzzle secret set <name>`) and print the line to remove from the shell profile.
7. **Agent credential files (B3-8):** if the preset grants read access to an existing `~/.claude/.credentials.json` or `~/.codex/auth.json`, print the CRED-WARN-003 warning.
8. **Python and shared memory (E8):** when the `python` preset is added, print that `multiprocessing` primitives need POSIX shared memory, which is off by default because it is shared with every same-user app, and that `[ipc] posix_shm = true` in the user config turns it on.
9. **macOS trust:** if Keychain-only clients that hit intercepted hosts are on `PATH` (`gh`, `go`), say in one line that they need muzzle's certificate, which the first run offers to install (or `muzzle trust install` now).
10. Print the quickstart's next line: `muzzle run -- <agent>`.

## `muzzle secret`

- **`set <name>`** reads the value from the terminal with echo off (or from stdin with `--stdin`), validates it (CRED-SRC-007), and stores it as `os-store:muzzle/<name>`:
  - macOS: a generic-password item, service `muzzle`, account `<name>`, in the login keychain. The item's access list trusts the muzzle binary's code-signing identity, so signed upgrades don't trigger Keychain dialogs (REL).
  - Linux: Secret Service, attributes `service=muzzle`, `account=<name>`. With no provider: exit 1 naming the missing service.
- **Blank values.** A value that is empty or only whitespace after the trailing newline is removed is refused with exit 1 and `muzzle: the value for <name> is empty; nothing was stored`. A truly empty value already fails CRED-SRC-007's length check, but a run of spaces passes it and would fail at the provider later with no hint why.
- **Binding.** If `<name>` is a catalog credential, `set` also writes (or updates) a user-layer `[[credentials]]` entry with the catalog's fields and `source = "os-store:muzzle/<name>"`, which replaces the catalog entry by name (POL-MERGE-003). The user config is edited format-preserving, through the same exclusive-temp-and-rename procedure as POL-PERSIST-003, in the config dir. For a non-catalog name, the user layer must already have an entry with that `os-store` source; otherwise `set` prints a template and exits 1.
- **`rm <name>`** deletes the stored item (the user-layer entry stays, and the credential becomes unavailable until set again). **`list`** prints names and sources, never values.
- **`reset-placeholders`** runs CRED-PH-003 and warns that tools that remembered a key will ask again.

## Other Commands

- **`trust …`**: EGR-CMD and EGR-CA-003/EGR-TRUST-007.
- **`guard review [<id>]`**: interactive only. Default id: the newest session with unresolved guard items. Uses GATE's review overlay logic and safe file operations on the project recorded in the session, which must still have the same device and inode; otherwise it refuses.
- **`policy explain`**: by default, a short summary a newcomer can read in ten seconds, one line each: the project file's state and presets; what the agent can write; the hosts it can reach (the first five, then a count); the keys it can use and their hosts, noting that the agent sees placeholders; the sealed paths (the first six, then a count); the actions that need approval, in plain words; how unknown hosts are handled; and a last line pointing to `--all`. **`policy explain --all`** prints the resolved policy with provenance per rule (POL-PROV-004), implicit credential allows (CRED-MOD-002), built-in rules and protected paths, and the platform's effective coverage. An untrusted or changed project file is **not** applied: it's shown as "pending review" with its effective grants. `--json` for machines.
- **`policy trust`**: runs the POL review flow without starting a session. Non-interactive: exit 1.
- **`policy check`**: parses and validates all layers without trusting or applying anything; exit 0 or 1 with POL's `file:line:col` errors. For CI linting of `muzzle.toml`.
- **`sessions`**: lists sessions from `index.jsonl`: id, start time, project, command (scrubbed), exit, index status.
- **`replay` / `verify` / `export`**: AUD logic; the CLI resolves ids and writes the output. `export -o` writes with exclusive create; without `-o` to stdout.
- **`doctor`**: read-only diagnostics, exit 0 if a session could start here, 1 otherwise. It shows:
  - platform and the detected kernel features (LNX-DET-001), or macOS version and slot availability;
  - config, state and cache dir paths and integrity check results;
  - trust files' age and whether the CA is installed in the Keychain;
  - git version, detected agents, presets that `run` would pick here, and where they come from:
    - with an `muzzle.toml`: `presets: rust (from muzzle.toml extends)`, or `presets: none (from muzzle.toml extends)`;
    - without one, `run` picks a preset from the agent command, so doctor can't name one in advance: `presets: chosen from the agent command at muzzle run (claude → claude-code, codex → codex, cursor-agent → cursor-agent)`. Presets from the user config come first: `presets: python, plus one chosen from the agent command at muzzle run (…)`;
  - credentials that would be active (names and sources only), and for each one stored in the OS store, whether this muzzle build can read it **without** a Keychain dialog. A secret stored by an earlier, differently signed build (a source build, reinstalled) shows `stored, but this muzzle build can't read it: run muzzle secret set <name>`. A missing item shows `not stored: run muzzle secret set <name>`.

## Built-in Base Layer and Presets

The content below is policy data compiled into POL's `BuiltinProvider`. Its exact lists are verified by the REL compatibility matrix before v0.1, and changes to them follow the normal arrow.

### Base layer (always present)

- `filesystem.write`: `{project}`, `{tmp}`.
- `filesystem.read`: git's global config, `~/.gitconfig`, `~/.config/git/config`, `~/.config/git/ignore` and `~/.config/git/attributes`, so `git` works in the project. They stay persistence paths (no write), and `~/.git-credentials` and `~/.config/git/credentials` stay unreadable.
- `filesystem.read`: `~/.local/bin`, the XDG user bin dir where pipx, uv's installer, Claude Code's installer and muzzle's own `install.sh` put executables. Without it a tool installed there can't be executed. It stays a persistence path (no write). Entries that are symlinks also need their target readable; the toolchain presets grant the usual targets (pipx venvs, uv tools).
- Protected and persistence paths (POL-PROT), `<cache dir>/trust` read (POL-PROT-004).
- **GitHub CLI config (`gh`).** `~/.config/gh` stays protected: its `hosts.yml` can hold the real token. But `gh` refuses to start when `hosts.yml` exists and can't be read (`failed to read configuration`, verified with gh 2.92.0), so denying the file alone would still break it; only a *missing* `hosts.yml` is fine. Every session therefore sets `GH_CONFIG_DIR={tmp}/gh` in the agent's environment, a session-private directory seeded with a copy of the developer's `config.yml` (aliases, editor, `git_protocol`) from `$GH_CONFIG_DIR` if the inherited environment sets it, else `~/.config/gh`. `hosts.yml` is never copied. The copy is read through a handle opened without following symlinks, capped at 1 MiB, and skipped if absent; the directory is created even when there is nothing to copy. With the github credential active, `gh` then authenticates with the `GH_TOKEN` placeholder, which the proxy replaces on GitHub's hosts. Changes `gh` makes to its config inside a session are discarded with `{tmp}`.
- **uv's tool dirs.** `uvx` and `uv tool` take a lock in, and create environments under, `{data_home}/uv/tools`, and `uv tool install` links executables into `~/.local/bin`. Both stay unwritable: the environments there run outside the sandbox later, so a write would plant code. Every session therefore sets `UV_TOOL_DIR={tmp}/uv/tools` and `UV_TOOL_BIN_DIR={tmp}/uv/bin`, created before the agent starts, overriding any inherited values. Inside a session, `uvx` builds tools into these dirs (downloads come from the writable uv cache) rather than reusing tools the developer installed, and anything `uv tool install` creates is discarded with `{tmp}`.
- **zsh's heredoc files.** zsh writes each heredoc to a temp file named from `TMPPREFIX` (default `/tmp/zsh`) and ignores `TMPDIR`, so in a session every heredoc failed with `can't create temp file for here document`. Every session sets `TMPPREFIX={tmp}/zsh`, overriding inherited values: zsh's temp files land in the session's temp dir, and `/tmp` stays unwritable.
- **Per-session caches.** Package managers write a cache in the home dir, which stays unwritable unless a toolchain preset or the user grants it: an agent that could write `~/.npm` or `~/.cache/uv` could plant a package that the developer's own unsandboxed tools later install. So without a grant, `uv sync` or `npm install` used to fail on the cache. Every session now points each cache it doesn't grant at a session-private dir under `{tmp}/cache`, created before the agent starts and discarded with `{tmp}`. Installs then work everywhere, just without reuse between sessions. A cache is **granted** when a `filesystem.write` grant of the resolved policy covers its real location:

  | Tool | Variable | Real location | Session location |
  |---|---|---|---|
  | uv | `UV_CACHE_DIR` | `{cache_home}/uv` | `{tmp}/cache/uv` |
  | pip | `PIP_CACHE_DIR` | `{cache_home}/pip` on Linux, `~/Library/Caches/pip` on macOS | `{tmp}/cache/pip` |
  | npm | `npm_config_cache` | `~/.npm` | `{tmp}/cache/npm` |
  | Yarn 2+ | `YARN_GLOBAL_FOLDER` | `~/.yarn/berry` | `{tmp}/cache/yarn-berry` |
  | anything following XDG | `XDG_CACHE_HOME` | `{cache_home}` | `{tmp}/cache/xdg` |

  `XDG_CACHE_HOME` is redirected only when no write grant lies inside `{cache_home}`; otherwise a granted cache there (the `python` preset's uv cache, Go's on Linux) would be redirected away from its grant. The XDG redirect catches every other tool that follows the XDG spec, including Yarn 1 and pnpm's cache on Linux, without a variable per tool. An inherited value of a variable is overridden only when muzzle redirects it. Not covered: Yarn 1's cache on macOS (`~/Library/Caches/Yarn`) and pnpm's store, which follow neither variable; the `node` preset (written by `muzzle init` when it finds `package.json`) grants both.
- The credential catalog entries whose source variable is present (CRED-CAT-001, POL-PROV-007).
- `network.allow`: empty. `network.unknown` is left unset, which resolves to `"deny"` (POL-MERGE-010).

Two kinds of always-on content live outside this layer, with the segment that enforces them: the platform base grants are applied by the sandboxes themselves (LNX-FS-004, MAC), and the built-in gate rules are defined in code by GATE (GATE-BI-001, `[builtin]` provenance).

### Agent presets

| Preset | Filesystem | Network |
|---|---|---|
| `claude-code` | write `~/.claude` (Claude Code's whole config dir, `.claude.json` included, via `CLAUDE_CONFIG_DIR`); read `~/.claude.json`; read `~/.local/share/claude`, `~/.local/bin/claude`, the Node install trees below | `api.anthropic.com`, `statsig.anthropic.com`, `console.anthropic.com`, `claude.ai` |
| `codex` | write `~/.codex`; read the Node install trees below | `api.openai.com`, `chatgpt.com`, `auth.openai.com` |
| `cursor-agent` | write `~/.cursor`, read `~/.local/share/cursor-agent` | `api2.cursor.sh`, `api3.cursor.sh`, `repo42.cursor.sh` |

**Node install trees (`claude-code`, `codex`).** Both agents ship as npm packages, and a global install under a per-user Node manager puts the package, its bin link and the `node` interpreter beneath home, where nothing else grants read (Homebrew and `/usr/local` are platform base reads already). Without a read grant the agent can't even be executed. Both presets therefore grant read, never write, on these trees; any that don't exist are inert (POL-PATH-007):

`~/.npm-global` (npm's documented user prefix), `~/.local/lib/node_modules` (prefix `~/.local`), `~/.nvm/versions/node`, `~/.volta/tools`, `~/.fnm/node-versions`, `~/.local/share/fnm/node-versions`, `~/Library/Application Support/fnm/node-versions`, `~/.asdf/installs/nodejs`, `~/.local/share/mise/installs/node`, `~/.bun/bin`, `~/.bun/install/global`.

They are install trees, not config or state: no credentials live there. Wider grants (all of `~/.local`, all of `~/.nvm`) are refused: `~/.local` holds muzzle's own state dir and other tools' secrets under `~/.local/share`, and `~/.nvm` holds the developer's shell hooks. An agent installed anywhere else needs a `[filesystem] read` entry in the user or project config.

Agent presets never include credentials (POL-FILE-007), and never include telemetry endpoints that aren't needed to work (e.g. error-reporting hosts). An agent that fails without its telemetry host gets it added after REL verification, with a note.

**State files that may not exist yet.** A grant on a missing path is inert for the session (POL-PATH-007), so `~/.claude.json` would be unwritable on Claude Code's first run. Compiled-in presets may declare **`seed_files`** and **`seed_dirs`**. After the trust gate and before canonicalization, `run` and `init` create each declared directory if missing (mode `0700`, with missing parents under home created the same way, each with `mkdirat` relative to the previous directory handle, never following symlinks), and each declared file if missing, with the preset's declared initial content (e.g. `{}` for JSON), mode `0600`, using `O_CREAT|O_EXCL|O_NOFOLLOW` relative to a home directory handle. Only compiled-in presets can declare them (they aren't a policy-file key), and only under home or under `{cache_home}` or `{data_home}` (POL-PATH-008, so an `XDG_CACHE_HOME` outside home still gets its cache dirs), always outside protected and persistence paths. Existing files and directories are never touched.

| Preset | `seed_dirs` | `seed_files` |
|---|---|---|
| `claude-code` | `~/.claude` | `~/.claude/.claude.json` = a copy of `~/.claude.json`, or `{}` if it doesn't exist |
| `codex` | `~/.codex` | — |
| `cursor-agent` | `~/.cursor` | — |
| `rust` | `~/.cargo/registry`, `~/.cargo/git` | — |
| `node` | `~/.npm`, `~/.yarn/berry` (Yarn 2+'s global folder; Yarn creates `~/.yarn` itself otherwise, which a grant can't allow) | — |
| `python` | `{cache_home}/pip`, `{cache_home}/uv` | — |
| `go` | `~/go/pkg/mod`, `~/go/pkg/sumdb`, the Go build cache | — |

**Claude Code's config location (F1).** Claude Code saves `~/.claude.json` with a lock file and a temp file in home, then a rename. Allowing that on Linux would mean granting create and delete on all of `~`, including `~/.bashrc`. Instead, the `claude-code` preset sets `CLAUDE_CONFIG_DIR=~/.claude` in the agent's environment when the developer hasn't set it (if they have, the preset grants write on that directory instead and seeds nothing). Claude Code then keeps `.claude.json`, its lock and temp files inside `~/.claude`.

**Claude Code's temp dir and background traffic.** Claude Code keeps per-user working files in `/tmp/claude-<uid>` and ignores `TMPDIR` for them; `/tmp` isn't writable in a session, so without help it exits at start with `EPERM ... open '/tmp/claude-<uid>'` (Claude Code 2.1.347). `/tmp/claude-<uid>` is also shared with the developer's unsandboxed Claude Code sessions, so granting it would let a sandboxed agent tamper with theirs. Instead the `claude-code` preset sets `CLAUDE_CODE_TMPDIR={tmp}`, the session's private temp dir. It also sets `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, Claude Code's switch for telemetry, error reporting and update checks: the telemetry host would otherwise prompt in every interactive session, and an update can't be installed from inside the sandbox anyway. Both override inherited values.
- **Seed by copy.** On first use, `~/.claude/.claude.json` is created as a copy of `~/.claude.json` (MCP servers, project trust, onboarding state), or `{}` if that doesn't exist. The copy is read through a handle opened without following symlinks, and written with the same exclusive-create rules as other seed files.
- **State split.** After seeding, sessions inside muzzle use `~/.claude/.claude.json` and Claude Code run outside muzzle keeps using `~/.claude.json`. Changes in one (new MCP servers, trusted folders) don't appear in the other. `init` and the `claude-code` preset notes in `policy explain` say so, and say that deleting `~/.claude/.claude.json` re-seeds it from `~/.claude.json` on the next session.

### Toolchain presets

| Preset | Filesystem | Network |
|---|---|---|
| `rust` | read `~/.rustup`, `~/.cargo/bin` (rustup's proxies; still never writable); write `~/.cargo/registry`, `~/.cargo/git` | `crates.io`, `index.crates.io`, `static.crates.io`, `static.rust-lang.org` |
| `node` | read `~/.nvm`, `~/.volta`, `~/.fnm`, `~/.yarn` (Yarn's installer puts `~/.yarn/bin/yarn` there); write `~/.npm`, `{cache_home}/yarn`, `~/.yarn/berry`, `{data_home}/pnpm` | `registry.npmjs.org`, `registry.yarnpkg.com` |
| `python` | read `~/.pyenv`, `{data_home}/uv/python`, `{data_home}/uv/tools`, `{data_home}/pipx`, and pipx's macOS homes `~/Library/Application Support/pipx` and `~/.local/pipx` (the targets of pipx's and `uv tool`'s links in `~/.local/bin`; paths that don't exist are skipped); write `{cache_home}/pip`, `{cache_home}/uv` | `pypi.org`, `files.pythonhosted.org` |
| `java` | read the JDK install roots of SDKMAN (`~/.sdkman/candidates/java`), jenv (`~/.jenv`), asdf (`~/.asdf/installs/java`), mise (`{data_home}/mise/installs/java`), IntelliJ and Coursier (`~/.jdks`, `{cache_home}/coursier/arc`) and, on macOS, `~/Library/Java/JavaVirtualMachines`; plus the inherited `JAVA_HOME` (below); write `~/.m2/repository`, `~/.gradle/caches`, `~/.gradle/wrapper` | `repo.maven.apache.org`, `repo1.maven.org`, `plugins.gradle.org`, `plugins-artifacts.gradle.org`, `services.gradle.org`, `downloads.gradle.org` |
| `go` | write `~/go/pkg/mod`, `~/go/pkg/sumdb` (the checksum database cache `go get` writes beside the module cache), the Go build cache (`{cache_home}/go-build` on Linux, `~/Library/Caches/go-build` on macOS, where Go ignores `XDG_CACHE_HOME`) | `proxy.golang.org`, `sum.golang.org` |

Cache and data paths use `{cache_home}` and `{data_home}` (POL-PATH-008) wherever the tool itself follows `XDG_CACHE_HOME`/`XDG_DATA_HOME`: uv on both platforms, pip, Yarn 1, pnpm and Go on Linux. A literal `~/.cache/uv` grant would miss the real cache for any developer who sets those variables.

**`java` and `JAVA_HOME`.** JDKs live wherever the developer's version manager put them, and CI images put them in a tool cache (`~/hostedtoolcache`). When `java` is active and the inherited `JAVA_HOME` is an absolute directory that exists, isn't a protected path and isn't `~` itself, the preset also grants read on it, and `JAVA_HOME` reaches the agent unchanged. Otherwise `/usr/bin/java` on macOS says "Unable to locate a Java Runtime". `~/.m2/settings.xml` and `~/.gradle/gradle.properties` are not granted: both often hold repository passwords. Maven and Gradle run without them, and a project needing private-repository credentials binds them as muzzle credentials.

Toolchain presets never grant writes to persistence paths (`~/.cargo/bin`, `~/go/bin`), so `cargo install`/`go install` still fail inside a session by design (POL).

### The `registries` preset

| Preset | Filesystem | Network |
|---|---|---|
| `registries` | none | `registry.npmjs.org`, `registry.yarnpkg.com`, `pypi.org`, `files.pythonhosted.org`, `crates.io`, `index.crates.io`, `static.crates.io`, `proxy.golang.org`, `sum.golang.org` |

An agent asked to build anything downloads packages, and three registry prompts in the first minute of a session teach people to press "always" without reading. `registries` lets those downloads through with no prompt. It goes with the agent preset, not the toolchains: a hint naming an agent preset applies `registries` after it (POL-PROV-005), `init` writes it right after the agent preset, and the first `muzzle.toml` the "always allow" answer creates lists it too (POL-PERSIST-006), so writing that file never changes what the session allowed.

It is network only. The cache write grants stay in the toolchain presets, because a writable cache in home is a poisoning surface for the developer's own later builds, and a project opts into that for the toolchains it actually uses. Publishing is not opened by it: uploads to these registries stay gated (`package-publish`), and tokens muzzle didn't issue are refused there (CRED-CHK-002).

**Turning it off.** It's an ordinary entry in `extends`. A team that reviews every dependency deletes `"registries"` from `muzzle.toml` and lists its own mirror in `network.allow`; every other registry then asks (or is refused unattended), as any unknown host does. Policy has no way to subtract a preset's hosts, which is why the registries live in their own preset rather than inside the agent presets.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|----------|--------|------------------------|-----------|
| Pre-spawn failure exit code | 125 | 1; distinct codes per failure class | 125 is the `env`/`docker run` convention for "the wrapper failed", and the agent's own codes stay unambiguous for 1–124. The class is in stderr and `session.abort`. |
| Post-spawn muzzle failures | Keep the agent's exit code; report in summary and index | Override with a failure code | Replacing an agent's exit code breaks scripts and `make` for a condition the developer can check with `verify`. |
| Notices after spawn (interactive) | Deferred to the session-end summary | Print immediately | Writing to stderr under a full-screen agent corrupts its display. |
| `--preset` with an existing `muzzle.toml` | Error | Merge as extra `extends` | A flag must not widen a reviewed policy. |
| Nested `run` | Exec the command directly, after proving the process is sandboxed | Refuse with 125 | Orchestrator scripts that always wrap workers keep working; the outer sandbox already applies, and the proof keeps a stray variable from unsandboxing anything. |
| `secret set` for catalog names | Also writes the user-layer binding | Leave config to the user | One command takes a token from the shell to the Keychain. |
| Missing agent state files | Preset `seed_files` created before resolution | Grant the home dir; document "run once outside" | Narrow, compiled-in only, and keeps POL-PATH-007's rule intact. |
| Environment variables | None configure muzzle's security | `MUZZLE_UNSAFE`, `MUZZLE_PRESET` | Agent-influenced inputs must not change protection. |

## Open Questions & Future Decisions

### Resolved
1. ✅ C1 exit 125; C2 deferred notices; C3 settings tables; C4 `secret set` binding; C5 seed files; C9 nested refusal. All decided 2026-12-10.

### Cascades applied (C2, C3, C9)
- POL: user-layer `[session]` and `[audit]` tables; `[ipc] posix_shm` (trusted layers).
- AUD: retention and `internal_domains` read from `[audit]`. PROC: grace period from `[session] shutdown_grace`; `MUZZLE_SESSION` from the CLI in PROC-SPAWN-009.
- LNX/MAC: `[ipc] posix_shm` grants `/dev/shm` (Linux) and `ipc-posix-shm*` (macOS).
- CRED-WARN, EGR-GIT-002/003, EGR-TRUST-003 and GATE-GRD-008 emit notices to the CLI instead of printing.

### Gated checks: results (2026-12-10, macOS 15 (Darwin 24.6, arm64), against a local TLS fixture signed by a test CA)
- **`~/.claude.json` is replaced by rename, with a lock file (Claude Code 2.1.341).** Each save creates `~/.claude.json.lock` and `~/.claude.json.tmp.<pid>.<hex>` in home, then renames over the file (its inode changes). When only in-place writes are allowed, Claude Code still works but never saves state, so every session is a first run. A grant on the file alone is not enough. Linux can't grant creation of those siblings without granting create and delete on all of `~`. **Pending decision F1.**
- **`{}` is accepted** as an initial `~/.claude.json`; Claude Code fills it in.
- **`CLAUDE_CONFIG_DIR`** moves everything, `.claude.json` included, into that directory; nothing is written directly in home.
- **Hosts seen** in a `-p` session through a logging proxy: claude-code — `api.anthropic.com` only; codex 0.175.0 — `api.openai.com`, `chatgpt.com`, plus `github.com` and `api.github.com` (not needed to work; left out of the preset, prompted as usual).
- **Files:** codex wrote only under `~/.codex` (SQLite with `-wal`/`-shm`, covered by the directory grant).
- **Still open:** cursor-agent (not installed here); interactive-mode hosts for claude-code (`statsig.anthropic.com`, `console.anthropic.com`, `claude.ai` stay until measured).

### Deferred
1. `muzzle run --profile <name>` (named user-defined session profiles).
2. A TUI for `sessions`/`replay`.
3. Windows (v0.2+).

## References

- HLD: Goals 1, 5, 7; Components; Launch requirements
- POL: providers, preset hint, review, persist procedure, `policy explain`
- PROC: spawn, exit status, terminal restore, `MUZZLE_SESSION` assembly
- EGR: trust commands; GATE: overlay, guard review; CRED: catalog, `secret`, warnings
- AUD: `session.abort`, ids, replay/verify/export
- LNX/MAC: detection and unsafe mode report
- REL: compatibility matrix, code signing (Keychain ACL), benchmark
