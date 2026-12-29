# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-29

### Added

- `muzzle dash`: one terminal that watches every live session, answers their prompts, and starts,
  stops, renames and attaches to them. `muzzle run --detach` starts a session in the background
  and `muzzle attach <name>` (or Enter in the dash) attaches to it, with its scrollback.
  Sessions are grouped into Needs attention, Working, Idle and Ended, and the dash says why a
  session needs attention and what clears it. Space opens a session's details: its directory,
  its description, and its recent denials grouped by host.
- Toolchains need no preset: muzzle opens, read-only, the install roots behind your `PATH` (with
  credential files carved out) and gives Go, Maven, Gradle, Cargo, pnpm, Bun and Deno caches a
  per-session location. `muzzle doctor` lists what was opened.
- Linked git worktrees: one agent per worktree can commit, push and open pull requests.
- The `registries` preset also allows the read-only toolchain download hosts: `vuln.go.dev`,
  `dl.google.com` and GitHub release assets.
- Docker: a session gets a staged `DOCKER_CONFIG` with your settings and contexts but no
  credentials, so the CLI and its plugins work without reading `config.json`.

### Changed

- A push that changes CI definitions (`.github/workflows`, and paths in `[gating] ci_paths`)
  asks first; unattended, it's denied with a clear reason. A new branch whose protected base
  isn't fetched is refused with a `git fetch` hint.
- Your own pushes and merges of the session's own pull requests don't ask; gists are refused.
- Denials sent to an agent are JSON when it asks for JSON (GitHub API clients always get JSON),
  and timeouts say how long muzzle waited.

### Fixed

- Plain JVM clients reach the proxy, and the JVM uses the session's temp dir on Linux too;
  packaged Linux JDKs can read `/etc/java`.
- Parallel sessions starting together share one CA instead of racing to create it.
- A session never runs unguarded: muzzle raises the open-file limit at start and refuses to start
  when the git guard can't.
- macOS: fewer false denials. The per-user temp folder works for new files (what was there
  before the session stays sealed), and `sysctl` interface queries, `setpriority` on the
  agent's own processes and `/Library/Ruby` are allowed.
- pnpm keeps its store per session without npm's config warning.

### Security

- `~/.docker/contexts/tls` and `~/.docker/.token_seed` are sealed, even when `~/.docker/bin` is
  on your `PATH`.

## [0.1.6] - 2026-12-20

### Added

- `java` preset: JDKs installed by SDKMAN, jenv, asdf, mise, IntelliJ (`~/.jdks`) or in
  `~/Library/Java/JavaVirtualMachines` start in a session, and so does the one your `JAVA_HOME`
  names. Maven and Gradle reuse your caches and reach Maven Central and the Gradle hosts.
  `~/.m2/settings.xml` and `~/.gradle/gradle.properties` stay sealed, since they often hold
  repository passwords. `muzzle init` adds the preset for `pom.xml` and Gradle builds.

### Changed

- What the agent reads when muzzle refuses something says what was blocked and why in plain
  words, e.g. `blocked: push to main, nobody at the terminal to approve`, instead of an internal
  code. The codes stay in the audit log and `muzzle replay`.
- If the stored GitHub token can't be read, public GitHub reads (clone, fetch, API reads,
  GraphQL queries) still work, without a token. Writes are still refused.

### Fixed

- macOS: with `SSL_CERT_FILE` or `SSL_CERT_DIR` set (common behind a corporate proxy), sessions
  lost the public root certificates, so pip and other tools failed TLS to every public host.
- macOS: a Keychain item stored by another program, such as airlock before the rename, made
  macOS ask for your password in the middle of a session, and an answer after 30 s left the
  session without that credential. Session start and `muzzle doctor` now name the item and the
  fix (`muzzle secret set <name>`), and an interactive session asks for the password before the
  agent starts.

## [0.1.5] - 2026-12-19

### Changed

- Rewriting or deleting `main` or another protected branch is refused at once, without asking
  (built-in rule `git-push-protected-rewrite`). A plain push to `main` and a force push to another
  branch still ask. To be asked instead, set the rule's action to `prompt` in your user config.

### Fixed

- macOS: the agent can use `/tmp`. Agents write logs and scripts to `/tmp` regardless of
  `TMPDIR`, and a sealed `/tmp` stopped dev servers from starting. The agent may now create, read
  and write new files and folders there. Everything already in `/tmp` when the session starts
  stays unreadable and unchangeable, and symlinks, hard links and fifos can't be made. A file a
  program of yours creates in `/tmp` during the session is readable by the agent.
- Linux: each session gets a private `/tmp`, so agents that write to `/tmp` work, and nothing of
  your own `/tmp` is visible to them. It uses an unprivileged user namespace where the system
  allows one. Ubuntu 23.10 and later allow it only with an AppArmor profile: the `.deb` installs
  one, and `muzzle doctor` prints the commands for other installs. Without it `/tmp` stays
  sealed as before. Files the agent leaves in `/tmp` are deleted when the session ends.

## [0.1.4] - 2026-12-19

### Fixed

- macOS: a dev server's proxy reaches the agent's own backend. Vite's dev proxy, Go's `net/http`
  and other clients that ignore `HTTP_PROXY` connect to loopback directly, and the sandbox refused
  every such connect (`connect EPERM 127.0.0.1:8000`). Direct loopback connects are now allowed,
  except to the ports in use on the machine when the session starts and the sensitive service
  ports (databases, caches, Docker and others). A service you start during the session on another
  port is reachable by the agent; Linux still checks every connect.

## [0.1.3] - 2026-12-19

### Fixed

- zsh heredocs work in a session. zsh writes them to `/tmp`, which the agent can't write, and
  ignores `TMPDIR`; muzzle now sets `TMPPREFIX` to the session's temp dir.
- Package installs no longer fail on the cache when no toolchain preset is applied (`uv` failed
  with `Could not create temporary file … ~/.cache/uv`). Each cache your policy doesn't grant
  now lives in the session's temp dir: `UV_CACHE_DIR`, `PIP_CACHE_DIR`, `npm_config_cache`,
  `YARN_GLOBAL_FOLDER`, and `XDG_CACHE_HOME` for every other tool that follows it. Your real
  caches stay unwritable, so an agent can't plant a package your own tools later install;
  the `python` and `node` presets (written by `muzzle init`) keep using the real caches.
- The upgrade notes for 0.1.2 now say `brew uninstall airlock`: Homebrew moves the old
  `airlock-sh/tap` to `muzzle-sh/tap`, so the old tap name no longer works.

## [0.1.2] - 2026-12-19

airlock is now **muzzle**. Same tool, new name: the binary is `muzzle`, the project file is
`muzzle.toml`, and everything lives at `github.com/muzzle-sh/muzzle`.

### Upgrading from airlock 0.1.x

1. Install muzzle: `brew install muzzle-sh/tap/muzzle` (always the full name: Homebrew also has an
   unrelated `muzzle` app).
2. Rename each project's `airlock.toml` to `muzzle.toml`, then run `muzzle policy trust` once in
   that project. muzzle refuses to run while only `airlock.toml` is there, so a project never runs
   without its rules.
3. If you had a user config, move `~/.config/airlock/config.toml` to `~/.config/muzzle/config.toml`
   (muzzle refuses to run until you do).
4. Store each key again with `muzzle secret set <name>` (`github`, `anthropic`, …), and the
   Claude sign-in with `muzzle setup`. This rebinds your config to the muzzle copy. A config that
   still says `source = "os-store:airlock/<name>"` keeps working, but on macOS it asks for your
   password every session, because airlock's Keychain items only trust the airlock binary.
5. macOS: run `muzzle trust install` if you use `gh` or `go`, then remove the old certificate with
   `airlock trust uninstall` before uninstalling airlock with `brew uninstall airlock` (Homebrew
   moves the old `airlock-sh/tap` to `muzzle-sh/tap` on its next update, so the old tap name no
   longer works).

muzzle seals the old `~/.config/airlock`, `~/.local/state/airlock` and `~/.cache/airlock` from
agents, so the old CA key and audit logs stay out of reach until you delete them.

### Added

- The `registries` preset: package downloads from npm, yarn, PyPI, crates.io and the Go proxy,
  network only. It applies with the agent preset, so installs don't prompt; `muzzle init` writes
  it into `extends`, and deleting it there makes every registry ask again. Publishing stays gated.
- A push to a repository that isn't one of the project's git remotes asks first, and is denied
  when unattended: an agent can no longer copy the code to another repo the token can write.
  Remotes are read when the session starts; approving for the session covers that repo.
  `[gating] push_repos` lists more repos that may be pushed to without asking.
- REST writes (`POST`, `PATCH`, `PUT`) on `api.github.com/repos/{owner}/{repo}` of a repository
  that isn't one of the project's ask first (`github-rest-foreign-write`), so an issue or comment
  on someone else's repo can't carry data out.

### Fixed

- On Ubuntu and other systems that give each user a private group and a `0002` umask, muzzle
  starts with a config folder or file you created yourself; it was refused as group-writable.
  A group anyone else belongs to is still refused, and the error now gives the `chmod` that fixes it.
- On macOS, python.org's Python (`/usr/local/bin/python3`) runs in a session; it was refused
  with "Operation not permitted". The fix grants `/Library/Frameworks` read and run.
- The agent can reach the dev servers it starts (`uvicorn`, `vite`, `npm run dev`) at `localhost`
  without listing their ports. muzzle checks at connect time that the listener belongs to the
  session, so services already running on your machine stay out of reach. On macOS this works for
  clients that honor `HTTP_PROXY`; Go's `net/http` still needs `network.loopback_ports`.
- The session summary lists loopback refusals with the `network.loopback_ports` fix, instead of
  suggesting `network.allow`.

### Changed

- Hosts no preset, credential or `network.allow` lists are refused at once, with a short notice
  at your terminal, instead of prompting: the agent keeps working and you aren't interrupted. The
  session summary lists them. Set `network.unknown = "prompt"` in your user config to be asked
  again; a project file can't set it.
- Routine GitHub work on the project's own repositories no longer asks: `gh pr create`, editing
  pull requests, reviews, comments, issues, labels, assignees and reactions. muzzle looks up which
  repository each object in a GraphQL mutation belongs to, through its own proxy with the
  session's token. Merges, closes, other repositories and anything it can't place still ask.
- `muzzle init` ends by saying to commit `muzzle.toml` (it holds no secrets) and where personal
  changes go.
- The startup line lists every applied preset (`presets claude-code, registries`), not just the
  first.

### Known limitations

- On macOS, Go programs using `net/http` never send loopback requests through the proxy, so the
  dev-server change doesn't reach them: list the port in `network.loopback_ports`. A refusal there
  is silent.
- Node's `fetch` reports a refused loopback port as a generic error instead of muzzle's message.

## [0.1.1] - 2026-12-17

### Fixed

- Pre-spawn setup is back under its 1.5 ms bar on macOS (about 1.6 ms in 0.1.0): the per-session
  `gh` and `uv` dirs are made off the critical path, and a session slot's temp dir is emptied
  when the session ends instead of at the next start.
- `airlock version` reports `signed release: yes` for release builds.
- The release workflow opens the Homebrew tap pull request itself.

### Changed

- `make bench` records the airlock version, commit, hardware model, chip and OS in its result,
  never the host name.

## [0.1.0] - 2026-12-17

### Added

- `airlock run`: kernel-enforced sandbox (Landlock + seccomp on Linux, Seatbelt on macOS), egress
  proxy with per-host allow lists, out-of-process credential injection, break-glass prompts for
  gated actions, git hook and config guard, tamper-evident session audit.
- `airlock init`, `secret`, `trust`, `policy`, `sessions`, `replay`, `verify`, `export`,
  `guard review`, `doctor`, `completions`, `version`.

[0.2.0]: https://github.com/muzzle-sh/muzzle/releases/tag/v0.2.0
[0.1.3]: https://github.com/muzzle-sh/muzzle/releases/tag/v0.1.3
[0.1.2]: https://github.com/muzzle-sh/muzzle/releases/tag/v0.1.2
[0.1.1]: https://github.com/muzzle-sh/muzzle/releases/tag/v0.1.1
[0.1.0]: https://github.com/muzzle-sh/muzzle/releases/tag/v0.1.0
