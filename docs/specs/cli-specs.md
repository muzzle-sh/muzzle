# CLI, Presets & Session Orchestration — EARS Specs

**LLD:** `docs/llds/cli.md` · **Prefix:** `CLI`

Terms used throughout:
- **Interactive**: defined by CLI-INT-001. Every other spec file uses this definition.
- **Pre-spawn**: from process start until the agent has been executed.
- **Notice**: a message a component hands to the CLI for display: severity, one line of text, an optional fix hint.
- **Session-end summary**: the report printed after the agent exits (CLI-SUM-001).

## Command Surface

- [x] **CLI-CMD-001**: The system shall provide the commands `run`, `init`, `sessions`, `replay`, `verify`, `export`, `trust` (`install`, `uninstall`, `refresh`, `rotate`), `secret` (`set`, `rm`, `list`, `reset-placeholders`), `guard review`, `policy` (`explain`, `trust`, `check`), `setup`, `doctor`, `dash`, `attach`, `completions` and `version`.
- [x] **CLI-CMD-002**: For `run`, the system shall treat every argument after `--`, or after the first non-option argument, as the command and its arguments, and pass them to the agent unchanged.
- [x] **CLI-CMD-003**: If a command line contains an unknown command or option, then the system shall print usage and exit 2. It shall not accept abbreviated option or command names.
- [x] **CLI-CMD-004**: The system shall accept as a session `<id>` any unique prefix of a session ULID, or `last`.
- [x] **CLI-CMD-005**: `muzzle version` shall print the version, target triple, git commit, and whether the binary is a signed release build (`signed release: yes` for every binary the release workflow builds from a version tag, on macOS and Linux).
- [x] **CLI-CMD-008**: `run` shall accept `--detach` and `--report-fd <n>`. If `--detach` is given with `--non-interactive`, or `--report-fd` without `--detach`, or *n* isn't a file descriptor open for writing, then the system shall print usage and exit 2. With `--report-fd`, the calling process shall write the session ID and a newline to *n* once the agent has spawned, then close it.
- [x] **CLI-CMD-007**: When `MUZZLE_BUILD_COMMIT` is set at build time, `muzzle version` shall report it as the git commit instead of the commit read from `.git`.
- [x] **CLI-CMD-006**: The system shall not read any environment variable to configure policy, protection, prompting or presets.

## Interactive

- [x] **CLI-INT-001**: The system shall consider a session interactive if and only if stdin is a terminal, stdout is a terminal, muzzle is in the terminal's foreground process group at start, and `--non-interactive` is not set.
- [x] **CLI-INT-003**: With `--detach`, the system shall apply CLI-INT-001 to the calling process only (DASH-DET-001); the supervisor shall count as interactive exactly while a terminal is attached (DASH-ATT-001).
- [x] **CLI-INT-002**: When `run` starts a non-interactive session, the startup line shall state that unknown hosts and gated actions will be denied.

## Session Start-up

- [x] **CLI-RUN-001**: The system shall perform session start-up in this order: argument parsing; nested-session check; signal blocking (PROC-SPAWN-001); inherited-environment snapshot; platform detection; location resolution and integrity checks (POL); audit sink opening with records held in memory; preset hint; policy layer loading and trust gate; seed files and dirs; completion of policy resolution; credential stripping and own-environment scrub (CRED); then audit writer start, sandbox preparation, proxy start, guard set-up, startup line, and agent spawn.
- [x] **CLI-RUN-002**: The system shall not start any thread before the credential own-environment scrub (CRED-ENV-007) has completed.
- [x] **CLI-RUN-003**: The system shall run the background trust rebuild, the git-config conflict scan and the ancestor-environment scan only after the agent has been executed.
- [x] **CLI-RUN-004**: If start-up fails before the agent is executed, including when the developer cancels a review with Ctrl-C, then the system shall print a one-line reason naming the fix, record `session.abort` (AUD-EVT-005), and exit 125.
- [x] **CLI-RUN-005**: Before any variable is stripped or zeroed, the system shall copy the inherited environment once into supervisor memory, and components shall read inherited values (EGR-UP-001, EGR-TRUST-003, EGR-ENV-005, CRED-SRC-001) only from that copy.
- [x] **CLI-RUN-006**: The system shall write `session.start` when the audit writer starts, containing the detected kernel features and, when resolution succeeded, `policy_hash`. If start-up aborts earlier, it shall write `session.start` with the fields known at that point, followed by `session.abort`.
- [x] **CLI-RUN-007**: While waiting for developer input before the agent is spawned, the system shall wait on terminal input and on the blocked signals together, and shall treat a Ctrl-C byte, `SIGINT`, `SIGTERM` or `SIGHUP` as cancellation with reason `user_cancelled`.
- [x] **CLI-RUN-008**: If the OS random source fails while generating the session sigil or the install nonce, then the system shall abort session start before spawning the agent with an error naming the failure, and shall not fall back to a fixed or partial value.
- [x] **CLI-RUN-009**: On macOS, while a session that is not nested (CLI-NEST) runs, from the agent's spawn until the session ends, the system shall hold a `PreventUserIdleSystemSleep` power assertion named `muzzle session <session id>`.

## Preset Hint

- [x] **CLI-HINT-001**: Where the project has no `muzzle.toml`, the system shall supply a preset hint (POL-PROV-005): `claude-code` when the command's basename is `claude`, `codex` for `codex`, `cursor-agent` for `cursor-agent`, and the matching preset when the command is `npx`, `pnpm dlx` or `bunx` followed by `@anthropic-ai/claude-code` or `@openai/codex`.
- [x] **CLI-HINT-002**: Where `--preset <name>` is given and the project has no `muzzle.toml`, the system shall use it as the preset hint instead of detection.
- [x] **CLI-HINT-003**: If `--preset` is given while the project has an `muzzle.toml`, then the system shall exit 125 with an error naming the file's `extends` key.
- [x] **CLI-HINT-004**: Where the project has no `muzzle.toml` and no preset hint applies, the startup line shall suggest `muzzle init`.

## Nested Sessions

- [x] **CLI-NEST-001**: The system shall set `MUZZLE_SESSION` to the session id in the agent's environment (PROC-SPAWN-009).
- [x] **CLI-NEST-002**: If `muzzle run` starts with `MUZZLE_SESSION` present in its environment and the process is proven to be inside a muzzle sandbox (CLI-NEST-003), then the system shall print `muzzle: already inside session <id>; running under its sandbox and policy, this run's own policy and flags are ignored` to stderr, even with `--quiet`, and shall exec the command directly without resolving policy, reading the project's `muzzle.toml` or applying any flag. An exec failure shall exit 127 when the command is not found and 126 otherwise.
- [x] **CLI-NEST-003**: The system shall treat the process as inside a muzzle sandbox only when opening muzzle's state dir fails with a permission error and, on macOS, `sandbox_check` reports the process sandboxed, or, on Linux, `/proc/self/status` shows `NoNewPrivs: 1` and a seccomp mode of 2. If `MUZZLE_SESSION` is present and the proof fails, then the system shall exit 125 with `MUZZLE_SESSION is set, but this process is not inside a muzzle sandbox; unset it to start a new session`.
- [x] **CLI-NEST-005**: If `muzzle run --detach` starts inside a muzzle sandbox (CLI-NEST-003), then the system shall print a one-line reason naming nested sessions and exit 125, instead of passing through (CLI-NEST-002).
- [x] **CLI-NEST-004**: The system shall grant the session read and execute on the canonical path of the running muzzle binary.
- [x] **CLI-SETUP-001**: When an interactive `run`'s agent command is detected as Claude Code (CLI-HINT), the OS secret store is available, and no `anthropic`, `anthropic-auth` or `claude-oauth` credential would be usable (active, and when it comes from the OS secret store, readable by this build per the CLI-DOC-004 probe), the system shall ask `Claude Code isn't signed in for muzzle yet. Sign in now? [Y/n]`, or, when one is stored but this build can't read it, `Claude Code's sign-in for muzzle can't be read by this muzzle build (reinstalled?). Sign in again now? [Y/n]`, before session start-up, run the Claude sign-in (CLI-SETUP-002) unless the answer is no, and then continue the run. A no shall be recorded as `setup-declined-claude` in the state dir, and the question shall not be asked again.
- [x] **CLI-SETUP-002**: The Claude sign-in shall run `claude setup-token` outside any sandbox on a pty 1000 columns wide relayed to the developer's terminal, take the single distinct `sk-ant-oat01-` token from its output with escape sequences removed, ask the developer to paste the token with echo off when there isn't exactly one, and store it as `secret set claude-oauth` does (CLI-SEC-001 to CLI-SEC-004, CLI-SEC-009).
- [x] **CLI-SETUP-003**: When an interactive `run` starts on macOS with `gh` or `go` on `PATH`, muzzle's CA not installed in the login keychain, and no recorded decline, the system shall ask `Install muzzle's certificate so gh and go work through muzzle? macOS will ask for your password. [Y/n]` before session start-up, run `trust install` (EGR-CMD-001) unless the answer is no, and record a no as `setup-declined-ca` in the state dir.
- [x] **CLI-SETUP-004**: When a non-interactive `run`'s agent command is detected as Claude Code, the OS secret store is available, no Anthropic credential would be usable (CLI-SETUP-001) and no decline is recorded, the system shall print `muzzle: Claude Code isn't signed in for muzzle: run muzzle setup once at a terminal` before the startup line and continue.
- [x] **CLI-SETUP-005**: `muzzle setup` shall offer each first-run step still needed (CLI-SETUP-002 when `claude` is on `PATH`, no Anthropic credential would be usable (CLI-SETUP-001) and the OS secret store is available, and otherwise say why it can't and that Claude signs in with its own `/login`; certificate trust on macOS when the CA isn't installed), say which are already done, and exit 0; when non-interactive it shall exit 1 naming the terminal.

## Terminal Output

- [x] **CLI-OUT-001**: Before spawning the agent, the system shall print the startup line to stderr: session id, session sigil, every applied preset in order (so `registries` is visible whenever it applies), number of allowed hosts, active credentials with their hosts, and the replay command.
- [x] **CLI-OUT-002**: When a component emits a notice after the agent is spawned, the system shall print it to stderr immediately if the session is non-interactive, and hold it for the session-end summary if the session is interactive.
- [x] **CLI-OUT-003**: While an interactive session's agent is running, the system shall write nothing to the developer's terminal except GATE overlays.
- [x] **CLI-OUT-004**: With `--quiet`, the system shall shorten the startup line to `muzzle [<sigil>]`, and omit the session-end summary when the session had no denials, prompts, guard actions or notices.
- [x] **CLI-OUT-005**: Where `--unsafe-no-kernel-sandbox` is in effect, the system shall print, before the startup line, a framed banner naming each lost protection (LNX-UNSAFE-002), and repeat it in the session-end summary. `--quiet` shall not suppress it.
- [x] **CLI-OUT-006**: The system shall use colour only when stderr is a terminal and `NO_COLOR` is unset.

## Session-End Summary

- [x] **CLI-SUM-001**: After the terminal is restored (PROC-STOP-011), the system shall print a summary to stderr with: session id; duration; the agent's exit status; counts of allowed and denied requests, prompts by outcome, and credential injections; up to 5 most-denied hosts with the `network.allow` fix, counting only requests refused for their host; up to 5 refused loopback destinations (EGR-REQ-010), listed separately with the `network.loopback_ports` fix; up to 5 denied gated actions, listed separately as method, host, path and rule ids; foreign-credential hints (CRED-CHK-005); guard items with the `muzzle guard review` command; held notices; the seal status; and the replay command.

## Exit Codes

- [x] **CLI-EXIT-001**: When the agent ran, `run` shall exit as specified by PROC's exit-status rules.
- [x] **CLI-EXIT-002**: If an audit failure or seal failure occurs after the agent was spawned, then the system shall keep the agent's exit outcome, report the failure in the session-end summary, and record it in the session's index status.
- [x] **CLI-EXIT-004**: With `--detach`, `run` shall exit as DASH-DET-002 specifies, instead of CLI-EXIT-001.
- [x] **CLI-EXIT-003**: Commands other than `run` and `verify` shall exit 0 on success, 1 on failure, and 2 on usage errors. `verify` shall use AUD's exit codes.

## `init`

- [x] **CLI-INIT-001**: If `muzzle.toml` exists at the project root and `--force` is not given, then `init` shall exit 1 naming `muzzle policy explain`.
- [x] **CLI-INIT-002**: If `--force` is given and the existing `muzzle.toml` doesn't match its trust entry, then `init` shall exit 1 naming `muzzle policy trust`.
- [x] **CLI-INIT-003**: `init` shall select the agent preset from `--preset`, else from `claude`, `codex` and `cursor-agent` found on `PATH`. If more than one is found, it shall ask (interactive) or exit 1 requiring `--preset` (non-interactive).
- [x] **CLI-INIT-004**: `init` shall add `registries` to `extends` right after the agent preset, then toolchain presets for marker files in the project root: `rust` for `Cargo.toml`; `node` for `package.json`; `python` for `pyproject.toml`, `requirements*.txt` or `uv.lock`; `go` for `go.mod`; `java` for `pom.xml`, `build.gradle`, `build.gradle.kts`, `settings.gradle` or `settings.gradle.kts`.
- [x] **CLI-INIT-005**: `init` shall print the proposed file and its effective grants, leaving out read grants of paths missing on this machine and saying how many were left out, before asking `Write muzzle.toml? [y/N]` once, and write it only after confirmation, or with `--yes`. Non-interactive without `--yes`, it shall print the proposal and exit 1.
- [x] **CLI-INIT-006**: `init` shall write `muzzle.toml` through POL's persist procedure (POL-PERSIST-001 to POL-PERSIST-005).
- [x] **CLI-INIT-007**: `init` shall not perform network I/O.
- [x] **CLI-INIT-008**: `init` shall list the catalog credentials that would be active, by name and host.
- [x] **CLI-INIT-009**: Where the selected preset is `claude-code` and no `anthropic`, `anthropic-auth` or `claude-oauth` credential would be active, `init` shall say in one line that the first `muzzle run -- claude` will offer to sign Claude in, or `muzzle setup` does it now.
- [x] **CLI-INIT-010**: After writing `muzzle.toml`, `init` shall say in one line to commit it, that it holds no secrets, and that personal changes go in the user config file, naming its path.
- [x] **CLI-INIT-010**: Where `ANTHROPIC_API_KEY` is set, `init` shall state that it takes precedence and blocks subscription authentication (CRED-CHK-004).
- [x] **CLI-INIT-011**: On macOS, for each active `env:` credential, `init` shall offer to move it with `muzzle secret set <name>` and print the shell-profile line to remove.
- [x] **CLI-INIT-012**: `init` shall print the CRED-WARN-003 warning when the selected preset grants read access to an existing agent credential file.
- [x] **CLI-INIT-013**: On macOS, when `gh` or `go` is on `PATH`, `init` shall say in one line that they need muzzle's certificate, which the first run offers to install, or `muzzle trust install` installs now.
- [x] **CLI-INIT-014**: When `init` adds the `python` preset, it shall state that `multiprocessing` needs POSIX shared memory, which is off by default, and that `[ipc] posix_shm = true` in the user config enables it.

## `secret`

- [x] **CLI-SEC-001**: `secret set <name>` shall read the value from the terminal with echo disabled, or from stdin with `--stdin`, validate it (CRED-SRC-007), and store it as `os-store:muzzle/<name>`.
- [x] **CLI-SEC-009**: If the value read by `secret set <name>` is empty or only whitespace once a trailing newline is removed, then the system shall exit 1 with `muzzle: the value for <name> is empty; nothing was stored` and store nothing.
- [x] **CLI-SEC-002**: On macOS, `secret set` shall store a generic-password item with service `muzzle` and account `<name>` in the login keychain, with an access list that trusts the muzzle binary's code-signing designated requirement.
- [x] **CLI-SEC-003**: On Linux, `secret set` shall store a Secret Service item with attributes `service=muzzle` and `account=<name>`. If no Secret Service provider is available, then it shall exit 1 naming the missing service.
- [x] **CLI-SEC-004**: When `<name>` is a catalog credential, `secret set` shall write or update a user-layer `[[credentials]]` entry with the catalog entry's fields and `source = "os-store:muzzle/<name>"`. It shall edit the user config preserving formatting, through an exclusively created temp file renamed into place.
- [x] **CLI-SEC-005**: If `<name>` is not a catalog credential and the user layer has no entry with source `os-store:muzzle/<name>`, then `secret set` shall print a `[[credentials]]` template and exit 1 without storing the value.
- [x] **CLI-SEC-006**: `secret rm <name>` shall delete the stored item and leave the user-layer entry in place.
- [x] **CLI-SEC-007**: `secret list` shall print credential names and sources, and never values.
- [x] **CLI-SEC-008**: `secret reset-placeholders` shall run CRED-PH-003 and warn that tools that remembered a key will ask again.

## `policy`, `sessions`, `guard`, `doctor`

- [x] **CLI-POL-001**: `policy explain --all` shall print the resolved policy with each rule's provenance, implicit credential allows, built-in rules, protected and persistence paths, and the platform's effective coverage, as text or with `--json` as JSON.
- [x] **CLI-POL-005**: `policy explain` without `--all` or `--json` shall print a summary of at most 12 lines: the project file's state and presets, the paths the agent can write, the hosts it can reach (at most five named, then a count), the credentials and their hosts with a note that the agent sees placeholders, the sealed paths (at most six named, then a count), the actions needing approval in plain words, the unknown-host handling, and a final line naming `muzzle policy explain --all`.
- [x] **CLI-POL-002**: `policy explain` shall not apply an untrusted or changed project file. It shall show it as pending review, with its effective grants.
- [x] **CLI-POL-003**: `policy trust` shall run POL's review flow without starting a session, and exit 1 when non-interactive.
- [x] **CLI-POL-004**: `policy check` shall parse and validate every layer without trusting or applying any, and exit 0 if valid or 1 with POL's `file:line:col` errors.
- [x] **CLI-SES-001**: `sessions` shall list sessions from the audit index with id, start time, project, scrubbed command, exit status and index status.
- [x] **CLI-SES-002**: `export -o <file>` shall create the output file exclusively, failing if it exists. Without `-o`, `export` shall write to stdout.
- [x] **CLI-GRD-001**: `guard review` shall run only in an interactive terminal. Without `<id>`, it shall select the newest session with unresolved guard items.
- [x] **CLI-GRD-002**: If the session's project directory no longer has the device and inode recorded for the session, then `guard review` shall refuse and exit 1.
- [x] **CLI-GRD-003**: `guard review` shall apply GATE's review choices and safe file operations (GATE-GRD-005, GATE-GRD-014).
- [x] **CLI-DOC-001**: `doctor` shall report, without modifying anything: the platform and detected kernel features (LNX-DET-001) or macOS version and slot availability; the config, state and cache dirs and their integrity results; trust-file age and Keychain installation status; git version; detected agents and the preset `run` would use; and the credentials that would be active, by name and source.
- [x] **CLI-DOC-002**: `doctor` shall exit 0 if a session could start in the current directory, and 1 otherwise.
- [x] **CLI-DOC-003**: `doctor` shall print the preset line as `presets: <names or none> (from muzzle.toml extends)` when the project has an `muzzle.toml`. Otherwise it shall print `presets: chosen from the agent command at muzzle run (claude → claude-code, codex → codex, cursor-agent → cursor-agent)`, or, when the user config's `extends` names presets, `presets: <names>, plus one chosen from the agent command at muzzle run (…)` with the same mapping.
- [x] **CLI-DOC-004**: For each active credential whose source is `os-store:`, `doctor` shall check without any OS dialog whether this muzzle build can read the item, and shall print `stored, but this muzzle build can't read it: run muzzle secret set <name>` when it can't, or `not stored: run muzzle secret set <name>` when it is missing. For an item under another service (such as `airlock`) that this build can't read, it shall print `stored by another program, so macOS asks for your password each session: run muzzle secret set <name>`.
- [x] **CLI-DOC-005**: When the only reason a session can't start is that the current directory isn't inside a project (POL-ROOT-003), `doctor` shall end with `muzzle is set up. cd into a project folder to start a session there.` instead of asking to fix items.
- [x] **CLI-DOC-006**: When a session can start but a bound OS-store secret is missing or unreadable by this build (CLI-DOC-004), `doctor` shall end with `A session can start here, but muzzle can't supply: <names>. Run muzzle secret set <name> for each.` instead of `A session can start here.`
- [x] **CLI-DOC-008**: `doctor` shall list every toolchain root `run` would open from `PATH` (CLI-TC-001) with the `PATH` entry that caused it, every carve-out (CLI-TC-004), and every `PATH` entry or root it would refuse or skip with the reason, computed by a fresh scan that writes nothing.
- [x] **CLI-DOC-007**: On Linux, `doctor` shall probe afresh for a private `/tmp` (LNX-TMP-001), without writing the cache, and print `private /tmp: available`, or `private /tmp: unavailable` with the reason; where the reason is Ubuntu's AppArmor restriction, it shall print the profile for the running executable's path and the commands that install and load it.

## Built-in Base Layer and Presets

- [x] **CLI-BASE-001**: The built-in base layer shall grant `filesystem.write` to `{project}` and `{tmp}`, `filesystem.read` to `~/.gitconfig`, `~/.config/git/config`, `~/.config/git/ignore`, `~/.config/git/attributes` and `~/.local/bin`, allow no network hosts, and leave `network.unknown` unset.
- [x] **CLI-BASE-002**: The system shall set `GH_CONFIG_DIR` in the agent's environment to `{tmp}/gh`, a directory it creates before the agent starts, containing a copy of `config.yml` from the inherited `GH_CONFIG_DIR` or else `~/.config/gh` when that file exists as a regular file of at most 1 MiB, read without following symlinks, and never a copy of `hosts.yml`.
- [x] **CLI-BASE-003**: The system shall set `UV_TOOL_DIR` to `{tmp}/uv/tools` and `UV_TOOL_BIN_DIR` to `{tmp}/uv/bin` in the agent's environment, overriding inherited values, and create both directories before the agent starts.
- [x] **CLI-BASE-004**: The system shall set `TMPPREFIX` to `{tmp}/zsh` in the agent's environment, overriding any inherited value.
- [x] **CLI-BASE-005**: For each cache in the CLI LLD's per-session cache table whose real location no `filesystem.write` grant of the resolved policy covers, the system shall set its variable in the agent's environment to its session location (for pnpm, the variables of CLI-BASE-020), overriding any inherited value, and shall create `{tmp}/cache` before the agent starts.
- [x] **CLI-BASE-006**: The system shall set `XDG_CACHE_HOME` to `{tmp}/cache/xdg` in the agent's environment only when no `filesystem.write` grant of the resolved policy lies inside `{cache_home}`.
- [x] **CLI-BASE-007**: When the system redirects the Maven repository (CLI-BASE-005), it shall append ` -Dmaven.repo.local={tmp}/cache/m2/repository` to the inherited `MAVEN_OPTS`, keeping its existing content, or set `MAVEN_OPTS` to that option when none is inherited.
- [x] **CLI-BASE-008**: When the system redirects `CARGO_HOME` (CLI-BASE-005), it shall create the session's Cargo home (mode `0700`) and copy into it the real Cargo home's `config.toml` (else `config`) when that is a regular file of at most 1 MiB, read without following symlinks. When the file contains a `token` or `credential-provider` key at any depth, or does not parse as TOML, it shall copy nothing and add `cargo ran without your <path>: it holds a registry token` to the session-end summary, `<path>` written relative to home with `~/`. It shall never copy `credentials.toml` or `credentials`.
- [x] **CLI-BASE-009**: The system shall set `JAVA_TOOL_OPTIONS` in the agent's environment to `-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=<port> -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=<port>`, followed by `-Djava.io.tmpdir={tmp}`, then on macOS by `-Djava.net.preferIPv4Stack=true`, followed by a space and the inherited value when there is one, where `<port>` is the session proxy's port; the value shall not contain the proxy token.
- [x] **CLI-BASE-010**: The system shall write `{tmp}/maven/settings.xml` with mode 0600, containing only a `<proxies>` section with an `http` and an `https` proxy at `127.0.0.1` on the session proxy's port with username `muzzle` and the session token as password, and shall set `MAVEN_ARGS` in the agent's environment to `-s {tmp}/maven/settings.xml`, followed by a space and the inherited value when there is one.
- [x] **CLI-BASE-011**: When the system redirects `GRADLE_USER_HOME` (CLI-BASE-005), it shall write `gradle.properties` in the session's Gradle home with mode 0600, setting `systemProp.http.proxyHost`, `systemProp.http.proxyPort`, `systemProp.http.proxyUser`, `systemProp.http.proxyPassword`, the same four for `https` (`127.0.0.1`, the session proxy's port, `muzzle`, the session token), and `systemProp.jdk.http.auth.tunneling.disabledSchemes` with an empty value.
- [x] **CLI-BASE-012**: The system shall decide whether to redirect `MAVEN_USER_HOME` (CLI-BASE-005) by whether a `filesystem.write` grant covers `wrapper` in the inherited `MAVEN_USER_HOME` (else `~/.m2/wrapper`), and whether to redirect the Maven repository by whether one covers `repository` there, each independently of the other.
- [x] **CLI-BASE-013**: The system shall set `DOCKER_CONFIG` in the agent's environment to `{tmp}/docker`, overriding any inherited value, and create that directory (mode `0700`) before the agent starts. The *Docker source dir* is the inherited `DOCKER_CONFIG` when it is absolute, else `~/.docker`.
- [x] **CLI-BASE-014**: The system shall write `{tmp}/docker/config.json` (mode `0600`) before the agent starts, as a JSON object built from `config.json` in the Docker source dir, read without following symlinks when it is a regular file of at most 1 MiB that parses as a JSON object, keeping only `currentContext`, `detachKeys` and `experimental` with string values, `features` and `aliases` with object-of-string values, `cliPluginsExtraDirs` with an array-of-strings value, and top-level keys ending in `Format` with string values. It shall not copy any other key, and shall not copy the file's bytes.
- [x] **CLI-BASE-015**: The system shall set `cliPluginsExtraDirs` in the staged `config.json` (CLI-BASE-014) to the kept value, or an empty list, followed by `cli-plugins` in the Docker source dir, whether or not the source `config.json` was usable.
- [x] **CLI-BASE-016**: When `config.json` in the Docker source dir is a regular file larger than 1 MiB or does not parse as a JSON object, the system shall add `docker ran without your <path>: muzzle couldn't read it as a JSON object of at most 1 MiB` to the session-end summary, `<path>` written relative to home with `~/` when it lies there. When the file is absent or a symlink, it shall add nothing.
- [x] **CLI-BASE-017**: For each of the first 64 directories, in byte order of name, in `contexts/meta` of the Docker source dir, whose `meta.json` is a regular file of at most 64 KiB, read without following symlinks, that parses as a JSON object with a string `Name`, the system shall write `{tmp}/docker/contexts/meta/<same directory name>/meta.json` (mode `0600`) holding only `Name`, `Metadata.Description` when it is a string, and `Endpoints.docker.Host` when it is a string and `Endpoints.docker.SkipTLSVerify` when it is a boolean. It shall skip a context whose `Endpoints.docker.Host` is a URL with a password in its userinfo.
- [x] **CLI-BASE-018**: The system shall never read, copy or link anything under `contexts/tls` of the Docker source dir.
- [x] **CLI-BASE-019**: When the kept `currentContext` is not `default` and no context staged by CLI-BASE-017 has that `Name`, the system shall leave `currentContext` out of the staged `config.json`.
- [x] **CLI-BASE-020**: When the system redirects the pnpm store (CLI-BASE-005), it shall set `PNPM_HOME` to `{tmp}/cache/pnpm` and `pnpm_config_store_dir` to `{tmp}/cache/pnpm/store` in the agent's environment, and set `npm_config_store_dir` to `{tmp}/cache/pnpm/store` only when `{project}` and `{tmp}` are on different devices (`st_dev`). It shall remove every other inherited variable whose name, compared case-insensitively, is `npm_config_store_dir` or `pnpm_config_store_dir`.
- [x] **CLI-BASE-021**: The system shall take the pnpm store's real location (CLI-BASE-005) as `store` in the inherited `PNPM_HOME` when that is absolute, else `{data_home}/pnpm/store` on Linux and `~/Library/pnpm/store` on macOS.

## Toolchains found from PATH

- [x] **CLI-TC-001**: Before canonicalization, the system shall derive toolchain roots from each absolute entry of the inherited `PATH` (relative and empty entries ignored, duplicates once) whose canonical path lies inside home, by the rules of the CLI LLD's *Toolchains found from `PATH`* (shim directory → parent; `$CARGO_HOME/bin` → also `$RUSTUP_HOME`; `bin` → parent; otherwise the entry; and, for at most 4096 symlinked entries per directory pointing inside home, the same rules on each target's directory), and add each root to the built-in base layer as a `filesystem.read` grant whose provenance source names the `PATH` entry.
- [x] **CLI-TC-002**: The system shall refuse a candidate root, and use the `PATH` entry itself in its place, when the root is home or an ancestor of home; a direct child of home whose name does not start with `.`, unless the root is the `PATH` entry itself; one of `~/.config`, `~/.local`, `~/.local/share`, `~/.local/state`, `{data_home}`, `{cache_home}`, `~/Library`, `~/Library/Application Support` or `~/Library/Caches`; or an ancestor of the project directory or of muzzle's config, state or cache dir. It shall open nothing for a `PATH` entry that fails the same tests or that is or lies inside a protected path.
- [x] **CLI-TC-003**: No grant made from `PATH` shall confer write access.
- [x] **CLI-TC-004**: When a root's top two levels (its entries and the entries of each directory directly inside it) contain an entry on the secret denylist (every protected path, and the names and patterns listed in the CLI LLD), the system shall not grant the root whole but shall grant every sibling along the path from the root to each match, so that no grant covers a match and every other entry of the root stays readable.
- [x] **CLI-TC-005**: The system shall refuse a root whose carve-out needs more than 256 grants, or whose top two levels hold 200 000 entries or more, and shall open at most 64 roots per session, skipping the rest in `PATH` order.
- [x] **CLI-TC-006**: The system shall not follow symlinks while scanning a root for the denylist.
- [x] **CLI-TC-007**: The system shall cache each root's scan result in its cache dir keyed by the root's canonical path, device and inode and the mtimes of the root and of each directory directly inside it, shall check that key at every start, and shall scan the root afresh when any part of the key differs or the result is older than 7 days.
- [x] **CLI-TC-008**: With every root's scan cached, deriving and checking the `PATH` roots shall add at most 3 ms to `run`'s start-up at the median over 50 runs, on the reference hardware (`docs/bench.md`), with a `PATH` of 20 entries yielding 10 roots under home.
- [x] **CLI-TC-009**: When `~/.docker/cli-plugins` is a directory and not a symlink, the system shall treat it as a toolchain root under CLI-TC-003 to CLI-TC-007, granting read on it, and shall apply the linked-executables rule (CLI LLD *Toolchains found from `PATH`*, rule 5) to its entries as for a `PATH` entry.

- [x] **CLI-PRE-001**: The system shall compile in the agent presets `claude-code`, `codex` and `cursor-agent`, the toolchain presets `rust`, `node`, `python`, `go` and `java`, and the `registries` preset, with the filesystem and network grants listed in the CLI LLD's preset tables.
- [x] **CLI-PRE-007**: The `claude-code` and `codex` presets shall grant read, and not write, on exactly the Node install trees listed in the CLI LLD (*Node install trees*), and on no broader ancestor of them.
- [x] **CLI-PRE-002**: No preset shall grant write access to a persistence path or include credentials or telemetry-only hosts.
- [x] **CLI-PRE-003**: The presets shall declare these seeds: `claude-code` — dir `~/.claude`, file `~/.claude/.claude.json` as a copy of `~/.claude.json`, or `{}` if that doesn't exist; `codex` — `~/.codex`; `cursor-agent` — `~/.cursor`; `rust` — `~/.cargo/registry`, `~/.cargo/git`; `node` — `~/.npm`, `~/.yarn/berry`; `python` — `{cache_home}/pip`, `{cache_home}/uv`; `go` — `~/go/pkg/mod`, `~/go/pkg/sumdb` and the Go build cache; `java` — `~/.m2/repository`, `~/.gradle/caches`, `~/.gradle/wrapper`.
- [x] **CLI-PRE-004**: No preset shall set `[ipc] posix_shm`.
- [x] **CLI-PRE-005**: Where `CLAUDE_CONFIG_DIR` is not set in the inherited environment, the `claude-code` preset shall set it to `~/.claude` in the agent's environment. Where it is set, the preset shall grant write on that directory instead of `~/.claude` and declare no seeds.
- [x] **CLI-INIT-015**: When the selected preset is `claude-code`, `init` shall state that sessions inside muzzle keep Claude Code's state in `~/.claude/.claude.json`, seeded once from `~/.claude.json`, and that the two no longer sync afterwards.
- [x] **CLI-PRE-006**: The `claude-code` preset shall not grant write on `~/.claude.json`.
- [x] **CLI-PRE-009**: The `registries` preset shall allow exactly the package-registry hosts `registry.npmjs.org`, `registry.yarnpkg.com`, `pypi.org`, `files.pythonhosted.org`, `crates.io`, `index.crates.io`, `static.crates.io`, `proxy.golang.org`, `sum.golang.org`, `repo.maven.apache.org`, `repo1.maven.org`, `plugins.gradle.org`, `plugins-artifacts.gradle.org`, `services.gradle.org` and `downloads.gradle.org`, and the download hosts `vuln.go.dev`, `dl.google.com`, `release-assets.githubusercontent.com` and `objects.githubusercontent.com`, and shall grant no filesystem access. Publishing to them stays gated (GATE-BI `package-publish`) and foreign tokens stay refused (CRED-CHK-002).
- [x] **CLI-PRE-012**: The `go` preset shall allow exactly the hosts `proxy.golang.org`, `sum.golang.org`, `vuln.go.dev` and `dl.google.com`.
- [x] **CLI-PRE-013**: No compiled-in preset, and not the built-in base layer, shall list `go.dev` or `github.com` in `network.allow`.
- [x] **CLI-PRE-014**: None of `vuln.go.dev`, `dl.google.com`, `release-assets.githubusercontent.com` and `objects.githubusercontent.com` shall be a destination of a built-in catalog entry (CRED-CAT-001), the target of a built-in gate rule (GATE-BI-001), or on the code-and-package host list (EGR-MODE-001), so a session tunnels them unless the developer's own policy binds or gates them.
- [x] **CLI-PRE-010**: When the `java` preset is active and the inherited `JAVA_HOME` names an existing absolute directory that is not a protected path (POL-PROT-001) and not the home directory itself, the system shall grant read on that directory and pass `JAVA_HOME` to the agent unchanged.
- [x] **CLI-PRE-011**: The `java` preset shall not grant read on `~/.m2/settings.xml` or `~/.gradle/gradle.properties`.
- [x] **CLI-PRE-008**: The `claude-code` preset shall set `CLAUDE_CODE_TMPDIR` to `{tmp}` and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` to `1` in the agent's environment, overriding inherited values.
- [x] **CLI-SEED-001**: After the trust gate and before path canonicalization, `run` and `init` shall create each seed directory declared by an applied preset that doesn't exist, with mode `0700` and missing parents under home created the same way, and then each seed file that doesn't exist, with its declared content (or a copy of its declared source file, read without following symlinks, or the declared fallback content if the source doesn't exist) and mode `0600`. Every creation shall be exclusive, relative to a directory handle, and shall not follow symlinks. Existing files and directories shall never be modified.
- [x] **CLI-SEED-002**: The system shall accept seed files and dirs only from compiled-in presets, and only at paths under home, `{cache_home}` or `{data_home}` that are outside protected and persistence paths.
- [x] **CLI-SEED-003**: The system shall create seed files and dirs only for presets applied by the preset hint, the built-in, managed or user layers, or a project file that has passed the trust gate.

## User Settings

- [x] **CLI-SET-001**: The system shall pass `[session] shutdown_grace` to PROC as the graceful shutdown period, and `[audit]` retention limits and `internal_domains` to AUD, from the resolved user layer.

## Performance

- [x] **CLI-PERF-001**: The CLI's share of `run` start-up (argument parsing, provider list, orchestration and startup line) shall be at most 50 µs on the reference benchmark hardware.
- [x] **CLI-PERF-002**: muzzle's pre-spawn setup for `muzzle run --non-interactive -- /usr/bin/true`, from entering `run` orchestration (after argument parsing and the password-database lookup) to just before the agent is spawned, shall be below 5 ms at p50 in a release build on the reference benchmark hardware, with warm trust files and profile cache. The system shall record it as `setup_ns` in `session.end`.
