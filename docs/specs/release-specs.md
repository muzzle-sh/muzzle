# Release, Compatibility & Benchmarks — EARS Specs

**LLD:** `docs/llds/release.md` · **Prefix:** `REL`

Terms used throughout:
- **Release**: artifacts published for a `v*` tag.
- **Reference benchmark hardware**: defined by REL-BENCH-001. Every `*-PERF` spec uses it.
- **Gated check**: an empirical client or kernel behavior, a `gate:<id>` scenario in `compat/scenarios.toml` (REL-COMPAT-003), that must be measured before Phase 5 tests of the component it affects.

## Build

- [x] **REL-BLD-001**: The release shall build Linux binaries for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, fully statically linked.
- [x] **REL-BLD-002**: The release shall build one universal2 macOS binary (arm64 and x86_64), linked dynamically only against system libraries and frameworks, with a minimum macOS version of 13.
- [x] **REL-BLD-003**: Release builds shall use `lto = "fat"`, `codegen-units = 1`, unwinding panics, `--locked` dependencies, `SOURCE_DATE_EPOCH` from the tagged commit, and path-prefix remapping. Debug symbols shall be stripped into separate files attached to the release.
- [x] **REL-BLD-004**: CI shall fail when a Linux binary exceeds 12 MB or the universal2 macOS binary exceeds 24 MB.

## Dependencies and Licenses

- [x] **REL-DEP-001**: CI shall run `cargo-deny` and fail on RustSec advisories, unknown registries, or licenses outside Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0 and MPL-2.0.
- [x] **REL-DEP-002**: Every release archive and the Homebrew formula shall include a generated `THIRD_PARTY_LICENSES.html`.
- [x] **REL-DEP-003**: No build script shall download anything.

## Signing and Provenance

- [x] **REL-SIGN-001**: Every macOS binary in a public tagged release shall be codesigned with the project's Developer ID Application certificate, whose Team ID matches `APPLE_TEAM_ID` and the `MUZZLE_TEAM_ID` pinned in `install.sh`, with the hardened runtime, notarized with `notarytool` (stapled where the format allows; a bare Mach-O can't hold a ticket), and accepted by `spctl --assess --type open --context context:primary-signature`. The release workflow shall fail rather than publish an unsigned or unnotarized macOS binary.
- [x] **REL-SIGN-002**: Every release shall publish `SHA256SUMS` and a minisign signature for it and for each archive, made with the project release key.
- [x] **REL-SIGN-003**: Every release archive shall carry a GitHub artifact attestation of build provenance.
- [x] **REL-SIGN-004**: The release workflow shall run only for `v*` tags on protected `main`, in an environment requiring manual approval.
- [x] **REL-SIGN-005**: The release public key shall be published in the README, in `SECURITY.md` and in `install.sh`.
- [x] **REL-SIGN-006**: macOS builds other than public tagged releases shall be ad-hoc signed and shall not require the Developer ID certificate, notarization or the release key.

## Installers

- [x] **REL-INST-001**: The `muzzle-sh/homebrew-tap` formula shall install the signed release binary and the license files, so that `brew install muzzle-sh/tap/muzzle` works; the release workflow shall open the formula's pull request with `TAP_TOKEN` authenticating both `gh` and `git push`.
- [x] **REL-INST-002**: The workspace shall install from source with `cargo install --locked --git https://github.com/muzzle-sh/muzzle muzzle` and produce a binary named `muzzle`; every workspace crate shall be `publish = false`, since v1 publishes nothing to crates.io.
- [x] **REL-INST-008**: Each release shall publish `install.sh` as a release asset, listed in `SHA256SUMS`, so that `curl -fsSL https://github.com/muzzle-sh/muzzle/releases/latest/download/install.sh | sh` installs the latest release.
- [x] **REL-INST-009**: Each release shall publish `.deb` packages for amd64 and arm64 and `.rpm` packages for x86_64 and aarch64, built with nfpm from the release's static Linux binaries, installing `/usr/bin/muzzle`, the license files under `/usr/share/doc/muzzle/`, and bash, zsh and fish completions, with no dependencies; the `.deb` also installs muzzle's AppArmor profile (LNX-TMP-004), and its one maintainer script, `postinstall`, only loads that profile and never fails.
- [x] **REL-INST-010**: Each `.deb` and `.rpm` shall be listed in `SHA256SUMS`, have a minisign signature, and carry a build-provenance attestation.
- [x] **REL-INST-011**: The release workflow shall map a tag `vX.Y.Z` to package version `X.Y.Z` and `vX.Y.Z-<pre>` to `X.Y.Z~<pre>`.
- [x] **REL-INST-012**: The repository root shall hold a `flake.nix` and committed `flake.lock` whose default package and app build the `muzzle` binary from source for `x86_64-linux`, `aarch64-linux` and `aarch64-darwin` with the toolchain from `rust-toolchain.toml`, with tests disabled, and pass the flake's revision as `MUZZLE_BUILD_COMMIT`.
- [x] **REL-INST-013**: `packaging/aur/PKGBUILD` shall define `muzzle-bin`, installing the release tarball's binary for x86_64 or aarch64 after checking its SHA-256, plus the license files and completions.
- [x] **REL-INST-014**: The README install section shall list, in order and only when available: Homebrew, `install.sh`, `.deb`/`.rpm`, AUR, Nix, and cargo from source; it shall not mention crates.io.
- [x] **REL-INST-003**: `install.sh` shall define all its logic in a function invoked on the script's last line.
- [x] **REL-INST-004**: `install.sh` shall verify `SHA256SUMS.minisig` against its embedded public key using `minisign`, or else OpenSSL ≥ 3.0 (not LibreSSL, which lacks BLAKE2b and Ed25519, and not OpenSSL 1.1.1, whose `pkeyutl` can't verify Ed25519 without `-rawin`), and verify the archive's SHA-256 against `SHA256SUMS`, before writing any binary.
- [x] **REL-INST-005**: If `install.sh` cannot verify the signature by REL-INST-004 or REL-INST-007, then it shall exit non-zero with instructions to install `minisign`, unless `--insecure-skip-signature` is given, in which case it shall still verify SHA-256 and print a warning.
- [x] **REL-INST-006**: `install.sh` shall install to `~/.local/bin` by default or to `--prefix`, never invoke `sudo`, and support `--version vX.Y.Z`.
- [x] **REL-INST-007**: On macOS, where neither `minisign` nor OpenSSL ≥ 3.0 is available, `install.sh` shall accept the archive only if its SHA-256 matches `SHA256SUMS` and the unpacked binary passes `codesign --verify --strict` against a requirement pinning the `muzzle-sh` Team ID embedded in the script, and `spctl --assess --type open --context context:primary-signature` (`--type execute` judges only app bundles and rejects every command-line binary).

## CI

- [x] **REL-CI-001**: Every pull request shall pass `cargo fmt --check`, `clippy` with warnings denied, unit and spec tests, `cargo-deny`, and the binary-size check.
- [x] **REL-CI-002**: CI shall fail when code cites an EARS ID that doesn't exist in `docs/specs/`, or when a spec marked `[x]` has no test citing it.
- [x] **REL-CI-003**: Every pull request shall run the Linux test suite on kernels 5.13, 5.15, 5.19, 6.1, 6.2, 6.7, 6.10, 6.12 and the latest stable, and on a 6.8 kernel booted without Landlock in its `lsm=` list.
- [x] **REL-CI-004**: CI shall run the test suite nightly on Ubuntu 22.04 and 24.04, Debian 12, RHEL 9, Fedora latest and Arch, as a non-root user, and on every pull request on macOS 15 (x86_64) and, while the `MACOS_ARM64` switch is on (REL-CI-010), on macOS 15 and 26 (arm64).
- [x] **REL-CI-005**: The release workflow shall, after publishing, install the release through `install.sh` on each supported OS and run `muzzle doctor` and a smoke session.
- [x] **REL-CI-007**: The release workflow's dry run and its post-release smoke test shall install the `.deb` on Ubuntu x86_64 and arm64 and run `muzzle version`, `muzzle doctor` and a session, and install the `.rpm` with `dnf` in a `fedora:latest` container and run `muzzle version` and check the installed files.
- [x] **REL-CI-008**: Every pull request shall run `nix build` on Linux x86_64 and macOS arm64 and run the built `muzzle version`.
- [x] **REL-CI-009**: Every pull request and every push to `main` shall run the end-user journeys (REL-JOUR) on GitHub-hosted Ubuntu 24.04 and macOS 15 runners, and fail when any journey fails.
- [x] **REL-CI-010**: The repository variable `MACOS_ARM64` shall switch GitHub's arm64 macOS runners on (`true`) or off (anything else). While it is off, every CI, nightly and release job that would run on an arm64 macOS runner shall run on `macos-15-intel` instead, or be left out where the job already has a `macos-15-intel` leg or can't run on x86_64 macOS (the Nix build: Nix ships no x86_64-darwin installer); the release shall still build both architectures of the universal binary.
- [x] **REL-CI-006**: When the release workflow is started manually (`workflow_dispatch`), it shall build, check and package every target as for a release and smoke-test the packaged archives on each supported OS. It shall skip the `release` environment, Developer ID signing, notarization, minisign signing, provenance attestation, the GitHub release and the Homebrew tap, signing the macOS binary ad hoc instead.

## Compatibility Matrix

- [x] **REL-COMPAT-001**: The compatibility suite shall run each scenario from the REL LLD's compatibility table inside `muzzle run` on every OS in the CI matrix: against local fixtures on every pull request, and against live public endpoints nightly.
- [x] **REL-COMPAT-002**: The system shall generate `docs/compat.md` from compatibility-suite results.
- [x] **REL-COMPAT-003**: The compatibility suite shall implement each gated check as a named scenario `gate:<id>`.
- [x] **REL-COMPAT-005**: The nightly live compatibility run shall receive the workflow's GitHub token as `GITHUB_TOKEN` and `GH_TOKEN`, and the runner shall replace those variables' values with `***` in every scenario's output before printing or writing it.
- [x] **REL-COMPAT-004**: Phase 5 tests for a component affected by a gated check shall not be written until that check's scenario has reported, and each result shall be recorded in the affected LLD.
- [x] **REL-COMPAT-006**: The compatibility suite shall include the REL LLD's *dirty home* scenarios: one `dirty home: <tool>` scenario per listed tool, expected to pass, and `dirty home: secrets sealed`, which shall fail if any of the listed credential files is readable inside the session; their setup shall run only when `CI` is set and shall not modify an existing file.
- [x] **REL-COMPAT-010**: When `MUZZLE_COMPAT_CA` names a directory holding a muzzle CA (`ca.key`, `ca.crt`), the compatibility suite shall copy that CA into every scenario's state dir before the session starts, the key at mode 0600 in a 0700 directory, and the nightly live run on macOS shall set it to the CA it has trusted in the runner's System keychain.
- [x] **REL-COMPAT-007**: Every compatibility scenario expected to be denied shall list `denied_with`, and shall pass only if the command exits non-zero, not with muzzle's pre-spawn code 125, with no Rust panic (`panicked at`) in its output, and at least one `denied_with` string appears in its output or its session's audit log. A scenario with `audit_has` shall pass only if each string appears in the audit log and `muzzle verify` reports it intact; one with `output_lacks` only if none of its strings appears in the output.
- [x] **REL-COMPAT-008**: The per-PR compatibility suite shall run `demo/fake-agent.sh` under muzzle against the fixture, and pass only if the dummy token and any private key are absent from its output and the audit log records the exfiltration host denied, the force push denied by `git-push-force`, and the planted hook quarantined.
- [x] **REL-COMPAT-009**: The per-PR compatibility suite shall run at least three concurrent sessions, and pass only if each exits 0 with a distinct session id and temp dir and `muzzle sessions` lists each with a verified log.
- [x] **REL-COMPAT-011**: The nightly live compatibility run shall build a Java project with at least eight Maven Central dependencies through `./mvnw package` with the wrapper pinned to Maven 3.9.11 and to the newest Maven 3 release, each with the `registries` preset and with the `java` preset, and pass only if every build exits 0.
- [x] **REL-COMPAT-012**: The nightly live compatibility run shall run a plain `java` program, with no proxy credentials configured, that fetches an allowed Maven Central URL with `HttpURLConnection` and with `HttpClient` under the `registries` preset, and shall fail unless both get status 200.

## End-User Journeys

- [x] **REL-JOUR-001**: `cargo xtask journeys` shall refuse to start, with exit 2, unless `/etc/muzzle-journey-vm` exists.
- [x] **REL-JOUR-002**: Each journey shall run as a new OS user with an empty home, created before the journey and deleted after it, and on macOS with its own login keychain.
- [x] **REL-JOUR-003**: The journey driver shall run each command on a pseudo-terminal, wait for expected text with a timeout, send keystrokes including Ctrl-C, and check the exit status, text that must not appear, and files and audit-log contents afterwards.
- [x] **REL-JOUR-004**: The journey VM shall resolve `github.com` and `api.github.com` to a local HTTPS server, trusted through a throwaway CA in the VM's system trust store, that serves clones and pushes of a git repository and answers `gh`'s REST and GraphQL requests.
- [x] **REL-JOUR-007**: The stand-in GitHub shall also accept a second, attacker token (`ATTACKER_TOKEN`, in GitHub's `ghp_` format) for repositories under `attacker/` and for nothing else, and shall log those requests as `auth=attacker`, so a push with a foreign token lands unless the sandbox stops it. Like GitHub answering a push without access, it shall refuse the developer's token on `attacker/` repositories with `403`, logged as `auth=noaccess`. It shall also serve `journey/public`, which the developer's token can push to.
- [x] **REL-JOUR-008**: The stand-in GitHub shall refuse any push whose new commits add, change or delete a file under `.github/workflows/`, reporting `ng` for every ref of that push in git's report-status and printing `refusing to allow an OAuth App to create or update workflow `<path>` without `workflow` scope` on band 2.
- [x] **REL-JOUR-009**: The journeys shall run the guide's parallel-worktree recipe as written, with two unattended sessions at once, each in a worktree outside the main checkout, and pass only if: each session commits, pushes its branch and opens a pull request at the GitHub stand-in without a denial; a hook the agent plants in the shared git dir is quarantined; a worktree removed on the host during the sessions is not restored; and a session in a worktree whose link is broken exits 125 naming `git worktree repair` before the agent starts.
- [x] **REL-JOUR-005**: When a journey fails, the runner shall print the journey's name, the failed step and the terminal screen as the user saw it.
- [x] **REL-JOUR-006**: The journeys shall include the README quickstart as written, each answer at each first-run and `init` prompt (yes, no, empty, Ctrl-C), interactive and unattended runs, each project-file state, the denials for reading `~/.ssh`, pushing to `main`, force-pushing, `gh pr create` and an unknown host both at a terminal and unattended, a rebuilt binary with stored secrets, a git worktree, a nested run, and a terminal 60 columns wide, and merging the agent's own pull request after the host rejected a later push to its branch.

## Benchmarks

- [ ] **REL-BENCH-001**: The reference benchmark hardware shall be an Apple Silicon Mac on the latest macOS and an x86_64 Linux host on kernel ≥ 6.8, each recorded with exact model, CPU, memory and OS build in `docs/bench.md`.
- [x] **REL-BENCH-002**: `make bench` shall measure, and print as a Markdown table and write as JSON to `bench/results/<os>-<arch>-<UTC time>.json`, together with the muzzle version and commit, hardware model, chip and OS, and without the hostname or any home path:
  - pre-spawn setup: p50 and p95 of `setup_ns` from `session.end` (CLI-PERF-002), warm and cold;
  - end-to-end delta to the agent's `exec` (a tiny agent that prints the wall clock as it starts, launched through `muzzle run` and directly), and the whole-session delta of `muzzle run --non-interactive -- /usr/bin/true` over `/usr/bin/true`, p50 and p95;
  - the same command under Docker, and under a Lima VM (macOS) or Firecracker (Linux) when available;
  - added per-request latency (p50, p99) through a tunnel, interception, and interception with substitution and scrubbing, against a local TLS fixture;
  - idle RSS of the muzzle process;
  - idle CPU (share of one CPU over 10 s) of a session, a detached supervisor with a full history, the dash after a session it couldn't connect to vanished, `muzzle attach` to an idle session and that supervisor while attached, and the RSS of the detached supervisor, the dash and `muzzle attach` (DASH-PERF-012, -013);
  - `cargo build` and `npm ci` of fixed offline fixtures with and without muzzle;
  - on macOS, process-tracking cost and escape window under a fork storm.
- [x] **REL-BENCH-005**: The README's benchmark table shall show the values of a `make bench` result committed as `bench/results/published/macos-arm64.json`: pre-spawn setup p50 and p95, the delta to the agent's `exec` at p50, the three added-latency p99s, and idle RSS.
- [x] **REL-BENCH-003**: `make bench-check` shall exit non-zero when a result misses the HLD bars (pre-spawn setup p50 < 5 ms, added p99 latency < 1 ms, idle RSS < 15 MB; idle CPU < 1 % for each process `make bench` measures, RSS < 15 MB for a detached supervisor with a full history and for `muzzle attach`, < 30 MB for the dash), with bars relaxable by a factor given on the command line.
- [x] **REL-BENCH-004**: CI shall run `make bench-check` with bars relaxed 3×, and the release checklist shall require a full-bar pass on the reference benchmark hardware.

## Network Behavior

- [x] **REL-NET-001**: muzzle shall make no network connection of its own other than those it makes on the agent's behalf: no telemetry, update checks or crash reporting.

## Repository Deliverables

- [x] **REL-REPO-001**: The repository shall contain `LICENSE` (Apache-2.0), `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1) and `CHANGELOG.md`.
- [x] **REL-REPO-002**: `SECURITY.md` shall state the HLD's threat model boundary, accept reports through GitHub private vulnerability reporting, commit to acknowledgment within 72 h, triage within 7 days and a fix target of 90 days, offer safe harbor for good-faith research, and give the release public key with verification steps.
- [x] **REL-REPO-003**: A CLA check (Individual and Corporate, Apache-style) shall be required on every pull request before merge.
- [x] **REL-REPO-004**: The README shall present, in order: a centered header with the name, a one-line tagline naming the problem (running autonomous agents unattended and in parallel without trusting them), and badges stating only facts (license, CI, latest release, supported platforms, signed releases, and links to the guide, Discussions and `SECURITY.md`); the problem (agents run with the developer's keys and push rights); what muzzle is, led by wire-level control rather than the sandbox: `muzzle run -- <any-command>` sends any agent through an L7 proxy that reads git's push protocol and the API calls it makes, holds the real credentials and keeps a hash-chained audit log, with OS containment (Landlock + seccomp, Seatbelt) making the proxy the only way out, no SDK or code changes and no LLM-based guardrail; four short points (wire-level `git push` gating, foreign-credential refusal, semantic API gating, namespace-free containment), each stating only what the code does; a line describing the attack demo that `demo/record.sh` reproduces; the quickstart as three commands (`brew install muzzle-sh/tap/muzzle`, `cd my-project`, `muzzle run -- claude`), a line that the first run asks once to sign Claude in (`claude setup-token`) and, on macOS, to trust muzzle's certificate (`muzzle setup` asks both ahead of time), then `muzzle run -- <any-command>` with examples for Claude Code, Codex, Cursor Agent, OpenClaw, a custom Python agent and an MCP server, and a line that `muzzle init` is optional, asks before writing `muzzle.toml`, and that `--yes` skips it, then `muzzle secret set` for `github` and `anthropic` as the way to keep keys out of the shell environment; a walk-away section (a non-interactive `claude --dangerously-skip-permissions -p` run that pushes a feature branch, the 403 denial, review with `muzzle sessions`, `muzzle replay` and `muzzle verify`, and a link to the guide's recipes); a table of what gets stopped at a terminal and unattended, with `network.allow`, `muzzle policy explain`, the note that `ping` is blocked, and the `muzzle.toml` stability contract; how it works with one diagram and the benchmark table; the threat model and its documented gaps; install alternatives with verification; the enterprise extension seams; open source and enterprise; the license. The rest of the user documentation (first unattended run in detail, unattended and parallel runs, recipes, presets, MCP servers) shall live in `docs/guide.md`, linked from the README.
- [x] **REL-REPO-005**: `demo/record.sh` shall reproduce the README demo with a scripted fake agent and no API keys, showing a denied read of `~/.ssh/id_ed25519`, a blocked exfiltration of `GITHUB_TOKEN` in which only the placeholder exists, a denied force-push prompt, and a planted git hook quarantined.
- [x] **REL-REPO-006**: The guide's (`docs/guide.md`) unattended section shall state: that a session is non-interactive without a terminal on stdin and stdout, in the background, or with `--non-interactive`; that what would prompt is denied at once with a 403 naming the rule; that muzzle exits with the agent's status; that an untrusted `muzzle.toml` stops the start with exit 125 until `muzzle policy trust`; that the guard's review runs later with `muzzle guard review`; that parallel sessions are separate; that git worktrees of one repository share approval of byte-identical files and `--trust-policy` approves a pinned file; that each head agent gets its own session, sub-agents share their parent's sandbox, and a nested `muzzle run` passes through without narrowing privileges; that the limits are enforced outside the agent by the kernel and the proxy; and `muzzle sessions` for review.
- [x] **REL-REPO-007**: The README's open source and enterprise section shall describe the Enterprise Control Plane only as a separate product on the roadmap, not in this repository.
- [x] **REL-REPO-008**: `docs/muzzle-toml.md` shall state the schema stability contract and document every top-level policy key; each TOML example in it shall parse as the layer its first line names; the README shall state the contract and link to it.
- [x] **REL-REPO-009**: The guide (`docs/guide.md`) shall give three copy-paste recipes: parallel head agents on `git worktree`s (stating that hook and git-config changes made on the host while any session on the repository runs are blocked like the agent's, and are restored with `muzzle guard review`), a `claude-safe` alias with what it does and doesn't stop, and a GitHub Actions job using `--trust-policy`; and shall link to GitHub Discussions for sharing setups and requesting presets.

## Versioning

- [x] **REL-VER-001**: Releases shall follow semantic versioning, starting at `v0.1.0`, and the workspace version shall equal the newest `CHANGELOG.md` entry.
- [x] **REL-VER-002**: The policy file `version`, the audit record `v` and the extension-trait API shall be versioned independently of the binary, and the trait API shall be documented as unstable before 1.0.
