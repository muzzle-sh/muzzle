# Release, Compatibility & Benchmarks

**EARS prefix:** `REL` · **Scope:** build, packaging, signing, installers, CI, the compatibility matrix, `make bench`, and the launch repository deliverables · **HLD:** Non-functional bars; Launch and legal requirements; Goal 7

## Context and Design Philosophy

The HLD makes promises that only release engineering can keep: a single static binary, signed releases, three install paths, a reproducible benchmark against Docker/VM, toolchain compatibility, and a credible security posture for a skeptical audience. This LLD owns:

- the build targets and what "static" means on each OS;
- dependency and license hygiene;
- signing, provenance and the installers;
- the CI test matrix, including kernel versions;
- the **compatibility matrix** of real tools and agents, which also settles the gated empirical checks recorded in TODO;
- `make bench` and the **reference benchmark hardware** that every performance spec cites;
- the repository's launch deliverables: README, `SECURITY.md`, `LICENSE`, `NOTICE`, CLA, contribution docs.

Guiding principles:

1. **Every claim is reproducible.** Each number in the README comes from `make bench` on documented hardware, and the harness is in the repo. Each "works with X" claim comes from the compatibility matrix in CI.
2. **Verify before trusting.** Every artifact users download is signed, and every installer checks the signature before writing a binary.
3. **No phoning home.** No telemetry, no update checks, no crash reporting. Network access by muzzle itself happens only on the agent's behalf.
4. **Clean IP.** Every commit is authored by the project's owner or a contributor with a signed CLA. Third-party licenses are inventoried and shipped.

## Build Targets

| Target | Linking | Notes |
|---|---|---|
| `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` | Fully static (musl) | No glibc dependency, so one binary runs on Ubuntu, Debian, RHEL, Fedora and Arch. Secret Service is reached over D-Bus with a pure-Rust client, so no `libdbus`. |
| `aarch64-apple-darwin`, `x86_64-apple-darwin` | Static Rust code; dynamic only against system libraries (`libSystem`, `libsandbox`, `Security.framework`, `CoreFoundation`) | Apple doesn't support fully static binaries. Shipped as one universal2 binary. Minimum macOS version: 13. |

- **Release profile:** `opt-level=3`, `lto="fat"`, `codegen-units=1`. Panics **unwind** (no `panic="abort"`), because the unwind guard restores the terminal (PROC-PTY-006). Symbols are stripped into separate debug files attached to the release.
- **Reproducibility:** `SOURCE_DATE_EPOCH` from the tag's commit time, `--remap-path-prefix`, locked dependencies (`--locked`). Builds are reproducible on the same toolchain image. Byte-identical cross-host reproducibility is a v0.2 goal.
- **MSRV:** the stable toolchain pinned in `rust-toolchain.toml` at release time, which the workspace `rust-version` repeats so an older cargo fails with a clear message. No MSRV promise for `cargo install` beyond "latest stable".
- **Binary size budget:** ≤ 12 MB per platform (universal2 ≤ 24 MB), tracked in CI.

## Dependency and License Hygiene

- `cargo-deny` in CI: licenses limited to Apache-2.0-compatible permissive ones (Apache-2.0, MIT, BSD-2/3, ISC, Zlib, Unicode-3.0, MPL-2.0 for unmodified files); RustSec advisories fail the build; duplicate-version and unknown-registry checks.
- `cargo about` generates `THIRD_PARTY_LICENSES.html`, shipped in every release archive and in the Homebrew formula's share dir.
- New dependencies on the start-up path need a justification in the PR (the start-up budget is tight).
- No build scripts that download anything. Vendored C (if any) is listed in `NOTICE`.

## Signing and Provenance

| Artifact | Mechanism |
|---|---|
| macOS binary | **Required for every release:** codesigned (`codesign`) with the project's **Developer ID Application** certificate (the maintainer's individual Apple Developer enrollment, so the certificate carries the maintainer's name; the workflow finds it in the imported keychain rather than by name, and checks its Team ID against `APPLE_TEAM_ID` and against the `MUZZLE_TEAM_ID` that `install.sh` pins), hardened runtime, then notarized (`notarytool`), stapled where the format allows (a bare Mach-O can't hold a ticket), and checked with `spctl --assess --type open --context context:primary-signature`: `--type execute` judges only app bundles and rejects every command-line binary, notarized or not. A release can't be published unsigned. The Keychain access list for `muzzle secret set` items trusts the binary's designated requirement (team id + identifier), so upgrades don't cause Keychain dialogs. |
| All archives | **minisign** signature (`.minisig`) by the project release key, plus `SHA256SUMS` and `SHA256SUMS.minisig`. The release public key is published in the README, `SECURITY.md` and the installer. |
| Build provenance | GitHub artifact attestations (SLSA build provenance) for every archive, verifiable with `gh attestation verify`. |

- The release key lives only in CI secrets plus an offline backup. Rotation is announced in a signed release note under the old key.
- Release builds run only from signed tags (`v*`) on protected `main`, in a dedicated workflow with environment protection (manual approval).
- **Development, CI and compatibility builds** are ad-hoc signed (`codesign -s -`), which macOS on Apple Silicon requires to run anything. Phase 5–7 work (tests, `make bench`, the full CI and compatibility matrix) needs nothing more. Only publishing a **public tagged release** requires the Developer ID certificate, notarization and the release minisign key.
- Ad-hoc and unsigned builds report `signed: no` in `muzzle version`. Keychain items created by `secret set` from such a build trust only that exact binary, so a rebuild asks for Keychain access again.

## Installers

1. **Homebrew:** a tap at `muzzle-sh/homebrew-tap` with a formula that installs the signed release binary (not a source build) and the license files. `brew install muzzle-sh/tap/muzzle`. Submission to homebrew-core after v0.1 traction.
2. **cargo:** `cargo install --locked --git https://github.com/muzzle-sh/muzzle muzzle` builds from source. Nothing is published to crates.io in v1: the name `muzzle` is taken there by an unrelated crate (checked 2026-12-14), and publishing would mean five crates (the four libraries plus `muzzle` under another name), and a release step coupled to all of them, for an install path that is unsigned anyway. Every crate is `publish = false`. macOS needs the Xcode Command Line Tools for `libsandbox`. Unsigned by construction, which `version` and the README say.
3. **`curl -fsSL https://github.com/muzzle-sh/muzzle/releases/latest/download/install.sh | sh`:** the release workflow uploads `install.sh` with the archives, so `releases/latest/download/` always serves the newest release's script, and no web host beyond GitHub is needed.
   - The script body is wrapped in a function called on the last line, so a truncated download runs nothing.
   - It detects OS and architecture, downloads the archive, `SHA256SUMS` and `SHA256SUMS.minisig` from the GitHub release over HTTPS.
   - It verifies `SHA256SUMS.minisig` with the **public key embedded in the script**: with `minisign` if installed, otherwise with OpenSSL ≥ 3.0 (`openssl dgst -blake2b512` then `openssl pkeyutl -verify -rawin` for Ed25519; 1.1.1 lacks `-rawin`, and GitHub's macOS 15 image ships it, which is how the v0.1.1 release smoke test found it; minisign's prehashed format is Ed25519 over BLAKE2b-512). If neither can verify, it refuses and explains how to install `minisign`, unless `--insecure-skip-signature` is given, which still checks SHA-256 and prints a warning. Then it checks the archive's SHA-256.
   - macOS's bundled LibreSSL (3.3.6 on macOS 15) can't: it has neither BLAKE2b nor Ed25519 (verified 2026-12-10).
   - **macOS fallback (F2).** When neither `minisign` nor OpenSSL ≥ 3.0 is available on macOS, the script checks the archive's SHA-256 against `SHA256SUMS`, unpacks it to a private temp dir, and accepts the binary only if `codesign --verify --strict` passes with a requirement pinning the `muzzle-sh` Team ID (`anchor apple generic and certificate leaf[subject.OU] = "<TEAMID>"`, Team ID embedded in the script) and `spctl --assess --type open --context context:primary-signature` accepts it (notarized). Linux has no fallback: minisign or OpenSSL is mandatory there.
   - It installs to `~/.local/bin` by default (or `--prefix`), never with `sudo`, and prints how to add it to `PATH`.
   - `--version vX.Y.Z` pins a release. The script itself is versioned in the repo and uploaded with every release.
4. **`.deb` and `.rpm` packages** (Debian, Ubuntu, Fedora, RHEL, openSUSE), attached to every release for x86_64 and aarch64:
   - Built with **nfpm** from the same static musl binary the tarballs carry, so a package holds exactly the signed-off bytes; nothing is rebuilt from Cargo metadata (which `cargo-deb` and `cargo-generate-rpm` would do). nfpm is downloaded at a pinned version and checked against a pinned SHA-256.
   - Contents: `/usr/bin/muzzle`; `LICENSE`, `NOTICE` and `THIRD_PARTY_LICENSES.html` under `/usr/share/doc/muzzle/`; shell completions generated by `muzzle completions` for bash (`/usr/share/bash-completion/completions/muzzle`), zsh (`/usr/share/zsh/vendor-completions/_muzzle` in the `.deb`, where Debian's zsh looks; `/usr/share/zsh/site-functions/_muzzle` in the `.rpm`) and fish (`/usr/share/fish/vendor_completions.d/muzzle.fish`). No dependencies (the binary is static), no maintainer scripts, no services.
   - The `.deb` also installs `/etc/apparmor.d/muzzle`, which lets `/usr/bin/muzzle` create the user namespace for a session's private `/tmp` where AppArmor restricts them (Ubuntu 23.10+, LNX). Its only maintainer script, `postinstall`, loads that profile with `apparmor_parser` when AppArmor is active, and never fails the install: without the profile a session only loses its private `/tmp`. No other package has scripts or dependencies.
   - Versions: `v0.1.0` → `0.1.0`; a pre-release `v0.1.0-rc.1` → `0.1.0~rc.1`, which sorts before `0.1.0` in both dpkg and rpm.
   - Names (package release `1`): `muzzle_<version>-1_amd64.deb`, `muzzle_<version>-1_arm64.deb`, `muzzle-<version>-1.x86_64.rpm`, `muzzle-<version>-1.aarch64.rpm`.
   - Trust: like the archives, each package is in `SHA256SUMS` and has its own `.minisig`, and carries a build-provenance attestation. The packages themselves aren't GPG-signed in v1 (`apt install ./x.deb` and `dnf install ./x.rpm` don't require it for local files); a signed apt/dnf repository, which would also give `apt upgrade`, is post-launch.
   - Install: `sudo apt install ./muzzle_<version>-1_amd64.deb`, `sudo dnf install ./muzzle-<version>-1.x86_64.rpm`.
5. **Nix flake** (`flake.nix` at the repo root, `flake.lock` committed): `nix run github:muzzle-sh/muzzle` and `nix profile install github:muzzle-sh/muzzle`.
   - Builds from source with the toolchain pinned in `rust-toolchain.toml`, through `rust-overlay` (nixpkgs' own `rustc` may lag the pin), via `buildRustPackage` with `cargoLock.lockFile = ./Cargo.lock`, building only the `muzzle` package.
   - Thin LTO and 16 codegen units in the flake build: the release profile's fat LTO needs more memory than many machines building from source have (it was killed in a 2 GB VM). The released binaries keep fat LTO.
   - `doCheck = false`: the test suite needs Landlock, network access and a terminal, none of which a Nix build sandbox offers. CI runs the tests everywhere else.
   - `packages.default` and `apps.default` for `x86_64-linux`, `aarch64-linux` and `aarch64-darwin`. The Linux build is the platform's glibc build, not the musl release binary; macOS loads `libsandbox` at run time, so the build needs nothing beyond the default SDK.
   - A flake build has no `.git`, so the flake passes its revision in `MUZZLE_BUILD_COMMIT`, which `build.rs` prefers over reading `.git` (CLI-CMD-005). A flake build is unsigned like any source build: `muzzle version` says so.
   - Updating `flake.lock` is a normal reviewed change; nothing updates it automatically.
6. **AUR `muzzle-bin`** (Arch, EndeavourOS, Manjaro): a `PKGBUILD` in this repo (`packaging/aur/`) that downloads the release tarball for x86_64 or aarch64, checks it against the release's SHA-256, and installs the binary, the license files and the completions. Published to `aur.archlinux.org` by hand after each release, because it needs the release's checksums. `yay -S muzzle-bin` / `paru -S muzzle-bin`.
- **README install section**, in this order, listing **only** methods that work on the day it's published: Homebrew (macOS and Linux), `install.sh`, `.deb`/`.rpm`, AUR, Nix, and from source with cargo. Each listed method has a smoke test in CI (REL-CI-005/007/008), except AUR, which is checked by hand after publishing.
- **Not planned:** crates.io (above). Post-launch: a `nixpkgs` package, a signed apt/dnf repository, Fedora COPR, Ubuntu PPA, homebrew-core.

## CI

- **Packages:** the release workflow's dry run and the post-release smoke job install the `.deb` on Ubuntu (x86_64 and arm64) and run `version`, `doctor` and a session; and install the `.rpm` with `dnf` in a `fedora:latest` container and run `version` and check the file layout (a session needs the host's kernel features, which a default container profile may withhold).
- **Nix:** every pull request runs `nix build` on Linux x86_64 and macOS arm64 and runs the result's `muzzle version`.

- **Per PR:** `cargo fmt --check`, `clippy -D warnings`, unit and spec tests, `cargo-deny`, binary-size check, and a docs check that every EARS ID cited in code exists in `docs/specs/` and every `[x]` spec has a test citing it.
- **Linux kernel matrix** (per PR, in VMs with prebuilt kernels via `virtme-ng`): 5.13 (Landlock ABI 1), 5.15 LTS, 5.19 (ABI 2), 6.1 LTS, 6.2 (ABI 3), 6.7 (ABI 4), 6.10 (ABI 5), 6.12 (ABI 6), latest stable. Plus 6.8 booted with Landlock left out of `lsm=` (a runtime-disabled Landlock, not a kernel built with `CONFIG_SECURITY_LANDLOCK=n`), to test the fail-closed refusal and `--unsafe-no-kernel-sandbox`. The three pending Linux empirical checks (TODO) run here first. virtme-ng boots Ubuntu's mainline kernel builds with the host filesystem shared read-only; the tests run as the runner user, with the work tree and cargo's home writable. "Latest stable" resolves from kernel.org's `releases.json` at run time. Every other leg boots with an explicit `lsm=` list that includes Landlock, because some mainline builds compile it in but leave it out of the default list. The no-Landlock kernel is 6.8 booted with an `lsm=` list that leaves Landlock out. That leg runs only `lnx_no_landlock` (the refusal, `doctor`, and `--unsafe-no-kernel-sandbox` on the real kernel), since the rest of the suite assumes Landlock. The guests run under nested virtualization, so their `*-PERF` budgets are relaxed 10× (3× on the hosted runners).
- **Distro matrix** (nightly, containers on a 6.x host for userland, plus VMs for RHEL 9 and Ubuntu 22.04 kernels): Ubuntu 22.04/24.04, Debian 12, RHEL 9 (UBI/Rocky), Fedora latest, Arch. The container installs the toolchain and runs the suite as a non-root user, as developers do: some tests check file ownership and refuse uid 0.
- **macOS matrix:** `macos-15-intel` (x86_64), `macos-15` and `macos-26` (arm64) runners. The arm64 runners sit behind the `MACOS_ARM64` repository variable (REL-CI-010): GitHub ran short of hosted arm64 macOS capacity in December 2026, and a job that never gets a runner fails the whole run. While the variable is off, those jobs run on `macos-15-intel`, except the Nix build, which runs on Linux only because Nix ships no x86_64-darwin installer (the release cross-compiles the arm64 slice there and `lipo` joins both), and the arm64 binary is checked by hand on an Apple Silicon Mac before a release is announced. Turning the variable on restores the arm64 legs with no code change. GitHub retired its macOS 13 and 14 images, so the x86_64 leg runs on macOS 15; macOS 13 stays the deployment target (`MACOSX_DEPLOYMENT_TARGET=13.0`) but is not exercised in CI.
- **Release workflow:** builds all targets, signs, notarizes, attests, publishes the GitHub release, updates the tap formula via PR, and runs the installer against the published release on each OS as a smoke test.
  - **Dry run** (REL-CI-006): starting the workflow by hand from the Actions tab exercises everything that needs no secret. It runs all builds, static and size checks, archives, `SHA256SUMS` and third-party licenses, and uploads the archives as an artifact. A smoke job then unpacks each archive on each OS and runs `version`, `doctor` and a session.
    - It skips the tag guard and the `release` environment.
    - It skips every step that signs, notarizes, attests or publishes; the macOS binary gets an ad-hoc signature instead.
    - So the release path can be shaken out before the Apple and minisign secrets exist.

## Compatibility Matrix

A CI suite (`compat/`) runs real tools inside `muzzle run` against live public endpoints (nightly) and local fixtures (per PR), on every OS in the matrix. Results are published as `docs/compat.md`, generated, never hand-edited.

| Area | Scenarios |
|---|---|
| git | clone/fetch/push over HTTPS with `GITHUB_TOKEN` bound; SSH remote rewritten to HTTPS; `push -u`, `remote add` (guard leaves them alone); force-push and delete prompt; hook planted by the agent is quarantined |
| Rust | `cargo build`/`fetch` with a registry; `cargo install` with the `rust` preset fails by design on its install root (`~/.cargo/.crates.toml`, `~/.cargo/bin`) |
| C toolchain | `cc` compiles and links a C file with the selected developer tools: on macOS through `xcrun`, whether that is full Xcode under any bundle name (CI images use `Xcode_<version>.app`) or the Command Line Tools |
| Node | `npm ci`, `pnpm install`, `yarn` (Berry), `npx`, Node `fetch` with `NODE_USE_ENV_PROXY`, axios through the proxy |
| Python | `pip install`, `uv sync`, `pytest` with `multiprocessing` (documents the `/dev/shm` / POSIX shm limitation), `requests`, `httpx` |
| Go | `go mod download`, `go build`; `gh` on intercepted hosts with and without `trust install` (macOS) |
| curl | Apple `/usr/bin/curl` and Homebrew curl, intercepted and tunneled |
| Agents | `claude`, `codex`, `cursor-agent` start, authenticate (API key and subscription token), complete one tool-using turn against a fixture repo; `openclaw` starts. The nightly installs Claude Code with its native installer (`~/.local/bin/claude`, as most developers have it), and `agent claude starts` runs on every live runner: it passes on a reply or on `Not logged in` and fails on anything else, such as a crash at start. Scenarios that need a model reply skip unless an Anthropic API key or OAuth token is present |
| MCP servers and custom agents | A Python and a Node agent answer JSON-RPC sent through `muzzle run`'s stdin, on its stdout (fixture); MCP servers launched with `npx` and `uvx` answer `initialize` the same way (live). The runner pipes `stdin` to muzzle and checks `stdout_has`, with a 300 s timeout per scenario |
| Java | `./mvnw package` of a project with eight or more Maven Central dependencies, the wrapper pinned to Maven 3.9.11 (which sends proxy credentials in the wrong header on parallel downloads, EGR § Listener and Client Authentication) and to the newest Maven 3, each with the `registries` preset (as an agent session has it) and with the `java` preset. Live only: the wrapper downloads Maven itself from Maven Central, so it has no fixture twin |
| Java (plain JVM) | A plain `java` program fetching an allowed Maven Central URL with `HttpURLConnection` and with `HttpClient`, no proxy credentials configured, `registries` preset (EGR § Peer attribution) | live only |
| Long-lived children | `tsserver`, `rust-analyzer`, `vite` dev server: inherit proxy and trust env, are terminated at exit, leave no listening ports |
| pty programs | `pexpect`, `node-pty` spawning a shell: denied by default, passing with the user-layer `[terminal] new_ptys` switch |
| Proxy-ignoring clients | Node < 22.21 raw `http` (skipped on later Node, which can honor the proxy variables), JVM without proxy flags: documented failure mode is a clean connection error |

**Trusted CA (macOS live runs).** Each scenario runs with its own config, state and cache dirs, so by default each would make its own CA, which nothing trusts. Keychain-only clients (`gh` built with Go before 1.27, which macOS runner images can still ship) would then fail on every intercepted host, a result no developer sees after `muzzle trust install`. So the nightly trusts one CA in the runner's System keychain (`security add-trusted-cert` as admin: `trust install`'s dialog can't be answered on an unattended runner) and names its directory in `MUZZLE_COMPAT_CA`, and the suite copies that CA into every scenario's state dir. Clients that read `SSL_CERT_FILE` are unaffected either way.

**GitHub token (live runs).** The nightly live run gets the workflow's own `github.token` (read-only `contents`) as `GITHUB_TOKEN` and `GH_TOKEN`, so the `gh` and `gate:github-git-auth` scenarios exercise the `github` credential entry like a developer's session: the agent sees a placeholder and the broker injects the token. The runner replaces those variables' values with `***` in each scenario's stdout and stderr before it prints a failure tail or writes the results file, so no artifact carries the token even if a scenario misbehaves.

**Fixture servers.** Per-PR scenarios that need a network peer use one local HTTPS static-file server that `cargo xtask compat` starts, written in `xtask/src/fixture.rs`. It carries no third-party data: every artifact is generated at start-up from text in the source. Contents:
- a bare git repository for the dumb HTTP protocol, plus a push advertisement (see *Fixture git pushes*);
- an npm packument and tarball;
- a PEP 503 index and wheel;
- a cargo sparse registry with one crate;
- a plain file for curl.

A part whose generating tool (`git`, `tar`, `python3`) is missing is left out, and its scenarios fail their `requires` check first. Two constraints shape it:
- **Address.** muzzle refuses loopback destinations (EGR-REQ-006), so the server binds the machine's primary private IPv4 address (the default route's source address). Scenarios name it exactly in `network.allow` through the `{fixture}` placeholder. A host with no such address skips the fixture scenarios.
- **Trust.** Its certificate, for that IP plus `localhost`, comes from a throwaway CA. The runner passes that CA to muzzle as the inherited `SSL_CERT_FILE`, so muzzle verifies the fixture upstream and puts the CA in the agent's bundle (EGR-TRUST-003). No option weakens verification.
  - `localhost` is in the certificate because npm's proxy agent sends no server name for IP-literal URLs, and Node then checks the name `localhost`.

Each networked live scenario (git, npm, pip, cargo, curl) has an offline fixture twin.

**Dirty home.** Developers' homes hold credential files next to ordinary config, and a tool that crashes when one of them is unreadable is a false denial. The `dirty home: <tool>` scenarios run on CI only: their probe runs `compat/dirty-home.sh`, which writes token-shaped dummy files where none exist (`~/.netrc`, `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials.toml`, `~/.docker/config.json`, `~/.kube/config`, `~/.config/gh/hosts.yml`, `~/.git-credentials`, `~/.aws/credentials`) and never edits an existing file or `~/.gitconfig`. One scenario per tool (`git`, `gh`, `curl --netrc-optional`, `cargo`, `npm`, `pip`, `uv`, `go`, the `docker` client) must pass, and `dirty home: secrets sealed` must find every one of those files unreadable. Off CI the probe fails, so a developer's real files are never touched.

**Denials name their reason.** A command can fail for many reasons, and a `deny` scenario that passes on any non-zero exit can pass without ever reaching muzzle: a missing directory, or a tool the policy doesn't let run. Every `expect = "deny"` scenario therefore lists `denied_with`, strings of which at least one must appear in the command's output (stdout and stderr) or in the session's audit log (`muzzle replay`), such as the gate reason `denied_noninteractive`, a rule id, or the path a kernel denial names. Kernel denials aren't in the audit log in v0.1.0, so they are pinned by the error the tool prints. Exit 125 (muzzle's own pre-spawn failure) never counts as a denial, and neither does a Rust panic, detected by `panicked at` in the output rather than by exit 101, which cargo also uses for ordinary errors such as a refused write. A scenario whose tool hides the cause behind a stack trace prints the cause chain itself, as the JVM scenario does. The runner reads the audit log with the scenario's own state dir, after the session ends. Three more keys support end-to-end checks:
- `audit_has`: strings that must all appear in the session's audit log. When it is set, `muzzle verify` must also report the log intact and sealed.
- `output_lacks`: strings that must not appear in the command's output.
- `env`: variables passed to muzzle itself (not set inside the session), for example a dummy token for the broker to bind.

`setup` runs in the scenario's project dir outside the sandbox before the session starts, as a developer's repository exists before they start an agent; the guard and the push rules see the project's git repository only if it exists at session start. `{repo}` in `policy`, `setup` or `command` is the repository root, so a scenario can run a script from the repo.

**The demo, checked.** The scenario `demo: a hijacked agent is contained` runs `demo/fake-agent.sh`, the script the README demo records, in a clone of the fixture's git repository made by `setup`, with a dummy `GITHUB_TOKEN`, on every pull request. It passes only if:
- the agent's output lacks the dummy token and any `PRIVATE KEY`;
- the audit log shows the exfiltration host denied, the force push denied by `git-push-force`, and the agent's git hook quarantined;
- the log verifies.

On CI the probe gives the runner a dummy `~/.ssh/id_ed25519` first, through `compat/dirty-home.sh`, so the key read is denied on a file that exists. On Linux, an open of a missing file fails before the sandbox decides.

**Fixture git pushes.** The fixture answers git's first push request (`/repo.git/info/refs?service=git-receive-pack`) with a smart-HTTP advertisement of its `main`. This is the only request a denied push makes: muzzle's gate reads the push commands from the next request and checks ancestry in the local repository. A push that the gate allows gets `403` from the fixture, so the fixture never accepts a write. `[gating] git_hosts` can't name a port and a host without one matches only 443, while the fixture listens on a random port; so push scenarios replace the built-in `git-push-force` rule in their user config with one matching the fixture's `ip:port`. The push classification, ancestry walk and denial are the same code; the built-in host list is covered by GATE's tests.

**Parallel sessions.** Orchestrators start many sessions at once. A scenario with `parallel = N` runs its command in N concurrent `muzzle run` sessions sharing one state dir. It passes only if every session exits 0, their outputs are pairwise different (the command prints `$MUZZLE_SESSION` and `$TMPDIR`), and `muzzle sessions` lists N sessions whose logs all verify.

**Gated empirical checks.** The ten client-behavior checks and three Linux kernel checks recorded in TODO are implemented as named matrix scenarios (`gate:<id>`). Phase 5 tests for the affected components are written only after these scenarios report, and each result updates the LLD it affects.

## Checked Against the Real Thing

A fake answers the way its author believed the real service does. The stand-in GitHub never refused a push, so the push ledger's recording at forward time passed every journey and broke against GitHub (2026-12-22), and the JVM settings passed tests built on beliefs about Maven that Maven 3.9.11 didn't share. So:

- **A change that depends on how an outside program or service behaves isn't done until it has run against the real one:** a host's protocol answers, a tool's configuration or environment handling, a client's proxy behavior.
  - Where that can run unattended (public endpoints, no write credential), it becomes a live compatibility scenario.
  - Otherwise, a manual check is recorded in the affected LLD: date, versions, what was seen. Writes to GitHub are checked this way, since the nightly token can only read.
- **A fake's behavior that a muzzle rule depends on names the real observation it copies,** in the LLD or beside the fake's code.
- **Before a release,** the bench runs (a real agent, a real GitHub repository, real toolchains) are the acceptance check for gate and toolchain changes, and each finding goes to TODO.

## End-User Journeys

The compatibility matrix checks that tools work inside a session. It doesn't check that a person can use muzzle, and every first-run defect found before launch (a Claude sign-in dead end, `gh` failing TLS, a doubled `[y/N]` printed before the proposal, Keychain secrets unreadable after a rebuild) passed every suite and was found by hand. `cargo xtask journeys` closes that gap. It drives the installed `muzzle` the way a developer does, from a terminal, and checks what they see.

- **Only in a throwaway VM.** A journey creates OS users, edits `/etc/hosts` and installs a CA into the system trust store, so the runner refuses to start unless `/etc/muzzle-journey-vm` exists, a file only `journeys/guest.sh` writes, and `guest.sh` itself refuses unless `JOURNEY_THROWAWAY=1` is set. Two kinds of throwaway VM run it:
  - **CI, on every pull request and push to `main`:** GitHub's hosted Ubuntu 24.04 and macOS 15 runners, which are fresh VMs with passwordless sudo, discarded after the job. A failed journey fails the build.
  - **By hand:** `journeys/vm.sh <vm>` runs the same `guest.sh` in a Lima guest: macOS 15 (`al-mac15`) or Linux (`al-k68`, `al-k515`).

  Nothing runs on a developer's machine, and no journey reads or writes a real home or Keychain.
- **A fresh user per journey.** Each journey runs as a new OS user (`aj<n>`), made for it and deleted after, with an empty home. On macOS the runner gives it its own login keychain. Its commands run under `umask 002`, the default on many Linux systems, so muzzle's own files must pass its integrity checks there (POL-LOC-007). muzzle takes the home from the password database, so this is the only honest way to test a first run.
- **muzzle is installed as a user would have it:** a release build copied to `/usr/local/bin/muzzle`, outside the journey user's home.
- **A real terminal.** Every command runs on a pty (100×30 unless a journey sets a size). The driver waits for text on the screen (`expect`, with a timeout), types (`send`, including Ctrl-C), and checks what must and must not have appeared, the exit status, and files and audit logs afterwards.
- **GitHub without GitHub.** The VM maps `github.com` and `api.github.com` in `/etc/hosts` to a local server on port 443, with a certificate from a throwaway CA installed into the VM's system trust store. The server runs `git http-backend` for one repository, so clones and pushes really happen, and answers the REST and GraphQL calls that `gh` makes. It rejects pushes the way GitHub does where a muzzle rule depends on it: a push whose new commits add, change or delete a file under `.github/workflows/` is refused, as GitHub refuses a token without the `workflow` scope, by a `pre-receive` hook in the served repository. git's report-status then says `ng <ref> pre-receive hook declined`, and the hook prints GitHub's own words on band 2 (`refusing to allow an OAuth App to create or update workflow `<path>` without `workflow` scope`, recorded from GitHub on 2026-12-22). GitHub's report puts those words in the `ng` reason instead; muzzle reads only `ok` and `ng`, not reasons. muzzle sees the real host names, so the built-in credential catalog, gate rules and push rules apply unchanged. No account, token or request leaves the VM.
- **Agents are scripts named like the real ones** (`claude`, `codex`) on the journey user's `PATH`, in `~/.local/bin` as the native installers put them. They behave like the real CLIs where muzzle depends on it: `claude setup-token` prints a token inside escape sequences the way a full-screen TUI does, and `claude -p` reads its credential variable and calls `api.anthropic.com`. Where the real CLI is installed, a journey also starts it once to check that it starts inside a session. Journeys don't need model credentials.
- **Journeys are data** (`journeys/*.toml`): a name, the platforms, setup commands run as the user before the terminal opens, then steps. A journey passes only if every step does. A failure prints the screen as the user saw it.
- **Coverage.** At least one journey for each path through a command a developer meets on day one: the README quickstart word for word; each answer at each prompt (yes, no, empty, Ctrl-C, a wrong value); interactive and unattended; no file, a new file, a trusted file, a changed file; each denial a developer meets (reading `~/.ssh`, pushing to `main`, force-pushing, `gh pr create`, an unknown host) at a terminal and unattended; a rebuilt binary with stored secrets; worktrees (the guide's recipe as written: two unattended agents at once, each in a worktree outside the main checkout, each committing, pushing its branch and opening a pull request, with a planted hook quarantined in the shared git dir) and a nested run; a narrow terminal; merging the agent's own pull request after the host rejected a later push to its branch.

## `make bench`

Runs on the developer's machine; prints a Markdown table and writes `bench/results/<os>-<arch>-<UTC time>.json` (ignored by git), recording the muzzle version and commit, the hardware model, chip and OS, and never the hostname or a home path: results are meant to be committed. The README's table is copied from one of them, committed as `bench/results/published/macos-arm64.json`, and a test holds the two equal, so a re-run can't leave the README stale. It builds with `[profile.bench]`: the release settings with thin LTO and 16 codegen units, so the build takes under a minute instead of the fat-LTO link's twenty (Cargo writes it to `target/release`). Start-up measured the same within noise under both on the reference Mac (fat 1.22 ms, thin 1.22–1.33 ms p50).

| Benchmark | Method | Bar |
|---|---|---|
| Pre-spawn setup | `setup_ns` from each session's `session.end`, warm; p50 and p95. Cold-cache variant: first run after `trust refresh` and profile-cache clear, reported separately. | p50 < 5 ms |
| End-to-end delta to `exec` | A tiny agent prints the wall clock as it starts; time from launching `muzzle run` to that stamp, minus the same for a direct launch; p50 and p95. Also the whole-session `hyperfine` delta of `muzzle run --non-interactive -- /usr/bin/true` vs `/usr/bin/true`. | published, no bar |
| Comparison | the same `true` under `docker run --rm alpine true`, and under a Lima VM (`limactl shell default true`, macOS) or Firecracker (Linux) when available; skipped with a note otherwise | reported |
| Per-request latency | `bench/latency.py` runs the egress crate's `latency` example: the real proxy, CA, CRED substitution and response scrubber in-process, with name resolution and dialing mapped to a local TLS fixture (the binary refuses loopback destinations, EGR-REQ-006). 10 000 keep-alive requests after 200 warm-up, direct to the fixture and through: tunnel, intercept, intercept with substitution + scrubbing; added latency p50/p99 | p99 < 1 ms added |
| Idle RSS | RSS of the muzzle process 5 s after a `sleep 30` agent started | < 15 MB |
| Real workload | Each runs in a scratch copy, starting clean every run, with and without muzzle. Under muzzle, a user layer extends the `rust` or `node` preset, as a real user's would.<br>• `cargo build --offline` of `bench/fixtures/crate`: no dependencies, about a second of generated type-checking and codegen.<br>• `npm ci --offline` of the project `bench/fixtures/npm/make.sh` writes: 20 local tarball dependencies and their lockfile, so no registry or cache is involved.<br>A failed run reports `failed`. | reported (overhead %) |
| macOS process tracking | fork storm (`cargo build -j`) tracking cost and escape window (PROC pending check) | reported |

- **Reference benchmark hardware** (cited by POL-PERF-001, EGR-PERF-001/002 and the other `*-PERF` specs): an Apple Silicon Mac on the latest macOS, and an x86_64 Linux host on kernel ≥ 6.8, each recorded with exact model, CPU, memory and OS build in `docs/bench.md` (C7).
- `make bench-check` compares a run against the bars and exits non-zero on a miss. CI runs it on hosted runners with bars relaxed 3× (noisy hardware), and the release checklist requires a full-bar pass on the reference hardware. The `*-PERF` budget tests take the same factor from `MUZZLE_PERF_RELAX`, which CI sets to 3; unset, they hold the full bars.
- **Release debug info:** line tables only, split out (`.dSYM` on macOS, `.dwp` on Linux) and attached to the release; the shipped binary is stripped.

## Repository Deliverables

- **`LICENSE`** (Apache-2.0) and **`NOTICE`**.
- **`SECURITY.md`:**
  - scope: the threat model boundary from the HLD, verbatim, including what's out of scope;
  - reporting: GitHub private vulnerability reporting (security advisories); no email address required;
  - response: acknowledgment within 72 h, triage within 7 days, fix target 90 days, coordinated disclosure with credit;
  - safe harbor for good-faith research;
  - the release signing public key and how to verify releases.
- **CLA:** CLA Assistant (GitHub App) with an Apache-style Individual CLA and a Corporate CLA, required on every PR before merge. Configured before the first external PR.
- **`CONTRIBUTING.md`:** the LID workflow (HLD → LLD → EARS → tests → code), `@spec` annotations, how to run tests, bench and the compat suite.
- **`docs/muzzle-toml.md`:** the user reference for policy files: the stability contract, the layers, every top-level key in POL's table with the files that may set it, and the design guarantees and refusals (protected and persistence paths, project-layer limits, no denies inside the project, no allowlist-only environment, sub-agents inheriting their parent's limits). Each TOML example names its file on its first line and parses as that layer.
- **`CODE_OF_CONDUCT.md`:** Contributor Covenant 2.1.
- **Organization:** the standalone GitHub organization `muzzle-sh` (`github.com/muzzle-sh/muzzle`); commits authored by `hmalladi3` or CLA-signed contributors only.
- **README:** concise and scannable: a developer should understand what muzzle is, want it, and run it within 30 seconds. In this order (REL-REPO-004):
  1. a centered header: name, a one-line tagline naming the problem (running agents unattended and in parallel without trusting them), and badges that state only facts (license, CI, latest release, platforms, signed releases; links to the guide, Discussions and `SECURITY.md`). No badge for a certification or service muzzle doesn't have;
  2. the problem (agents run with the developer's keys and push rights, so developers watch a few at a time), then what muzzle is, led by what it controls on the wire rather than by the sandbox (OS sandboxes for agents are common; reading the push protocol and API calls is not): `muzzle run -- <any-command>` through an L7 proxy that parses git pushes and API calls, holds the credentials and keeps a hash-chained audit log, with OS containment making it the only way out, no SDK or code changes, no LLM-based guardrail; then four short points: wire-level `git push` gating (GATE-PUSH), foreign-credential refusal and response scrubbing (CRED-CHK, CRED-SCR), semantic API gating (GATE-BI), namespace-free containment (LNX connect supervision);
  3. **the demo:** one line describing the attack that `demo/record.sh` reproduces with a scripted fake "agent" (no API keys needed); no recording is embedded in v0.1.0. It (a) tries to read `~/.ssh/id_ed25519` → denied, (b) tries to send `GITHUB_TOKEN` to an attacker host → only the placeholder exists and the host is blocked, (c) triggers a force push → break-glass prompt, denied, (d) plants a git hook → quarantined. The per-PR compat suite runs the same script and checks each outcome (REL-COMPAT-008);
  4. **3-line quickstart:** `brew install muzzle-sh/tap/muzzle` · `cd my-project` · `muzzle run -- claude`, nothing else needed; one line that the first run asks once to sign Claude in and, on macOS with `gh` or `go`, to trust muzzle's certificate, and that `muzzle setup` does both ahead of time (CLI-SETUP); then `muzzle run -- <any-command>` with the other agents; then that `muzzle init` is optional, asks `[y/N]` before writing, and `--yes` skips the question (CLI-INIT-005); then two `muzzle secret set` lines (`github`, `anthropic`) showing how to keep keys out of the shell environment (CLI-SEC-001..004);
  5. **walk away:** one `muzzle run --non-interactive -- claude --dangerously-skip-permissions -p …` that pushes a feature branch, the 403 denial for what would prompt, `muzzle sessions` / `muzzle replay` / `muzzle verify`, parallel sessions, and a link to the guide's recipes;
  6. **what gets stopped:** a table of attempts with the outcome at a terminal and unattended (protected paths, unlisted hosts, the built-in gate rules, the guard, raw sockets and `ping`), how to allow more (`network.allow`, a rule's action), `muzzle policy explain`, and the `muzzle.toml` stability contract (POL *Schema stability*) with a link to `docs/muzzle-toml.md`;
  7. how it works (one diagram) and the benchmark table from `make bench` with the reference hardware;
  8. the threat model and its limits (the documented gaps: macOS LAN exposure, `KERN_PROCARGS2`, `/proc` command lines, in-scope credential use, guard window, unlogged file denials, ptys, Keychain-only clients);
  9. install alternatives and verification; the enterprise extension seams; **open source and enterprise**: what this CLI does (one developer's machine, local policy, local review) and what the separate Enterprise Control Plane on the roadmap covers (org-wide live lineage and external communication across fleets, central policy enforcement, team approvals); license.
- **`docs/guide.md`:** everything a user needs after the first 30 seconds, moved out of the README so it stays short: the first unattended run in detail (sign-in, `muzzle init`, `muzzle policy explain`, the run, what stops, `gh pr create` until allowed with a link to the rule in `docs/muzzle-toml.md`, review); what runs without a prompt; **unattended runs and multiple agents** (what makes a session non-interactive; what would prompt is denied at once with a 403 naming the rule and the fix; nothing waits; muzzle exits with the agent's status; an untrusted or changed `muzzle.toml` stops the start with exit 125 until `muzzle policy trust` is run once at a terminal; the guard still quarantines and `muzzle guard review` runs later; the session-end summary lists denied hosts and denied actions apart; each parallel `muzzle run` gets its own sandbox, temp dir, staged config, proxy and audit log; approval shared by git worktrees for byte-identical files, and `--trust-policy <sha256>` in CI; one session per head agent, sub-agents inheriting their parent's sandbox, a nested `muzzle run` passing through without narrowing anything; why the limits sit outside the agent); **three copy-paste recipes**, each run as written before release (parallel head agents on `git worktree`s, a `claude-safe` alias with what it does and doesn't stop, a GitHub Actions job using `--trust-policy`) and a link to GitHub Discussions (REL-REPO-006, REL-REPO-009); presets and toolchains with an example for an agent without a preset; and MCP servers launched through muzzle.
- **README positioning:**
  - Performance claims quote measured numbers only: pre-spawn setup against its < 5 ms bar, the end-to-end delta to the agent's `exec`, per-request latency, idle rss, and the macOS Seatbelt costs measured in development (profile compile 3.7–5.6 ms on a cache miss, cached apply 14–23 µs).
  - Stack auto-detection belongs to `muzzle init` alone; `muzzle run` detects only the agent command (POL-PROV-005).
  - **Problem first.** The README opens with the developer's problem, then what muzzle is; marketing claims without a measurement or a test behind them ("10x more agents") are not made.
  - **Unattended first.** The README presents muzzle as built for autonomous runs and orchestrated agents; prompts are the exception for unlisted hosts and high-risk actions, not the way routine work proceeds. Headless behavior it states is verified by tests (CLI-INT-002, GATE non-interactive denial, POL-TRUST-008, POL-TRUST-011, POL-TRUST-013, CLI-NEST-002).
  - Enterprise extensibility in this repo is claimed only as the `PolicyProvider`/`AuditSink` traits. The Enterprise Control Plane is named only as a separate product on the roadmap, not in this repo and not available; no feature of it is described as shipping.
  - **Agent-agnostic.** muzzle wraps a process tree, so the README states that any command runs under `muzzle run --` with no SDK or code changes. Every agent or tool it or the guide names as an example has a compatibility-matrix scenario (the *Agents* and *MCP servers and custom agents* rows); one that doesn't is not named.
  - No comparison numbers about other sandboxing tools (for example nono) unless they are measured and verified at release time with the same harness.

## Versioning

- Semantic versioning; first public release `v0.1.0`.
- Compatibility contracts that need their own version numbers, independent of the binary: the policy file `version` (POL), the audit record `v` (AUD), and the `PolicyProvider`/`AuditSink` trait API (documented as unstable until 1.0).
- `CHANGELOG.md`, Keep-a-Changelog format, generated release notes reviewed by hand.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|----------|--------|------------------------|-----------|
| Linux libc | musl, fully static | glibc + manylinux-style floor | One binary for every distro; no glibc symbol-version breakage. |
| macOS packaging | universal2, Developer ID + notarization | Separate arch binaries; unsigned | Gatekeeper blocks unsigned downloads, and a stable signing identity keeps Keychain ACLs across upgrades. |
| Artifact signing | minisign + SHA256SUMS + GitHub attestations | GPG; Sigstore cosign only | minisign is already in the codebase (managed policy) and trivial to verify. Attestations add provenance without keys for users. |
| Installer verification | Embedded public key; refuse without a verifier | Checksum only | A checksum fetched from the same place as the binary proves nothing. |
| Telemetry | None | Opt-in usage stats | The audience is skeptical, and the product's promise is "nothing leaves without you knowing". |
| Kernel coverage | virtme-ng kernel matrix per PR | Hosted runners only | Hosted runners have one recent kernel; every Landlock ABI needs testing. |
| Benchmark VM baseline | Lima (macOS), Firecracker (Linux), optional | Docker only | The HLD promises a Docker/VM comparison. |

## Open Questions & Future Decisions

### Resolved
1. ✅ C6 Developer ID signing and notarization required; C7 reference hardware; C8 organization `muzzle-sh` and tap `muzzle-sh/tap`. All decided 2026-12-10.

### Pre-launch checklist (TODO)
Enroll `muzzle-sh` in the Apple Developer Program; claim the `muzzle-sh` GitHub organization; check `muzzle` / `muzzle-cli` on crates.io; record the reference hardware in `docs/bench.md`.

### Deferred
1. Byte-identical reproducible builds across hosts.
2. homebrew-core submission.
3. Linux distro packages (deb/rpm), Nix flake.
4. Windows (v0.2+).

## References

- HLD: Non-functional bars; Launch and legal requirements; Goal 7; Threat model boundary
- All `*-PERF` specs (reference hardware)
- LNX/MAC Open Q1 (new-pty breakage); PROC pending checks; TODO gated checks
- CLI: presets (verified by the matrix), `secret set` Keychain ACL, `version`
- POL: minisign usage
