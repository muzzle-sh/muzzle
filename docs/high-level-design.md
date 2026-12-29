# High-Level Design: muzzle

## Problem

Developers now run autonomous AI coding agents (`claude`, `codex`, `cursor-agent`, custom Python/Node MCP scripts) directly on their work laptops with the developer's full ambient authority: every file in `$HOME`, SSH keys, cloud credentials, browser profiles, password stores, and unrestricted outbound network. One prompt injection (a poisoned README, issue, web page, or MCP tool response) can turn the agent into an exfiltration or destruction tool.

Existing mitigations don't fit how developers work:
- **Docker/VM sandboxes** are heavy (seconds to start, a daemon to run, often root), break toolchain ergonomics, and frequently need procurement or InfoSec approval.
- **Agent-internal permission prompts** live inside the process being defended. A compromised agent holds the raw secrets in its own memory and environment.
- **Nothing gives per-destination credential binding.** A GitHub token held by the agent can be sent to any host.

## Approach

A single self-contained static binary wraps any agent with a one-word prefix (`muzzle run -- <command>`) and places it in an OS-native sandbox:

1. **OS-level containment.** The filesystem is limited to the project directory plus the toolchains it needs, and credential stores are denied. When the project is a linked `git worktree`, its repository's shared git directory counts as part of the project, guarded like a checkout's own `.git`; one agent per worktree is a supported way to run many agents on one repository. Network egress is forced through muzzle's own inspection layer, with no direct sockets, raw DNS, or local service escapes.
2. **Out-of-process credentials.** The agent only ever sees placeholder secrets. muzzle swaps in the real credential at the network boundary, and only when the request goes to that credential's bound destination.
3. **Action-level guardrails with break-glass, without babysitting.** Routine work never asks: package registries, the agent's API, and on the project's own repositories pushes (to `main` too, and force pushes of the agent's own branches), pull requests and their merges, comments and reviews go through. Rewriting `main` and creating gists are refused outright: neither is routine, and a prompt for them is only fatigue. Other destructive actions and writes outside the project's repositories are paused, not crashed: the developer gets an instant prompt (approve once, for the session, or deny) in the session's terminal and in `muzzle dash`, whichever answers first, and an unattended session with no dash watching denies them. A host that isn't allowed is denied at once with a clear error and listed at session end; asking about unknown hosts is an opt-in.
4. **Tamper-evident audit.** Every policy decision is recorded per session, can be replayed offline, and can be exported with secrets redacted.
**Primary use: unattended runs and many agents.** muzzle is built first for agents that run without a person watching each step: an autonomous run, or an orchestrator launching workers and sub-agents in parallel. It is not a shell wrapper that asks about every command. Each `muzzle run` is its own session with kernel containment, per-session staged config, placeholder credentials and a sealed audit log. Presets and the policy's allowlist let routine work (model APIs, package registries, git) run with no prompts. Prompts are the exception, for unlisted hosts and high-risk actions. A session without a terminal fails closed: what would prompt is denied at once with a reason the agent can read, nothing waits for input, and the developer reviews afterwards with `muzzle sessions`, `muzzle replay` and `muzzle guard review`. The exception is a running `muzzle dash`: while one is connected, such a prompt waits in the dash's inbox instead (up to a longer timeout, 300 s by default), so ten background agents need one window, not ten terminals.

5. **Extension seams for an enterprise layer.** Two traits in `sandbox-core` — `PolicyProvider` (where policy comes from) and `AuditSink` (where audit events go) — with default local-file implementations in v1. A future closed-source control plane supplies its own implementations without touching core CLI code.
6. **One local view of every session (`muzzle dash`).** A terminal dashboard lists every muzzled session on the machine, whatever the agent (Claude Code, Codex, a script): its name and purpose, whether it needs attention, is working or is idle, what it was denied and what the guard blocked. It holds one approval inbox for all of them, and it is where sessions are run from: start a session, attach to its terminal to work with the agent, detach back to the list, stop it. It sees only what muzzle itself observes (requests, processes, guard events) and, while attached, the terminal the person is looking at; it never reads the agent's transcript and never types into an agent on its own: only the person at the attached terminal does. It sits next to agent-specific views such as `claude agents`: people use either, both or neither.

## Target Users

- **Individual engineers at large companies and frontier AI labs** who want to run coding agents safely on a work laptop today, without filing a procurement or InfoSec ticket. They need install-to-protected in under 60 seconds, no daemon, no root, and no broken `git`/`cargo`/`npm`/`pip`.
- **Developers running agents unattended or in parallel** (background runs, orchestrators that spawn worker agents and sub-agents), who need each run contained and auditable without anyone answering prompts.
- **Security-minded OSS developers and skeptical reviewers** (the Hacker News audience) who will read the code, run `make bench`, and try to break the sandbox. They need verifiable claims, a fail-closed posture, and a credible `SECURITY.md`.
- **(Indirect) Platform/security teams**, who are not served by v1 but must find a clean seam to manage muzzle centrally later.

## Goals

1. **Drop-in wrapping**: any agent runs under `muzzle run -- <cmd>` with zero source changes. `muzzle init` auto-detects the environment and writes a working policy for popular agents in under 30 s.
2. **Blast-radius containment**: by default, filesystem access is limited to the project directory plus required toolchains, credential directories are denied, and all egress goes through muzzle. Toolchains need no per-language setup: muzzle opens, read-only, the install roots behind the developer's `PATH`, gives every package cache a per-session location, and allows the common package registries and read-only toolchain download hosts (release assets, vulnerability databases). Presets only add caches that persist between sessions.
3. **Credential isolation**: the agent process never holds real secrets in memory or env. Each real secret is injected only for requests to its bound destination. Standard runtimes (Python, Node, Go, Rust, Git) trust the inspection proxy automatically.
4. **Exfiltration and destruction guardrails**: covert channels (unauthorized DNS, raw sockets) are blocked. Read and write/destructive actions are distinguished. Interactive break-glass approval never crashes the agent session.
5. **Deterministic audit**: each session produces a tamper-evident log, and `muzzle replay <id>` plus sanitized export work fully offline.
6. **Enterprise-ready extension points**: muzzle can load signed, externally managed policy, and its audit-sink interface lets an external system consume events, with no change to the OSS CLI interface.
7. **Toolchain compatibility**: `git`, `cargo`, `npm`, `pip`, `pytest` and `curl` keep working inside allowed boundaries. This includes long-lived child processes (language servers, dev servers, build workers), which inherit the proxy and trust environment automatically and are cleanly terminated as a process group on exit, leaving no orphans holding ports.
8. **One window for many agents**: with `muzzle dash` open, a developer sees which of their running sessions needs them and answers its prompt with one key, without finding its terminal; starts a new session, attaches to any session's terminal and detaches again without stopping it, and stops one, all from the same window. Only a person can answer: no agent and no MCP tool can approve.

### Non-functional bars

| Bar | Target |
|---|---|
| Wrapper start-up overhead | muzzle's own pre-spawn setup (from `run` orchestration start, after process load and the password-database lookup, to the agent's spawn) < 5 ms at p50, warm: imperceptible next to the agent's own start, and loose enough that simpler code wins over sub-millisecond gains. The full end-to-end delta to the agent's `exec` (which also counts loading the binary, the password-database lookup and the second process launch every wrapper pays) is published next to it, not hidden |
| Per-request proxy + substitution latency | < 1 ms |
| Idle RSS | < 15 MB |
| Attached terminal | Relaying keystrokes and output through an attach adds < 1 ms p99 over the session's own terminal; attaching shows the current screen in < 100 ms |
| Distribution | Single static binary; no Docker, no root service, no Python/Node runtime on host |
| Platforms | macOS (Apple Silicon + Intel), Linux (Ubuntu/Debian/RHEL), with identical CLI and policy syntax |
| Failure posture | Fail closed: a proxy, DNS filter, or policy parser error blocks rather than allows |

### Launch and legal requirements

- Apache-2.0 license, a CLA bot configured before the first external PR, `SECURITY.md` from day 1, and a standalone GitHub org (`muzzle-sh`) with zero employer contamination.
- Install via Homebrew, `cargo install`, and a verified `curl | sh` installer for GitHub Release binaries. Signed cross-platform binaries are built by CI on every version tag.
- README: short, problem first, with the exploit-and-block demo described at the top, a reproducible `make bench` comparison against Docker/VM, a quickstart that leads with `muzzle run -- <any-command>` (muzzle wraps any agent process, with no SDK or code changes; `init` is optional), and presets for `claude-code`, `codex`, and `cursor-agent`.

## Non-Goals

**Enterprise Control Plane: never in this repo.** These belong to the closed-source product and only *extension points* for them live here:
- Centralized fleet policy rollout, central web console, and locking out local overrides
- Short-lived OIDC / zero-static-secret vending (Okta, AWS IAM Identity Center, Vault, GitHub Apps)
- Org-wide audit aggregation and SIEM streaming (Splunk, Datadog, CrowdStrike, S3) and compliance retention
- Org-wide threat intel and a global kill-switch
- SSO / SCIM / RBAC and identity-bound approvals
- Live, org-wide views of agent lineage (which agent started which sub-agent) and of external communication across a fleet; asynchronous team approvals of gated actions

**Not in this repo:**
- Approvals from outside the machine (phone, chat, email) and any hosted relay
- Views or sync across several machines or several people
- Reading an agent's conversation, or muzzle composing or sending an agent's input on its own (task dispatch, orchestration): the person types, muzzle relays

**Deferred to v0.2+:**
- Windows support
- Web dashboards or any local GUI
- Deep AST / semantic inspection of agent actions

### Threat model boundary

muzzle defends against **prompt-injected or rogue agents acting inside a developer's session**: an agent process (and all its descendants) running with the developer's uid that tries to read secrets, exfiltrate data, escape its filesystem/network boundary, or perform destructive actions.

muzzle does **not** defend against:
- a root or kernel compromise (including kernel exploits launched from inside the sandbox — kernel hardening is the OS's job);
- a malicious host user (the developer can always edit policy, approve break-glass prompts, or run the agent without muzzle);
- other processes on the host outside the muzzle session.

The approval and attach channel is inside the boundary: an agent shares the developer's uid, so a uid check alone would let it answer its own prompts, or type into its own terminal through an attach. Each session's control socket lives in muzzle's runtime dir, which every sandbox denies; a session accepts a client only with the same uid (`SO_PEERCRED` / `LOCAL_PEERCRED`), not inside any session's sandbox, and holding the token `muzzle dash` writes to a `0600` file there, which is never passed to an agent.

## System Design

One `muzzle` process per session acts as **supervisor**. It loads policy, prepares the sandbox, spawns the agent, and stays outside the sandbox. It runs the egress proxy, the credential broker, the gating/approval logic, the process tracker, and the audit writer. The agent and every descendant run inside an unprivileged, kernel-enforced sandbox that the supervisor configured before `exec`. The sandbox is inherited by all children and cannot be dropped.

```mermaid
flowchart LR
    subgraph Host["Developer session (same uid, no root)"]
        subgraph SB["Sandbox (Landlock + seccomp on Linux / Seatbelt on macOS)"]
            A["agent (claude / codex / MCP script)"] --> C["children: LSPs, dev servers, build workers"]
        end
        subgraph SUP["muzzle supervisor (outside sandbox)"]
            PP["PolicyProvider"] --> PE["Policy engine"]
            PE --> PX["Egress proxy + DNS resolver"]
            PE --> GT["Action gating + break-glass prompt"]
            CB["Credential broker"] --> PX
            PT["Process tracker"]
            CS["connect() supervisor (Linux seccomp notify)"]
            AU["Audit writer"] --> AS["AuditSink"]
        end
        SB -- "HTTP(S)_PROXY on loopback" --> PX
        SB -. "every connect() (Linux)" .-> CS
        PX --> GT
        PX & GT & CS & CB & PT --> AU
    end
    PX -- "allowed egress only" --> NET["Internet"]
```

### Components

| Component | Responsibility |
|---|---|
| **Dash** | `muzzle dash`: a terminal client that connects to every live session's control socket, shows the sessions and their denials and guard events, answers their prompts, starts and stops sessions, and attaches the dash's terminal to a session's. A thin client: the sockets' event stream is the interface, so a read-only MCP view can come later without touching the sessions. |
| **CLI** | `run` (also `--detach`), `attach`, `init` (environment detection and presets), `replay`, `export`, `trust install/uninstall/refresh/rotate`, `secret set`, `guard review`, `dash`. Thin layer over `sandbox-core`. |
| **`sandbox-core`** | Policy model, `PolicyProvider` and `AuditSink` traits with local-file defaults, audit event types, and platform-neutral sandbox spec. |
| **Linux sandbox** | Landlock FS allowlist, a seccomp-bpf filter, a seccomp user-notification `connect()` supervisor, and a subreaper. |
| **macOS sandbox** | A Seatbelt profile generated from policy, compiled once per (policy, slot, OS build) and applied from cache in the forked child. kqueue/libproc process tracking. |
| **Egress proxy** | HTTP CONNECT/forward proxy on loopback. It resolves DNS itself, enforces the domain allowlist, and uses selective TLS interception with a per-user muzzle CA. Chains through an inherited corporate proxy. |
| **Credential broker** | Strips real secrets from the agent's environment, hands out placeholders, and substitutes real values only on intercepted requests to the bound destination. Refuses requests that authenticate to guarded hosts with any other credential. |
| **Action gating** | Classifies intercepted requests (and later other actions) as read, write, or destructive. Pauses unapproved actions for break-glass approve-once, allowlist, or deny. Its project guard quarantines git hooks and reverts dangerous git config written by the agent. |
| **Process tracker** | Keeps a full descendant set and the ports the session opened. Terminates the whole tree on exit. |
| **Audit** | Tamper-evident per-session event log; offline `replay` and redacted `export`. |

### Egress and trust model (both OSes)

- The agent is given `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` pointing at the supervisor's loopback proxy, with a **per-session token** in the proxy URL. A client that can't send the token (a plain JVM) is served when the proxy can tell its connection comes from inside the session's sandbox. A process from another or crashed session, or one outside the sandbox, can't use the proxy. The kernel layer makes the proxy the **only** reachable external destination. Direct loopback connections are allowed only to ports listed in `network.loopback_ports`.
- **DNS**: the proxy resolves hostnames itself, and only hosts that the policy or the developer has allowed: a refused name is never looked up, so DNS labels can't carry data out. The agent has no reachable resolver, and UDP plus direct DNS are blocked. Resolved addresses are checked: loopback, link-local and cloud-metadata addresses are never reachable, and private addresses only for exact-host allows.
- **Strict HTTP handling**: every request muzzle parses is re-serialized from its own parse, so the upstream never sees a request boundary muzzle didn't. This prevents request smuggling past gating and credential substitution.
- **Selective interception**: allowed domains that need no secret injection or action gating are tunneled opaquely (decided by CONNECT host and port, with the TLS SNI checked against it). Domains with a credential binding or gating rule, plus the code-and-package hosts (GitHub, GitLab, Bitbucket, npm, PyPI upload, crates.io), are TLS-intercepted with a **per-user, persistent muzzle CA**. On guarded hosts, only muzzle's placeholders may authenticate, so an agent can't push or publish with an attacker's token.
- **Corporate networks**: an inherited `HTTPS_PROXY` is used as muzzle's upstream proxy (honoring the inherited `NO_PROXY`), and inherited CA files are trusted both upstream and in the agent's bundle.
- **Runtime trust**: a combined bundle (inherited CAs, platform roots, the muzzle CA; public certificates only) lives in muzzle's cache dir, readable but not writable by the agent. It is exported via `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`, `CURL_CA_BUNDLE` and similar variables, all inherited by children.
- **macOS Keychain-only clients**: Go (1.18+) and `rustls-platform-verifier` clients read only the Keychain. Opt-in `muzzle trust install` adds the muzzle CA to the user's login keychain via `security add-trusted-cert` (one native prompt), and `muzzle trust uninstall` removes it. Until then, those clients fail TLS on intercepted (secret-bearing or gated) domains, while opaque pass-through domains work. This is documented.
- **Git over SSH** is unsupported in v1. `~/.ssh` stays denied. muzzle injects `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n` (git ≥2.31) with `url."https://<host>/".insteadOf` and `pushInsteadOf` rewrites for `git@<host>:` and `ssh://git@<host>/` forms. Git then goes over HTTPS through the proxy, where the bound token (e.g. `GITHUB_TOKEN`) is injected.

### Linux containment (kernel ≥ 5.13)

- **Filesystem**: Landlock allowlist covering the project directory, required toolchain paths, and a per-session temp directory. Everything else, including credential directories, is unreachable. Landlock cannot express a deny inside an allowed tree, so policy is allow-list only.
- **Syscalls**: a seccomp-bpf filter denies raw and packet sockets, UDP sockets, `ptrace`, and namespace creation (`unshare`/`setns`/`clone` with `CLONE_NEW*`). It also denies path-based `truncate(2)`, because Landlock mediates truncation only from ABI v3 (kernel 6.2); `ftruncate` on already-writable descriptors stays allowed. It also denies signals aimed at the supervisor (`kill`/`tgkill` targeting the supervisor's pid or process group, or `-1`), so the agent cannot kill muzzle and its audit trail.
- **Connect supervision**: every `connect()` raises a seccomp user notification. The supervisor duplicates the socket with `pidfd_getfd`, reads the destination address once, decides, and performs the `connect()` itself. This avoids the TOCTOU race of "check, then continue". Allowed destinations are: the proxy, loopback ports listed in policy, and allowlisted Unix sockets. Everything else is denied, including `docker.sock`, `ssh-agent`, and D-Bus. `bind`/`listen` are emulated the same way, and wildcard binds are rewritten to loopback, so dev servers aren't exposed on the LAN.
- **`/proc`**: only system-wide entries and the agent's own `/proc/<pid>` are granted, so the agent can't read other processes' environments (e.g. tokens exported in the developer's shell).
- **Processes**: the supervisor sets `PR_SET_CHILD_SUBREAPER`, so orphans re-parent to muzzle. The agent gets `PR_SET_PDEATHSIG`. On exit, SIGTERM is sent to the full descendant set, then SIGKILL after a grace period. Every kill goes through a pidfd re-verified as a session descendant, so no host process is ever signalled. cgroup placement is deferred to v0.2.
- **Older kernels** (no Landlock, or no seccomp user-notify / `pidfd_getfd`) fail closed: muzzle refuses to run, with an error naming the requirement (`Linux ≥ 5.13`). The explicit opt-in `--unsafe-no-kernel-sandbox` runs anyway and prints a loud stderr banner. This exists so RHEL 8-class hosts can exercise the proxy and credential broker. With the flag, each unavailable kernel layer is skipped, and the banner names exactly which protections are off.

### macOS containment (Apple Silicon + Intel)

- **Sandbox**: a Seatbelt (SBPL) profile is generated from policy. Compiling costs about 5 ms (measured), so every value that would vary per session is tied to one of 16 per-user **slots**: proxy port, temp dir and marker. That lets the compiled profile be cached per (policy, slot, OS build) and applied in about 20 µs in the forked child before `exec`. It is inherited by all descendants. File rules use `subpath` allowlists with explicit credential-directory denies. `network-outbound` is allowed only to TCP `localhost:<proxy-port>`, listed loopback ports, and allowlisted Unix-socket paths. **Known gaps (documented):** Seatbelt can't keep servers off the LAN (it treats `0.0.0.0` as matching localhost), and it can't stop `KERN_PROCARGS2` from reading other same-uid processes' environments. The credential broker therefore warns when a managed secret is present in an ancestor process's environment, and supports non-environment secret sources. Signals are restricted to processes in the same sandbox, so the agent cannot signal the supervisor.
- **Processes**: the agent is placed in a new session and process group. The tracker follows forks via kqueue `EVFILT_PROC` (`NOTE_FORK`/`NOTE_EXIT`) and `libproc` child enumeration, then terminates the tree on exit. Without Endpoint Security entitlements this is **best-effort**: a `setsid()` + double-fork that wins the race against tracking can escape to launchd. A slot marker lets `sandbox_check` positively identify processes in the session's sandbox. At exit, escaped processes carrying the marker, and marked processes still holding listening ports the session opened, are killed. Unmarked processes are never touched.

## Key Design Decisions

### Decided

- **Language: Rust.** Required by `cargo install` distribution, and it fits the static-binary, sub-ms startup, and memory bars.
- **Names:** binary `muzzle` (`muzzle run -- <cmd>`). Crate `muzzle`, or `muzzle-cli` with `[[bin]] name = "muzzle"` if squatted on crates.io.
- **Extension traits:** `PolicyProvider` and `AuditSink` live in `sandbox-core`, with local-file defaults (see Approach §5).
- **Containment = unprivileged kernel features only (Option A).** Landlock + seccomp (with user-notification connect supervision) on Linux; Seatbelt on macOS. No VMs, root, or daemons, and no namespaces for containment. One convenience uses a user namespace where the system allows it: a private `/tmp` per Linux session (LNX), so agents that hard-code `/tmp` work. Containment never depends on it; where it's unavailable `/tmp` stays sealed.
  - *Rejected: namespaces-first (bubblewrap-style).* It is the strongest Linux isolation, but unprivileged user namespaces are blocked on Ubuntu ≥23.10 (AppArmor), on hardened RHEL, and in most container CI. That would force a fallback, meaning two security code paths, and namespace setup cost risks the 1.5 ms budget. It may return as an optional Linux hardening tier; the private `/tmp` is its first, convenience-only use.
  - *Rejected: microVM (Virtualization.framework / KVM).* Its startup is 100× over budget, it needs a guest image (no single binary), host toolchains are unavailable, and it needs entitlements and `/dev/kvm`. It is kept only as a `make bench` comparison baseline.
- **Explicit proxy plus kernel-enforced "proxy is the only exit"**, rather than transparent packet redirection. Transparent redirection needs root (pf, iptables) or a NetworkExtension (admin approval and Apple entitlements).
- **Selective TLS interception.** Only secret-bearing or gated domains are intercepted. This keeps toolchain TLS breakage and per-request latency confined to the domains that need inspection.
- **macOS trust**: opt-in `muzzle trust install` / `uninstall` for Keychain-only clients. Without it, those clients fail only on intercepted domains, and this is documented.
- **Git over SSH out of scope for v1.** SSH remotes are rewritten to HTTPS via `GIT_CONFIG_*`, and the token is injected at the proxy. No SSH-agent mediation.
- **Old Linux kernels fail closed**, with a loud `--unsafe-no-kernel-sandbox` escape hatch.
- **macOS process cleanup is best-effort**, using kqueue + libproc plus a port sweep. Endpoint Security is not used.
- **Project policy is untrusted input.** `muzzle.toml` is reviewed before use (a direnv-style trust store holding one current hash and snapshot per project). Even after review it cannot declare credentials or Unix sockets, cannot grant writes outside the project and temp dirs, and cannot replace rules from other layers. Built-in protected (no access) and persistence (no write: shell rc, autostart, PATH dirs, `~/.gitconfig`) paths cannot be lifted by any layer. See `docs/llds/policy-model.md`.
- **Audit tamper-evidence:** a SHA-256 hash chain (RFC 8785 canonical JSON) with a seal record and a per-session nonce. The seal hash is anchored outside the log (stderr and a session index). Signing is left to `AuditSink` implementations. Audit failure puts the session in a degraded state that denies new actions. See `docs/llds/audit-replay.md`.
- **Policy file: `muzzle.toml` at the project root**, with user-level defaults in `~/.config/muzzle/config.toml`. Visible root config is the modern tooling norm (`Cargo.toml`, `fly.toml`) and shows up in teammates' diffs.
- **Break-glass via a supervisor-owned pty relay.** The agent runs on a pty muzzle opens (`openpty`), so muzzle can pause the agent's output and overlay the approval prompt in the same terminal without garbling TUI agents. Cost is about 1 µs per output chunk. *Rejected: a second-terminal `muzzle approve` plus OS notification* as the only way to answer, which splits the UX across windows. `muzzle dash` adds a second place to answer, not a replacement: the terminal overlay stays, and the first answer wins and dismisses the other. **Non-interactive fallback:** with `--non-interactive`, or when stdin is not a terminal (CI), any break-glass trigger is denied immediately (fail closed), unless a `muzzle dash` is connected; if the dash disconnects while a prompt waits, it is denied at once.
- **`muzzle dash` talks to per-session control sockets.** Each session's supervisor listens on its own socket in the runtime dir; the dash lists the dir and connects to each. No daemon, and a crashed session takes only its own socket with it.
  - *Rejected: a per-user broker process* that sessions and dashes both connect to: a daemon to start, keep alive and secure, and one failure point for every session's prompts.
  - *Rejected: state files polled by the dash,* with answers written back as files: slow, racy, and an answer channel that is a file the sandbox must also keep the agent from writing.
- **Detachable sessions, attached over the control socket.** A session started with `muzzle run --detach` (the dash starts sessions this way) has no terminal of its own: its supervisor runs in the background, keeps the agent on its pty, and keeps that pty's current screen and its recent history (a terminal-state parser in the supervisor) so a client that attaches sees the screen at once. Lines the agent scrolls off the screen go into the attached terminal's own scrollback, as they would if the agent ran in it directly: the history kept from before the attach first, then every line scrolled off while attached, so the terminal's scrolling, search and copy work as usual. `muzzle attach <name>` in any terminal, or `Enter` on a row in the dash, relays that terminal to the agent's pty over the session's control socket: keystrokes and resizes in, output out, and the break-glass overlay draws on the attached terminal as it does on a session's own. A detach key (default `Ctrl-]`, configurable; `Ctrl-b` would clash with agents' own keys) returns to the dash or the shell and leaves the session running. One terminal is attached at a time; a new attach takes over and tells the previous one. Unattended, a detached session is a non-interactive one with a dash: prompts wait in the dash. Stopping a session (from the dash, confirmed) is the normal shutdown: the process tree is ended and the audit log sealed. A session started in a terminal without `--detach` stays as today, shown in the dash but not attachable.
  - *Rejected: tmux underneath:* a dependency macOS lacks, so no longer one binary, and a second socket through which any same-uid program can type into the agent.
  - *Rejected: sessions as children of the dash:* closing the dash would end every session, and sessions started elsewhere could not be attached.
  - *Rejected: a scroll mode in the client (like tmux copy-mode):* more keys, its own selection for copying, and the mouse wheel would need mouse capture, which the agent's own mouse use conflicts with.
  - *Deferred: detaching a session started in a terminal without `--detach`:* `muzzle run` would have to become a client of a background supervisor, changing exit codes, signals and start-up for every run; possible later without changing the protocol.

### Open (to resolve in Phase 2 LLDs)

- **Verify in Phase 2:** Landlock coverage of path-based Unix-socket `connect()` (otherwise the connect supervisor alone enforces it), the cost of compiling a Seatbelt profile against the startup budget, and seccomp-notify overhead per `connect()`.

## Success Metrics

- **Speed**: `make bench` shows pre-spawn setup < 5 ms and idle RSS < 15 MB on reference macOS and Linux hardware, publishes the end-to-end delta to the agent's `exec` beside it, and the results are reproducible by third parties. Falsified if a reviewer's reproduction misses either bar.
- **Containment**: the README demo attack (a prompt-injected agent reads `~/.ssh` / `~/.aws` and exfiltrates via HTTPS or DNS) is blocked on both platforms in CI. Falsified by any working bypass of the default policy.
- **Compatibility**: a CI matrix runs `git`, `cargo`, `npm`, `pip`, `pytest` and `curl` workflows, including a spawned language server or dev server, under the default preset, with no orphaned processes after exit.
- **Adoption**: time-to-protected under 60 s from a clean machine. Proxy signals: GitHub stars and HN front page at launch.
- **Extensibility**: a stub external policy source and a stub audit sink can be added without modifying CLI command definitions.

## References

- Product brief (strategic intent, functional/non-functional/launch requirements) and the enterprise capability split, supplied by the user at project bootstrap (2026-12-09).
