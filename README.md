<div align="center">

# muzzle

**Run autonomous coding agents unattended, in parallel, without trusting them.**

<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
<a href="https://github.com/muzzle-sh/muzzle/actions/workflows/ci.yml"><img src="https://github.com/muzzle-sh/muzzle/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://github.com/muzzle-sh/muzzle/releases/latest"><img src="https://img.shields.io/github/v/release/muzzle-sh/muzzle?color=success" alt="Latest release"></a>
<a href="#install"><img src="https://img.shields.io/badge/platforms-macOS%2013%2B%20%7C%20Linux%205.13%2B-555" alt="macOS 13+ and Linux 5.13+"></a>
<a href="#install"><img src="https://img.shields.io/badge/releases-signed%20%26%20notarized-success" alt="Signed and notarized releases"></a>

<a href="docs/guide.md"><img src="https://img.shields.io/badge/docs-guide-blue?style=for-the-badge" alt="Guide"></a>
<a href="https://github.com/muzzle-sh/muzzle/discussions"><img src="https://img.shields.io/badge/chat-GitHub%20Discussions-7289da?style=for-the-badge&logo=github" alt="GitHub Discussions"></a>
<a href="SECURITY.md"><img src="https://img.shields.io/badge/security-threat%20model-orange?style=for-the-badge" alt="Security policy"></a>

</div>

`claude`, `codex` and `cursor-agent` run as you: with your SSH keys, your cloud credentials, your
API tokens, and your permission to push to `main`. One prompt injection or bad command away from a
leaked key or a force-pushed branch, so you watch them, a few at a time.

**muzzle controls what the agent does on the wire.** `muzzle run -- <any-command>` sends the
agent, and everything it spawns, through an L7 proxy that reads git's push protocol and the API
calls it makes, holds the real credentials, and writes every decision to a hash-chained audit log.
OS containment (Landlock + seccomp on Linux, Seatbelt on macOS) makes that proxy the only way out.
No SDK, no code changes, no Docker, and no LLM guardrail that can be talked out of the policy.

- **Wire-level `git push` gating.** The proxy parses the push itself and walks commit ancestry
  with a reader that verifies every object's hash, so force pushes, branch deletions and rewrites
  of `main` are caught whichever client sends them: no git wrapper to route around, no faked
  fast-forward.
- **Foreign-credential refusal.** The agent holds only placeholders (`muzzle_github_…`); real
  tokens are added on the way out to the hosts they're bound to and scrubbed from those hosts'
  responses. On GitHub, GitLab, Bitbucket, npm, PyPI and crates.io, any token muzzle didn't issue
  is refused, which closes "push the code to the attacker's repo with the attacker's token".
- **Semantic API gating.** Reads go through, and so does routine work on the project's own
  repositories (`gh pr create`, comments, labels): muzzle looks up which repository each GraphQL
  mutation touches. Anything else stops: writes to other repos, merges, repo deletion and settings,
  Actions secrets, package publishes, chat webhooks. A prompt at your terminal, a readable HTTP 403
  when you've walked away.
- **Namespace-free containment.** On Linux every `connect()` is trapped with seccomp user
  notification and made by the supervisor on a duplicate of the socket: no check-then-use race,
  and no need for unprivileged user namespaces or bubblewrap (where they're allowed, a session
  also gets a private `/tmp`). On both OSes `~/.ssh`, `~/.aws`, the
  Keychain and everything outside the project and its tools stay closed at the kernel.

**See it stop an attack:** a hijacked agent tries to read `~/.ssh/id_ed25519`, send
`$GITHUB_TOKEN` to an attacker's host, and `git push --force`. The read is denied, the token it
holds is a placeholder, the host is blocked, and the force push to `main` is refused without asking. Run it yourself
with [`demo/record.sh`](demo/record.sh), no API keys needed.

## Quickstart

```sh
brew install muzzle-sh/tap/muzzle
cd my-project
muzzle run -- claude
```

Recent Homebrew asks once whether to trust a formula from a tap outside Homebrew's own; answer
yes. That's it. The first run asks once whether to sign Claude in (it runs `claude setup-token` and
keeps the token out of the agent's reach) and, on macOS if you use `gh` or `go`, whether to trust
muzzle's certificate. `muzzle setup` asks both ahead of time.

Put `muzzle run --` in front of whatever you run today, `muzzle run -- <any-command>`:

```sh
muzzle run -- claude                    # Claude Code
muzzle run -- codex                     # Codex
muzzle run -- cursor-agent              # Cursor Agent
muzzle run -- openclaw                  # OpenClaw, or any other CLI agent
muzzle run -- python my_agent.py        # your own agent or orchestrator
muzzle run -- npx -y @modelcontextprotocol/server-filesystem .   # an MCP server
```

Presets for `claude`, `codex` and `cursor-agent` apply by themselves, and API keys already in your
environment (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`, …) are bound to their
providers' hosts. `muzzle init` is optional: it proposes an `muzzle.toml` for your toolchains and
asks `[y/N]` before writing it (`--yes` for scripts). Commit `muzzle.toml`: it is the project's
shared policy and holds no secrets. Personal changes go in `~/.config/muzzle/config.toml`. To
sandbox one MCP server from your MCP client, see [MCP servers](docs/guide.md#mcp-servers).

To keep keys out of your shell environment, store them once instead (input is hidden):

```sh
muzzle secret set github      # Keychain / Secret Service; used for github.com and api.github.com
muzzle secret set anthropic   # optional: an API key instead of the claude setup-token sign-in
```

## Walk away

```sh
git switch -c agent/fix-typos
muzzle run --non-interactive -- claude --dangerously-skip-permissions \
  -p "Fix the typos in README.md, commit, and push this branch with git push -u origin HEAD"
```

The model API, git and the push to `agent/fix-typos` go through untouched; the real GitHub token
is added only on the way out. With nobody at the terminal, anything that would prompt is denied at
once with an HTTP 403 naming the rule, the agent carries on, and muzzle exits with its status.
Then review:

```sh
muzzle sessions                  # every run: id, start, seal, exit, dir, command
muzzle replay last --denied      # what was refused, and why
muzzle verify last               # the audit log wasn't altered
```

Each `muzzle run` is its own session with its own sandbox, proxy, placeholders and log, so run as
many as you like in parallel. The [guide](docs/guide.md) has copy-paste recipes for parallel agents
on `git worktree`s, a `claude-safe` alias and an agent in GitHub Actions, plus the full unattended
behavior.

## What gets stopped

| The agent tries to… | At your terminal | Unattended |
|---|---|---|
| read `~/.ssh`, `~/.aws`, `~/.config/gh`, the Keychain, browser profiles, or anything outside the project and its grants | denied by the kernel | denied by the kernel |
| reach a host no preset, credential or `network.allow` lists | denied, with a notice | 403 |
| rewrite or delete `main` / `master` / `release/**`, create a gist | refused | 403 |
| `git push --force` over work this session didn't push, delete a branch | prompt | 403 |
| push, comment or open an issue on a repo that isn't the project's | prompt | 403 |
| delete through the GitHub API, close a pull request or merge one the session didn't push, any GitHub GraphQL mutation that isn't routine work on the project's repos, create or reconfigure repos, set Actions secrets, publish a package, post to a chat webhook | prompt | 403 |
| plant a `.git/hooks` script or a code-running git config key | quarantined | quarantined |
| open raw or UDP sockets, send its own DNS, `ping` | denied | denied |

Prompts offer allow once, for the session, always, or deny. Routine work (model APIs, package
registries, GitHub reads, pushes to the project's branches including fast-forwards of `main`,
force pushes of its own branches, pull requests, comments and merging its own pull requests on the
project's repos) never prompts, so you don't have to sit with the agent. Allow more hosts with
`network.allow`, or set `network.unknown = "prompt"` in your user config to be asked about them. `muzzle policy explain` shows what the agent can write, reach and use.
`ping` stays blocked, so check connectivity with `curl -sSI https://host/`.

`muzzle.toml` is a stable contract you can commit: a `version = 1` file keeps its meaning in
every 0.x and 1.x release, and keys are only ever added. Every key is in
[docs/muzzle-toml.md](docs/muzzle-toml.md).

## How it works

```
muzzle run -- claude
 ├─ kernel sandbox ─ claude, its sub-agents, MCP servers, builds
 │    (Landlock + seccomp / Seatbelt: deny by default; the project and its grants only)
 │                     │ the only route out
 └─ egress proxy ──────┴─ host allowlist · credential swap · response scrub · gates ─▶ network
    audit log: hash-chained, sealed at exit
```

- **Containment.** On Linux, Landlock (filesystem and, on 6.7+, TCP) plus a seccomp filter, applied
  before exec; every `connect()` is supervised, so `ssh-agent`, D-Bus and `docker.sock` are out of
  reach. On macOS, a deny-by-default Seatbelt profile generated from the policy. The agent writes
  only the project, its declared caches and a private temp dir.
- **Egress.** The proxy resolves names itself and refuses private and loopback destinations unless
  the policy allows them. The agent reaches the dev servers it starts itself; services already
  running on your machine stay out of reach.
- **Credentials.** Real secrets stay in muzzle's process, read from your environment, a file or
  the OS secret store (`muzzle secret set`). The proxy terminates TLS for bound hosts only.
- **Guard.** Git hooks and config keys that would run code outside the sandbox are quarantined or
  reverted; `muzzle guard review` restores what you want.
- **Audit.** `muzzle replay` shows a session, `muzzle verify` checks its chain, `muzzle export`
  writes it with secrets redacted.

Setup costs under 1.5 ms, and the proxy well under a millisecond per request (`make bench` on
v0.1.1, [result file](bench/results/published/macos-arm64.json); method in
[docs/bench.md](docs/bench.md)):

| | macOS 15.6, Apple M4 | Bar |
|---|---|---|
| muzzle's pre-spawn setup, p50 / p95 | 1.45 / 1.74 ms | p50 < 5 ms |
| Launch until the agent execs, over launching it directly, p50 | 5.32 ms | published |
| Added latency per proxied request, p99 (tunnel / intercept / with credential swap and scrub) | 0.00 / 0.02 / 0.14 ms | < 1 ms |
| Idle rss of the muzzle process | 6.5 MB | < 15 MB |

## Threat model

muzzle defends against a prompt-injected or rogue agent, and everything it starts, acting with
your uid inside the session. It does not defend against root or kernel compromise, against you, or
against processes outside the session. See [SECURITY.md](SECURITY.md).

### Security limitations

- **macOS: a service you start during a session is reachable on loopback.** The sandbox profile
  is fixed at start, so it closes the loopback ports in use then and the sensitive service ports
  (databases, caches, Docker); a service that starts later on another port is open to the agent.
  Linux checks every connect.
- **macOS: a file a host program creates in `/tmp` or your per-user temp folder during a session
  is readable by the agent, if the agent can guess its name.** The agent can create and use its
  own files in both (`mktemp` and Foundation always use the per-user temp folder
  `/var/folders/…/T`); it can't list either folder, everything that was there when the session
  started stays sealed, and nothing there it didn't create can be changed. On Linux a session gets a private `/tmp` instead, where
  unprivileged user namespaces are allowed (on Ubuntu 23.10+ that needs muzzle's AppArmor
  profile, which the `.deb` installs; `muzzle doctor` shows how otherwise).
- **macOS: sandboxed processes can listen on all interfaces.** Seatbelt can't limit the bind
  address, so a process may accept connections from the LAN on a port it binds. Outbound traffic
  stays confined to the proxy and loopback.
- **macOS: sandboxed processes can read the environment of other processes owned by the same
  user** (`KERN_PROCARGS2`). muzzle zeroes secrets in its own environment and never puts real
  credentials in the agent's; other programs you run may keep secrets in theirs.
- **Linux: other processes' command lines are visible** in `/proc`, as to any user running `ps`;
  their environment and memory are not.
- **An agent can use a credential within its scope on its bound hosts.** It never sees the token,
  but ungated actions such as pushing a feature branch go through. Use fine-grained tokens, or add
  `[[gate]]` rules.
- **The guard acts after the write**, leaving a short window in which a program outside the session
  could run a planted hook.
- **Blocked file access isn't in the audit log yet.** The kernel enforces it, but
  `muzzle replay --denied` lists only network, proxy and gate denials in v0.1.
- **New ptys are off by default** (pexpect, node-pty, `script`), since allowing them lets the agent
  open your other terminals. `[terminal] new_ptys = true` in your user config turns them on.
- **Keychain-only clients** (such as Claude Code's subscription login) can't reach the Keychain
  from inside the sandbox; the first run's token sign-in or `muzzle secret set` covers them.

## Install

Every method installs the same single static binary:

```sh
# Homebrew (macOS and Linux)
brew install muzzle-sh/tap/muzzle

# Install script: any Linux distro or macOS, verifies the release signature, installs to
# ~/.local/bin without sudo
curl -fsSL https://github.com/muzzle-sh/muzzle/releases/latest/download/install.sh | sh

# Debian / Ubuntu, Fedora / RHEL / openSUSE: download the package from the latest release
sudo apt install ./muzzle_<version>-1_amd64.deb        # or _arm64.deb
sudo dnf install ./muzzle-<version>-1.x86_64.rpm       # or .aarch64.rpm

# Arch, EndeavourOS, Manjaro (AUR)
yay -S muzzle-bin

# Nix / NixOS
nix run github:muzzle-sh/muzzle                # or: nix profile install github:muzzle-sh/muzzle

# From source (Rust 1.99+, as pinned in rust-toolchain.toml; unsigned)
cargo install --locked --git https://github.com/muzzle-sh/muzzle muzzle
```

Releases are signed with minisign (`SHA256SUMS` covers every archive and package), and macOS
binaries are also Developer ID signed and notarized. The public key:

```
RWQPK9JExNrr0XsBYeGQqKxCU9Xaeo9lfepqIqFWG8vg47Stpfw5Pi0/
```

Verify with `minisign -Vm SHA256SUMS -P RWQPK9JExNrr0XsBYeGQqKxCU9Xaeo9lfepqIqFWG8vg47Stpfw5Pi0/`.
macOS needs 13 or newer (CI tests 15 and 26). Linux needs kernel 5.13 or newer for Landlock (CI
tests 5.13 through the latest stable). `muzzle doctor` reports what your system supports.

## Extending

muzzle reads policy and writes audit through two traits in `sandbox-core`: `PolicyProvider` and
`AuditSink`, with local-file implementations in v1. The trait API is unstable before 1.0; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Open source and enterprise

This repository is the whole open-source CLI for one developer's machine: kernel containment,
placeholder credentials, local policy, and local review of every session.

The Enterprise Control Plane is a separate product on the roadmap, not in this repository and not
available yet: fleet-wide views of which agent started which sub-agent and what each sent out,
central policy, and team approvals. It will build on the seams above without changing this CLI.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Contributions require the CLA
([CLA.md](CLA.md)).
