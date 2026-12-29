# Using muzzle

The README gets you running in 30 seconds. This guide covers the rest: unattended and parallel
runs, recipes, presets, MCP servers, and the policy file. Every key of `muzzle.toml` is in
[muzzle-toml.md](muzzle-toml.md).

- [Your first unattended run](#your-first-unattended-run)
- [What runs without a prompt](#what-runs-without-a-prompt)
- [Unattended runs and multiple agents](#unattended-runs-and-multiple-agents)
- [Recipes](#recipes)
- [Presets](#presets)
- [MCP servers](#mcp-servers)

## Your first unattended run

1. **Sign in once.** An `ANTHROPIC_API_KEY` in your environment works as is. With a Claude
   subscription, your first `muzzle run -- claude` at a terminal signs you in (it runs
   `claude setup-token`), or run `muzzle setup`. For pushes, export a fine-grained `GITHUB_TOKEN`
   limited to this repo, or store one with `muzzle secret set github`. The agent only ever sees
   placeholders.
2. **Write and inspect the policy.** `muzzle init` proposes an `muzzle.toml` for your agent and
   toolchains. `muzzle policy explain` sums up what the agent can write, reach and use, and what
   asks you first; `--all` lists every rule and where it came from.
3. **Start the agent and walk away:**

   ```sh
   git switch -c agent/fix-typos
   muzzle run --non-interactive -- claude --dangerously-skip-permissions \
     -p "Fix the typos in README.md, commit, and push this branch with git push -u origin HEAD"
   ```

   The model API, git and the push to `agent/fix-typos` go through without a prompt, with the
   real token added only on the request to GitHub. So do a fast-forward push to `main`, a force
   push of a branch the agent itself pushed in this session, and merging a pull request whose
   head is what the agent pushed. Rewriting or deleting `main` and creating gists are refused
   without asking. If the agent tries to read `~/.ssh`, force-push someone else's work or merge
   someone else's pull request, it gets a denial naming the rule and carries on (at a terminal,
   the last two ask you first). `gh pr create` on the project's own repository goes through; a
   pull request, issue or comment on any other repository is denied.
4. **Review afterwards:** `muzzle sessions` lists runs, `muzzle replay last --denied` shows what
   was refused and why, and `muzzle verify last` checks the audit log wasn't altered.

## What runs without a prompt

Presets and the allowlist decide what goes through silently. A project's `muzzle.toml`:

```toml
version = 1
extends = ["claude-code", "registries", "rust"]   # also "python", "node", "go"
[network]
allow = ["api.example.com"]            # extra hosts your agent and build need
```

With that, the model API, package downloads, GitHub reads, pushes to feature branches, the dev
servers the agent starts, and `api.example.com` all work with no prompts. Commit the file: it is the
project's shared policy and holds no secrets; personal changes go in your user config. What still
stops:

- a host that isn't allowed by a preset, the credential catalog or `network.allow`;
- built-in gate rules for high-risk actions: `git push --force` of work this session didn't push,
  deleting a branch by push, rewriting or deleting `main`, `master` or `release/**` (refused; add
  branches with `[gating] protected_refs`), pushing to a repo that isn't one of the project's
  remotes (add more with `[gating] push_repos`), and on GitHub: deletes through the API, writes to
  repos that aren't the project's, GraphQL mutations other than routine work on the project's
  repos (pull requests, comments, issues, labels, reviews, and merging pull requests the session
  itself pushed; closing and other merges still ask), merges through the REST API, creating repos,
  changing repo settings, Actions secrets and access; creating gists is refused;
- writes to `.git/hooks` and code-running git config keys, which the guard quarantines or reverts
  (see [How it works](../README.md#how-it-works)).

Add `[[gate]]` rules in your user config to gate more, or set a built-in rule's action to `allow`
for work you want unattended agents to do.

**Troubleshooting:** `muzzle doctor` checks your setup, including whether each stored key can
still be read (a source build that was rebuilt can't read keys stored by the old one: store them
again with `muzzle secret set <name>`). Install toolchains (`uv`, `node`, `go`) before the session,
not from inside it: `brew install` and other installs into system or Homebrew directories fail by
design, because a binary the agent planted there would run later outside muzzle. `ping` doesn't work inside a session: raw ICMP is blocked, like any traffic
that bypasses the proxy. Check connectivity with `curl -sSI https://host/` instead.

## Unattended runs and multiple agents

A session is **non-interactive** when stdin or stdout isn't a terminal, when muzzle is in the
background, or with `--non-interactive`. The startup line says so. Then:

- Anything that would prompt (an unlisted host, a gated action) is denied at once. Nothing waits
  for input. The agent gets an HTTP 403 whose body names the host or the rule and the change that
  would allow it, so it can report the problem or try another way.
- muzzle exits with the agent's exit status. A denial doesn't end the session.
- A new or changed `muzzle.toml` must be approved once at a terminal with `muzzle policy trust`.
  Until then a non-interactive start stops with exit 125 and a message naming that command, rather
  than loading policy nobody reviewed. Approval covers every `git worktree` of the same repository
  whose `muzzle.toml` is byte-identical, so new worktrees start unattended. In CI, where nobody can
  approve anything, `--trust-policy <sha256>` trusts the file only if it has exactly that hash
  (`shasum -a 256 muzzle.toml`); any other content stops the run.
- The guard still quarantines hook and git-config writes. Review them later with
  `muzzle guard review <session>`; until then they stay blocked.
- The session-end summary on stderr lists denied hosts (with the `network.allow` fix) apart from
  denied actions (whose host is already allowed).

Each `muzzle run` is its own session: its own sandbox, private temp dir, proxy, placeholder
credentials and sealed audit log. Config that tools would otherwise share is staged per session:
`TMPDIR`, a copy of `gh`'s `config.yml` in a private `GH_CONFIG_DIR` (never `hosts.yml`),
`UV_TOOL_DIR`, and `CLAUDE_CODE_TMPDIR`. So an orchestrator can start many workers at once:

```sh
for task in tasks/*.md; do
  muzzle run --non-interactive -- claude -p "$(cat "$task")" > "logs/$(basename "$task").log" &
done
wait
muzzle sessions                  # one line per session: id, start, seal, exit, dir, command
muzzle replay <id> --denied      # what one worker was refused, and why
```

### Intended use: one session per head agent

Run each head agent (the agent you start) in its own `muzzle run`, and run as many as you like in
parallel. Sub-agents a head agent starts (Claude Code's subagents, worker scripts, MCP servers) are
its child processes: they run inside its sandbox, under its policy, and in its audit log. A nested
`muzzle run` inside a session passes through: it prints one line saying so and runs the command
under the outer session unchanged. It never narrows anything, so a worker that needs a stricter
policy or its own log is started by an orchestrator outside the sandbox.

The limits sit outside the agent. An agent's own permission prompts and auto-approval modes are
rules the agent enforces on itself, and some rely on a model's judgment. muzzle's rules are
deterministic and enforced by the kernel sandbox and the network proxy, which the agent can't
switch off, whatever it was told or whatever code it runs.

## Recipes

**Parallel head agents, one `git worktree` each.** Approve `muzzle.toml` once in the main
checkout; every worktree with the same file starts without review.

```sh
for task in tasks/*.md; do
  name=$(basename "$task" .md); prompt=$(cat "$task")
  git worktree add -q "../$name" -b "agent/$name"
  (cd "../$name" && muzzle run --non-interactive -- \
    claude --dangerously-skip-permissions -p "$prompt" > "../$name.log" 2>&1) &
done
wait
muzzle sessions
```

Each agent can commit, push its branch and open a pull request: the repository's shared `.git`
directory is writable to it, and guarded for all of them together.
While any session on the repository runs, a git hook you install or a git config setting such as
`core.hooksPath` you change is blocked like an agent's would be. Make such changes with no session running, or keep
them afterwards with `muzzle guard review`. A worktree that `git worktree add` set up before a move
stops muzzle at start: run `git worktree repair` first.

**A safe `--dangerously-skip-permissions`.** Claude Code stops asking. muzzle still keeps
credentials sealed, protected branches and destructive GitHub actions gated (prompted here, since
you are at the terminal), and unlisted hosts blocked. Inside the project the agent can still edit
any file and push feature branches, so review its work as you would anyone's.

```sh
# ~/.zshrc or ~/.bashrc
alias claude-safe='muzzle run -- claude --dangerously-skip-permissions'
```

**An agent in GitHub Actions.** The pin lives in the workflow, so a pull request that changes
`muzzle.toml` fails until someone updates the pin. Run it on events whose workflow file comes
from your default branch.

```yaml
jobs:
  triage:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - run: curl -fsSL https://github.com/muzzle-sh/muzzle/releases/latest/download/install.sh | sh
      - run: curl -fsSL https://claude.ai/install.sh | bash
      - run: echo "$HOME/.local/bin" >> "$GITHUB_PATH"
      - env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          GITHUB_TOKEN: ${{ github.token }}
        run: |
          muzzle run --non-interactive --trust-policy <sha256 of muzzle.toml> -- \
            claude --dangerously-skip-permissions -p "Triage the newest issue"
```

Share your setup or ask for a preset in
[Discussions](https://github.com/muzzle-sh/muzzle/discussions).

## Presets

`muzzle init` composes these; `extends = [...]` in `muzzle.toml` uses them directly.

| Preset | Grants |
|---|---|
| `claude-code`, `codex`, `cursor-agent` | the agent's own config and state dirs, its API hosts, and its credential binding; `claude-code` and `codex` also read npm global installs under nvm, volta, fnm, asdf, mise, bun or `~/.npm-global` |
| `rust` | read `~/.rustup`, write the cargo registry and git caches; crates.io and static.rust-lang.org |
| `node` | read nvm/volta/fnm installs, write the npm, yarn and pnpm caches; the npm and yarn registries |
| `python` | read pyenv and uv Pythons, write the pip and uv caches; pypi.org and files.pythonhosted.org |
| `go` | write the module and build caches; proxy.golang.org and sum.golang.org |
| `java` | read JDKs from SDKMAN, jenv, asdf, mise, `~/.jdks` and `~/Library/Java/JavaVirtualMachines`, plus your `JAVA_HOME`; write the Maven and Gradle caches; Maven Central and the Gradle hosts. `~/.m2/settings.xml` and `~/.gradle/gradle.properties` stay sealed: bind repository passwords as muzzle credentials. Every session (any preset) points the JVM, Maven and Gradle at muzzle's proxy through `JAVA_TOOL_OPTIONS`, `MAVEN_ARGS` and a session-only `settings.xml` and `gradle.properties` |
| `registries` | no files; downloads from npm, yarn, PyPI, crates.io and the Go proxy. Applied with the agent preset, so installs don't prompt. Publishing stays gated. Delete it from `extends` to make every registry ask |

Without a toolchain preset, installs still work: uv, pip, npm, Yarn and anything else that follows
`XDG_CACHE_HOME` get a cache in the session's temp dir, discarded when the session ends. The
toolchain presets let them reuse your real caches across sessions instead.

No preset lets the agent create new ptys. Tools that spawn their own (pexpect, node-pty, `script`,
some agents' interactive sub-shells) need `[terminal] new_ptys = true` in your user config, which
also exposes your other terminals to the agent (see [Security limitations](../README.md#security-limitations)). Project files can't
set it.

### Agents without a preset

Any agent runs without one: it gets the base sandbox (the project, a private temp dir, system
tools) and the catalog's credential bindings. To give it more, add grants to your user config,
the layer that may reach outside the project. For OpenClaw, a Node CLI that keeps its state in
`~/.openclaw`:

```toml
# ~/.config/muzzle/config.toml
version = 1
extends = ["node"]               # "python" for a Python agent
[filesystem]
write = ["~/.openclaw"]          # the agent's own state dir
[network]
allow = ["api.example.com"]      # only hosts the catalog doesn't already bind
```

A project's `muzzle.toml` can add grants too, limited to paths inside the project.

`muzzle policy explain` sums up the resolved policy; `muzzle policy explain --all` prints every rule with its source.

### `muzzle.toml` is stable

[muzzle-toml.md](muzzle-toml.md) lists every key, which file may set it, and what
muzzle refuses on purpose. The schema is a compatibility contract you can commit to a repo:

- a `version = 1` file keeps parsing, with the same meaning, in every 0.x and 1.x release;
- keys are only ever added, never renamed, removed or repurposed;
- unknown keys are errors, so a typo fails loudly and a newer file fails closed on an older
  muzzle instead of running without the rule it asked for;
- a breaking change would need `version = 2`, which a file opts into.

## MCP servers

To sandbox one MCP server rather than a whole agent, have your MCP client launch it through
muzzle. JSON-RPC passes through muzzle's stdin and stdout unchanged:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "muzzle",
      "args": ["run", "--non-interactive", "--quiet", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```
