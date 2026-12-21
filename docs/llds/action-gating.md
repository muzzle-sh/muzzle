# Action Gating, Break-Glass & Project Guard

**EARS prefix:** `GATE` · **Crate:** `sandbox-core` (rules, decisions, guard logic), CLI (overlay rendering) · **HLD:** Approach §3; Goal 4; Key Design Decisions (pty relay break-glass, non-interactive fail-closed)

## Context and Design Philosophy

Containment answers *where* the agent can reach. GATE answers *what it may do there*, and *who decides when policy doesn't say*. This LLD owns:

1. **Network access decisions** for hosts not in the allowlist (break-glass).
2. **Action classification and gate rules** for requests on intercepted connections and plain-HTTP forward requests.
3. **The break-glass prompt**: when it appears, what it shows, the choices, timeouts, queuing and rate limits. It is drawn through PROC's pty-relay hook.
4. **The project guard** (D7): protects files in the project that would run code *outside* the sandbox later, such as git hooks and git config.

Guiding principles:

1. **Policy decides first; the human decides the rest; silence means no.** Explicit `deny` is final. Unknown cases ask an interactive developer. They are denied when there is no developer to ask or no answer comes.
2. **Never crash the agent.** A denial is an ordinary HTTP error the agent can read (`403` with a reason). A paused request simply waits.
3. **Prompts can't be forged, forced or fat-fingered.** Only muzzle draws them, and input goes only to muzzle while one is open. Typing that was in flight when a prompt appeared can't answer it, and an agent can't flood the developer into approving.
4. **No execution of agent-controlled content by the supervisor.** The guard and the push classifier parse git files with a library. They never run `git`, never follow symlinks the agent planted, and never trust files the agent could forge.

## Network Access Decisions

When a `CONNECT` or forward request targets a host with no matching `network.allow` entry, EGR calls `GATE.network_access(descriptor)` **before** resolving the name (EGR *No lookup before the decision*). The descriptor holds:
- host and port;
- for an IP-literal target only, whether it is a private address (a hostname isn't resolved yet);
- the requesting process name and pid where known (Linux: from the connect supervisor's published-port record; macOS: unknown);
- whether CRED reported a placeholder in the request (`destination_mismatch`).

| Situation (first match wins) | Decision |
|---|---|
| Session degraded (AUD-FAIL-003) | `deny` (`audit_degraded`) |
| `network.unknown = "deny"` in the resolved policy | `deny` (`not_allowlisted`) |
| The host is on the session overlay (approved earlier this session) | `allow` |
| Non-interactive session | `deny` (`denied_noninteractive`) |
| Flood guard active | `deny` (`auto_denied_flood`) |
| Developer denied this key twice already this session | `deny` (`auto_denied_repeat`) |
| Otherwise | **Prompt** (see *Break-Glass Prompt*) |

`network.unknown` defaults to `"deny"`: an unknown host is refused at once, with no prompt. The point of muzzle is that nobody babysits the agent, and a prompt per unfamiliar host is the main source of decision fatigue (TinyMetrics run 2026-12-19). A developer who prefers to approve hosts one by one sets `network.unknown = "prompt"` in the user config. Its merge is most-restrictive: any layer that sets `"deny"` wins, and `"prompt"` applies only when some layer sets it and none sets `"deny"`. **The project layer may set only `"deny"`**, so a cloned repo can never turn prompting back on.

**Denied without a prompt, the developer still learns about it.** For each host refused as `not_allowlisted`, once per session:
- the agent's client gets the denial body `muzzle: <host> isn't allowed in this session (add it to network.allow in muzzle.toml, or set network.unknown = "prompt" in your user config to be asked)`, so the agent reports a clear reason instead of retrying;
- in an interactive session, a one-line notice is drawn through the prompt overlay: `denied <host> (not allowed in this session)`. It takes no input and stays up for 3 s, or until a real prompt is waiting; the agent's output is held only while it is up;
- the session-end summary lists the host under *denied hosts*, with the `network.allow` line to add.

A session approval or permanent allowlisting of a host is an **exact-host** grant, so it never covers other names under a wildcard. A hostname that resolves to a private address is reachable only through an exact `network.allow` entry: an `a` allowlisting counts, because it writes one; approve-once and session approvals don't, because the prompt couldn't show the address (EGR address classification).

## Gate Rules and Action Classification

### Rule schema (`[[gate]]`)

```toml
[[gate]]
id      = "github-delete"
match   = { host = "api.github.com", methods = ["DELETE"] }
class   = "destructive"            # read | write | destructive
action  = "prompt"                 # allow | prompt | deny
reason  = "Deleting GitHub resources"
```

| `match` field | Meaning |
|---|---|
| `host` | Required. POL domain grammar. |
| `methods` | Optional list of HTTP methods. Omitted means any method. |
| `path` | Optional glob over the URL path (no query): `*` matches within one segment, `**` across segments. Matching is on the percent-decoded path after dot-segment removal. A path containing an encoded slash (`%2F`) or an encoded NUL (`%00`) is ambiguous: it never matches a rule whose action is `allow`, and always matches `prompt` and `deny` rules whose host and methods match. |
| `graphql` | Optional `"mutation"` or `"query"` (*GraphQL classification*). |
| `git_push` | Optional: `"delete"`, `"protected_ref"`, `"non_fast_forward"` or `"protected_rewrite"` (*Git push classification*). |

A gate rule whose `match` uses `methods`, `path`, `graphql` or `git_push` is an **inspection rule**, and makes EGR intercept its host. A rule with `graphql` or `git_push` also makes GATE ask EGR to buffer a request-body prefix (*Body buffering*).

### Evaluation

EGR calls `GATE.evaluate(request)` for each request on an intercepted connection, each TLS-originated `https://` forward request, and each plain-HTTP forward request. It runs after CRED's foreign-credential check and before substitution.

1. Collect **all** rules whose `match` fits.
2. Pick the most restrictive action: **deny > prompt > allow**.
3. If no rule matches, the request is **allowed**. Gating is opt-in per action. Unmatched writes to bound hosts are covered by CRED's foreign-credential denial and the built-in rules below, not by a blanket prompt.
4. Apply the session overlay. An `approve_once` grant, or an `allow_session` grant with the same **session key** (*Choices*), lifts `prompt` to `allow`. **Nothing lifts `deny`.**
5. Apply the auto-deny checks from *Network Access Decisions* (degraded, non-interactive, flood guard, repeated denial).
6. Act: `allow` forwards; `deny` returns `403` with reason `gate_denied:<id>`; `prompt` opens a break-glass prompt.

Every decision is recorded as `gate.decision` (AUD), with rule ids, class, outcome and wait time.

### Body buffering

- GATE asks EGR to buffer only the **prefix the matcher needs**: for `graphql`, up to 64 KiB of the (decompressed) body; for `git_push`, the pkt-line command section up to 64 KiB (*Git push classification*). The rest of the body streams without buffering.
- If the needed prefix exceeds 64 KiB, or the body can't be decoded (unsupported `Content-Encoding`, malformed framing), the rule is treated as **matching** (fail closed).

### GraphQL classification

- The operation text is taken from a JSON body's `query` field (or each element's, for a batched JSON array), from an `application/graphql` body, or from the `query` URL parameter on `GET`.
- A **GraphQL lexer** tokenizes it: comments, strings, block strings and punctuation are recognized, so a `mutation` keyword inside a string or comment is ignored.
- The document is a mutation when **any** top-level operation definition starts with `mutation` (or `subscription`, treated as mutation). The shorthand `{ … }` and `query` operations are queries. `operationName` isn't trusted to pick one operation: if any operation in the document is a mutation, the request is a mutation.
- A document the lexer can't parse counts as a mutation.

#### Routine writes on the project's own repositories

Opening a pull request is GraphQL (`gh pr create` sends `createPullRequest`), so gating every mutation made the most ordinary step of agent work ask. A mutation now goes through without asking when it is **routine** and **every object it names belongs to one of the project's repositories**; anything else keeps `github-graphql-mutation`.

- **Routine fields** (the top-level fields of the mutation operation; every field must be on the list): `createPullRequest`, `updatePullRequest`, `markPullRequestReadyForReview`, `convertPullRequestToDraft`, `requestReviews`, `addPullRequestReview`, `submitPullRequestReview`, `addPullRequestReviewComment`, `addPullRequestReviewThread`, `addComment`, `updateIssueComment`, `createIssue`, `updateIssue`, `addLabelsToLabelable`, `removeLabelsFromLabelable`, `addAssigneesToAssignable`, `addReaction`, `removeReaction`. Not routine, so still asking: merging, closing, deleting, anything on settings, access, branches or protection, and every field not on the list.
- **The project's repositories** are the GitHub remotes read at session start (GATE-PUSH-009) plus `[gating] push_repos`.
- **Which objects a mutation names.** GraphQL addresses objects by opaque node ID, so muzzle collects every ID the mutation passes: each string under an input key ending in `Id` or `Ids`, from the JSON `variables` and from literal arguments in the operation text. It resolves them with one read-only query of its own, `nodes(ids: …)` asking each node's repository `nameWithOwner`, sent to `api.github.com` before the mutation leaves the proxy. Results are cached per ID for the session.
- **People are references, not targets.** An ID that resolves to a user, bot, organization or team (a reviewer or an assignee) doesn't count against the mutation, but at least one ID must be in the project's repositories.
- **The lookup goes through muzzle's own proxy**, without an `Authorization` header, so the session's GitHub credential is injected the usual way (CRED § `substitute`) and the query is audited like any other request. On Linux muzzle publishes the lookup's source port to the proxy's peer check (EGR-AUTH-005) for the length of the request.
- **Fail closed.** The rule asks (and an unattended session denies) when: a field isn't routine; an ID can't be resolved or belongs to another repository; the body is a batch, the variables aren't an object, the text has fragments or directives, or a literal ID contains an escape; or the lookup fails or takes more than 3 s. Failed lookups aren't cached, so the next mutation tries again.
- **Why an exfiltration channel stays shut.** A comment or issue on someone else's public repository can carry a secret out just like a push can, so routine writes go through only on the project's own repositories, like pushes (GATE-PUSH-011).

The REST API gets the same line. Write requests (`POST`, `PATCH`, `PUT`) to `api.github.com/repos/{owner}/{repo}/…` on a repository that isn't one of the project's ask under the built-in rule `github-rest-foreign-write` (write, prompt). Writes on the project's own repositories pass as before, except for the paths the other built-in rules already gate.

### Built-in rules (base layer)

| `id` | Match | Class | Action |
|---|---|---|---|
| `github-rest-delete` | `api.github.com`, `DELETE` | destructive | prompt |
| `github-graphql-mutation` | `api.github.com`, path `/graphql`, `graphql = "mutation"` | write | prompt |
| `github-gists` | `api.github.com`, `POST`/`PATCH` `/gists/**`, `POST /gists` | write | prompt |
| `github-repo-create` | `api.github.com`, `POST` `/user/repos`, `/orgs/*/repos`, `/repos/*/*/forks`, `/repos/*/*/generate` | write | prompt |
| `github-repo-settings` | `api.github.com`, `PATCH /repos/*/*` (visibility, name, archive), `POST /repos/*/*/transfer` | destructive | prompt |
| `github-access` | `api.github.com`, `PUT /repos/*/*/collaborators/*`, `POST /repos/*/*/keys`, `POST /user/keys`, `POST /user/gpg_keys`, `POST /user/ssh_signing_keys`, `PUT /orgs/*/memberships/*`, `POST /repos/*/*/hooks`, `POST /orgs/*/hooks` | destructive | prompt |
| `github-actions-secrets` | `api.github.com`, `PUT` `/repos/*/*/actions/secrets/*`, `/orgs/*/actions/secrets/*`, `/repos/*/*/environments/*/secrets/*` | destructive | prompt |
| `package-publish` | `PUT registry.npmjs.org/**`; `POST upload.pypi.org/legacy/**`; `PUT crates.io/api/v1/crates/new` | write | prompt |
| `git-push-delete` | git hosts, `git_push = "delete"` | destructive | prompt |
| `git-push-protected` | git hosts, `git_push = "protected_ref"` | destructive | prompt |
| `git-push-force` | git hosts, `git_push = "non_fast_forward"` | destructive | prompt |
| `git-push-protected-rewrite` | git hosts, `git_push = "protected_rewrite"` | destructive | **deny** |
| `chat-webhooks` | `POST` to `hooks.slack.com`, `discord.com` path `/api/webhooks/**`, `api.telegram.org` | write | prompt |

- **Git hosts** are `github.com`, `gitlab.com` and `bitbucket.org`, plus any exact host listed in `[gating] git_hosts` (user and managed layers).
- **Protected refs** default to `refs/heads/main`, `refs/heads/master` and `refs/heads/release/**`, plus any patterns from `[gating] protected_refs`. This list is a union across layers, so the project layer may add protected refs, which only tightens.

### Git push classification

A git smart-HTTP push is `POST <repo>/git-receive-pack`. GATE decodes the body (`Content-Encoding: gzip` included) and parses the **command section** as pkt-lines:

- **Format.** Each command is `<old-oid> SP <new-oid> SP <ref>`. The first may carry `NUL <capabilities>`. Object ids are 40 hex digits (SHA-1) or 64 (SHA-256), consistent within the request.
- **Signed pushes.** A `push-cert` block (`push-cert NUL <caps>` … `push-cert-end`) carries the commands inside the certificate. They are parsed from there.
- **End of section.** The section ends at the first flush packet (`0000`). Push options after it are ignored. The pack data follows and streams through.
- **Probe.** A body that is exactly `0000` (git's probe for large pushes) has no commands and is allowed.
- A malformed command section, or one over 64 KiB, makes every `git_push` rule match except `protected_rewrite`, so it prompts rather than being refused outright (a large tag push isn't refused for its size).

Each command is classified:
- **`delete`:** new-oid is all zeros.
- **`protected_ref`:** the ref matches a protected pattern.
- **`non_fast_forward`:** old-oid is non-zero and isn't an ancestor of new-oid. Decided by the ancestry walk below.
- **`protected_rewrite`:** one command is both `protected_ref` and `delete` or `non_fast_forward`: rewriting or deleting `main` or another protected branch. Its built-in rule denies without asking. An agent has no routine reason to do it, and a prompt for it is the babysitting muzzle exists to remove (and when unattended, a 60-second wait that ends in a denial anyway). The refusal names the rule; a person who means it runs the push outside the session, or sets the rule's action to `prompt` in their user config.
- **`foreign_repo`:** the push goes to a repository that isn't one of the project's remotes (below). Unlike the others, this is decided per request, not per command.

#### Pushes outside the project's remotes

A prompt-injected agent with a valid token can copy the code, or a secret, into a repository the developer can write but the project doesn't use: their own public repo, a fork, a fresh one. Gating `main` doesn't help there; the push is to a new repo's feature branch. So by default a push is expected to go to one of the project's remotes, and anything else prompts.

- **The project's remotes are read once, at session start,** from the effective git config of the project repository (`<gitdir>/config`, `config.worktree` and in-project includes, the same files the Project Guard snapshots), with muzzle's own parser; `git` is not executed. Every `remote.<name>.url` and `remote.<name>.pushurl` counts. The agent can add a remote during the session (`remote.*.url` is not a guarded key, so `git remote add` keeps working), but the snapshot doesn't change: a push to it prompts.
- **Matching.** A remote URL in any of git's forms (`https://host/owner/repo.git`, `ssh://git@host/owner/repo`, `git@host:owner/repo`) is reduced to `host` and repository path. A push request (`POST <path>/git-receive-pack`) is reduced the same way from its host and the path before `/git-receive-pack`. Both are compared after dropping any `user@` part (`https://oauth2@github.com/...`), lowercasing the host, removing one trailing `.git` and one trailing `/`, and percent-decoding the path. Port 443 and a missing port are the same. The path is compared case-sensitively except on `github.com`, `gitlab.com` and `bitbucket.org`, which treat owner and repo names case-insensitively.
- **More repos, by config:** `[gating] push_repos`, a list of `host/path` globs (`github.com/acme/*`), unioned across layers like `protected_refs`. A project file may add to it only after review (it is a trust-gated policy edit like any other project change).
- **Built-in rule `git-push-foreign-repo`**, class `write`, action `prompt`. In a non-interactive session the prompt resolves to deny (GATE-NI). `allow_session` keys on the repository path, so one approval covers further pushes to that repo in the session.
- **No repository, or no remotes:** every push is foreign and prompts. A session started outside a git repo that later runs `git init` and `git remote add` gets one prompt per new repo.
- **Renamed repositories ask once.** When a remote points at a repository's old name, the host redirects git's first request and git sends the push to the new name, which isn't a recorded remote. Updating the remote URL (`git remote set-url`) before the session ends it.
- **Fetch and clone are unaffected** (`git-upload-pack`), as is the GitHub API; `github-repo-create`, `github-gists` and the GraphQL mutation rule cover the API side.

#### Ancestry walk (forgery-resistant)

The agent can write anything in `{project}/.git`, so the walk trusts nothing that isn't content-addressed:

- It reads commit objects **only** from loose objects and pack files (index v2, offset and ref deltas) in the project's object directory, with muzzle's own read-only object reader.
- **It verifies every object's hash on read**, so a forged loose object can't claim a parent it doesn't have.
- It **ignores**:
  - the commit-graph file;
  - `info/grafts`;
  - `refs/replace/`;
  - `objects/info/alternates`;
  - the shallow file.
- **Fail closed.** The push counts as `non_fast_forward` when:
  - either object is missing or fails verification;
  - the repository is shallow;
  - the walk visits more than 100 000 commits or takes more than 200 ms.

## Break-Glass Prompt

### Presentation (through the PROC pty-relay hook)

1. **Pause.** Call `pause_output()` (PROC-PTY-003). The relay stops forwarding at a **ground-state boundary**: never in the middle of an escape sequence, so the overlay never lands inside one (PROC).
2. **Prepare the terminal.** Call `overlay()`. Then:
   - discard pending developer input (`tcflush(TCIFLUSH)`);
   - **make room (line-mode programs):** When the agent isn't on the alternate screen (a shell, a CLI printing lines, an inline TUI), the rows at the bottom hold its output. Drawing over them would erase that output for good, because the clear in step 6 can only blank them. So GATE first writes one index (`ESC D`) per box line, which moves the cursor down and scrolls the screen once it reaches the bottom, then moves the cursor back up by the same count (`CSI n A`, column kept). Existing text moves into scrollback instead of under the box, and the cursor the preamble saves sits on the same text it did before. Full-screen programs (alternate screen) skip this step: they own the whole screen and repaint after the redraw nudge.
   - write a mode preamble: save the cursor (DECSC), reset graphic attributes, disable mouse reporting and bracketed paste, show the cursor.
3. **Draw** a framed box at the bottom of the screen:

```
┌─ muzzle [K7QF] ───────────────────────────────────────────────┐
│ node (pid 4121) wants to reach  api.example.com:443            │
│ reason: [builtin] domain not in allowlist                      │
│                                                                │
│ [o] allow once   [s] allow for session   [a] always allow      │
│ [d] deny (default in 60s)                                      │
└────────────────────────────────────────────────────────────────┘
```

   - **Action prompts** show the class, method, host and concrete path, the matched rule ids, and each rule's `reason`. For example: `destructive: DELETE api.github.com/repos/acme/app`.
   - **Private IP literals** add the line `private network address (10.1.2.3)`. Hostnames aren't resolved before the prompt, so it shows no address for them.
   - **Sigil.** `[K7QF]` is the **session sigil**: 4 random characters, also printed in muzzle's startup line. Text the agent printed earlier can't carry the right sigil, so a box without it isn't a muzzle prompt.
   - **Sanitized text.** Every agent- or policy-controlled string (host, path, process name, reason) is shown with control, bidi and zero-width characters escaped as `\u{…}`. Each is capped in length (host 253, path 120, reason 160 characters, middle-truncated with `…`).
   - **Provenance.** Each `reason` is prefixed with the layer that supplied it: `[builtin]`, `[preset]`, `[managed]`, `[user]`, `[project]`. Repo-supplied text can't pose as muzzle's own.
4. **Arm input.** For the first **400 ms** after drawing, all input is discarded. After that, input is decoded:
   - escape sequences (CSI, SS3, OSC, DCS) and bracketed-paste content are discarded whole;
   - only single keypresses are recognized.
5. **Decide** (*Choices*).
6. **Restore.**
   - Clear the box and restore the cursor (DECRC).
   - Write a mode postamble that restores the terminal modes the agent had enabled, as tracked by the relay (PROC).
   - Call `resume()`.
7. **Redraw nudge.** Full-screen agents (Node TUIs) ignore a `SIGWINCH` when the size is unchanged, so GATE sets the pty size to one column narrower, then back, each with `TIOCSWINSZ` and a `SIGWINCH` to the agent's foreground process group, 50 ms apart.

### Choices

| Key | Network-access prompt | Action (gate rule) prompt |
|---|---|---|
| `o` | `approve_once`: this request only | `approve_once`: this request only |
| `s` | `allow_session`: the session key is added to the overlay | `allow_session`: the session key is added to the overlay |
| `a`, then `Enter` | `allowlist`: persist the exact host (with port, if not 443) to the project's `network.allow` through POL's writer. If that creates `muzzle.toml` in a preset-hinted session, the file also records the preset (POL-PERSIST-006). | **Not offered.** A rule's prompt can't be removed from the project layer (most-restrictive-wins), and allowing destructive actions permanently is a policy edit, not a break-glass choice. |
| `d`, `Esc`, `Ctrl-C`, `Ctrl-Z`, `Ctrl-D` | `deny`, recorded as `user_cancelled` | `deny`, recorded as `user_cancelled` |
| timeout | `deny` (`timeout`) | `deny` (`timeout`) |

- **Session keys:**
  - network: `host:port`;
  - action: (rule ids, `host:port`, method, concrete path), and for git pushes also the repository path and the set of refs pushed.
- **Always allow needs confirmation.** `a` changes the bottom line to `press Enter to always allow <host>, any other key to go back`. The confirmation box keeps the prompt's height, so redrawing it leaves no stray line. Only `Enter` confirms. Any other key returns to the choice line.
- **If the persist is refused** (POL-PERSIST-002: the file changed since it was trusted): the grant falls back to `approve_once`, and a second overlay shows the diff and the reason.
- **Timeout:** 60 s by default, configurable in user config with `[gating] prompt_timeout` (10–600 s).
- **Waiting.** While a prompt is open, the request waits. EGR holds the client connection, and the agent's client sees latency, not an error.

### Prompt lifecycle

| State | Event | Result |
|---|---|---|
| queued | same key arrives | joins the existing entry |
| queued | client connection closes | that waiter is dropped. If no waiters remain, the entry is removed (`cancelled`). |
| shown | developer decides | all waiters get the decision. Next queued entry is shown. |
| shown | all waiters' connections close | prompt stays until decided. Its decision still updates the overlay. |
| shown | timeout | `deny` (`timeout`) |
| any | session becomes degraded | every queued and shown prompt resolves `deny` (`audit_degraded`), and the overlay closes |
| any | shutdown begins, or the agent exits | every prompt resolves `deny` (`shutdown`), and the overlay closes before PROC restores the terminal |
| shown | muzzle receives `SIGTSTP` | the overlay closes, and the prompt goes back to the head of the queue. On `SIGCONT` it is redrawn with a fresh timeout and a fresh 400 ms input guard. |

Every resolution is recorded in `gate.decision`, including `cancelled`, `timeout` and `shutdown`.

### Queuing, deduplication and rate limits

- **One prompt at a time.** Further prompts queue in arrival order.
- **Deduplication.** Requests with the same session key while a prompt for that key is pending or queued all wait on that one prompt and receive its decision.
- **Repeated denials.** After the developer denies the same key twice in a session, later requests for it are denied without prompting (`auto_denied_repeat`).
- **Flood guard.**
  - **Trigger:** more than **10 prompts shown** within 60 s. Deduplicated and auto-denied requests don't count.
  - **Effect:** for the next 5 minutes, everything that would prompt is denied (`auto_denied_flood`). One notice appears on the overlay: `muzzle: too many requests needing approval; auto-denying for 5 min — [k] keep prompting`.
  - **Override:** pressing `k` (after the 400 ms guard) ends the auto-deny period. The override is recorded in `gate.decision`.
- **Queue cap.** At most 32 queued keys. Beyond that, new prompt-requiring requests are denied with `prompt_queue_full`.

### Non-interactive sessions

Every request that would prompt is denied immediately with reason `denied_noninteractive`. The `403` body names the host or rule, and how to allow it in policy.

### What the agent reads

Reason codes are for the audit log, `muzzle replay` and scripts. Text the agent reads (a `403` body, a git `ng` line, a tool's stderr) says what was blocked and why in plain words, and never carries a bare code. A git push refusal reads `ng <ref> muzzle: blocked: <what>, <why>`, for example `ng refs/heads/main muzzle: blocked: push to main, nobody at the terminal to approve`.

| Code | Plain reason |
|---|---|
| `denied_noninteractive` | nobody at the terminal to approve |
| `user_cancelled` | the developer said no |
| `timeout` | nobody answered the approval prompt in time |
| `auto_denied_repeat` | the developer said no to this twice in this session |
| `auto_denied_flood` | too many approval requests, so muzzle refuses them for 5 minutes |
| `prompt_queue_full` | too many approval requests are waiting |
| `shutdown`, `cancelled` | the session is ending |
| `audit_degraded` | muzzle can't write its audit log |
| `not_allowlisted` | the host isn't allowed in this session |
| `credential_unavailable` | muzzle can't read the credential it needs |
| `foreign_credential` | it carries a credential muzzle didn't issue |
| `gate_denied:<id>` | rule `<id>` refuses it |
| anything else | muzzle's policy refuses it |

In a git `ng` line, `<what>` comes from the ref update itself: `push to main`, `push to tag v1`, `delete branch keep`.

## Project Guard (D7)

### Why

The agent can write anywhere in `{project}`, and Landlock can't deny paths inside it (LNX). Some project files make code run **outside** the sandbox the next time the developer acts: a git hook when they commit, `core.fsmonitor` on their next `git status`, an MCP server definition when they next open their agent unsandboxed. The guard turns those writes into reviewed changes. Ordinary project code (a `Makefile`, `package.json` scripts, test files) is explicitly out of scope: the developer runs that knowingly.

### Guarded files

| Category | Paths | On change |
|---|---|---|
| **Git hooks** | The effective hooks directory: `core.hooksPath` if it resolves inside `{project}` (e.g. `.husky/`), otherwise `<gitdir>/hooks/`. Every entry in it. For a hook that is a symlink to a file inside `{project}`, the target file too. | **Quarantine immediately.** |
| **Git config** | `<gitdir>/config`, `<gitdir>/config.worktree`, each linked worktree's `config.worktree`, and every file pulled in through `include.path` or `includeIf.*.path` that resolves inside `{project}`. | **Revert dangerous keys immediately.** |
| **Git dir pointer** | The `{project}/.git` entry itself (directory identity, or the `gitdir:` line of a `.git` file). | **Re-resolve and re-arm** (*Gitdir changes*). |
| **Run-on-open and agent config** | `.vscode/tasks.json`, `.vscode/settings.json`, `.vscode/launch.json`, `.vscode/extensions.json`, `*.code-workspace` at the project root, `.devcontainer/` (all files), `.idea/workspace.xml`, `.envrc`, `mise.toml`, `.mise.toml`, `.mise/` (config), `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, `.codex/` (all files), plus any globs in `[guard] review_paths` (union across layers) | **Review at session end** (not reverted during the session). |

`<gitdir>` is resolved at session start. If `.git` is a file pointing outside `{project}` into a location the agent can't write, the hooks and config there need no guard. If no git repository exists, only the review category is guarded.

**Dangerous git config keys:**
- `core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `core.pager`, `core.editor`, `core.askPass`, `core.gitProxy`, `core.worktree`
- `sequence.editor`, `diff.external`, `credential.helper`, `credential.*.helper`, `gpg.program`, `gpg.*.program`
- `include.path`, `includeIf.*.path`, `extensions.worktreeConfig`
- every key under `alias.*`, `filter.*.*`, `diff.*.textconv`, `diff.*.command`, `merge.*.driver`, `remote.*.uploadpack`, `remote.*.receivepack`, `url.*.insteadOf`, `url.*.pushInsteadOf`

Other keys pass, so `git remote add` and `git push -u` keep working. Examples: `remote.*.url`, `remote.*.fetch`, `branch.*.remote`, `branch.*.merge`, `user.*`, `core.autocrlf`.

### Safe file operations

Every guard operation on `{project}` uses **directory handles opened at session start**:
- `<gitdir>`, the hooks dir and each guarded directory, opened `O_DIRECTORY|O_NOFOLLOW`, with device and inode recorded;
- operations relative to those handles (`openat`, `unlinkat`, `renameat`), with `O_NOFOLLOW` on every final component.

The guard never follows a symlink the agent could have planted. Its own storage is `<state dir>/guard/<session>/`, a protected path the agent can't touch:
- snapshots of hook and config bytes, in one file `snapshot` (records `<name>\t<len>\n<bytes>\n`), written once at session start and again when the guarded set is re-resolved. Its `project` record holds the project dir's device, inode and path, so a later `muzzle guard review` can check it is acting on the same directory;
- quarantined files, in `quarantine/`, created on first use: each quarantined hook's bytes or link text, and each reverted config file's agent version;
- `quarantine/manifest`, one record per quarantined item, appended as it is quarantined: `<n> <kind> <mode, octal> <file name length> <path length>\n<file name><path relative to {project}>\n`, where kind is `hook`, `link` or `config`;
- `quarantine/resolved`, one line `<n> <outcome>` per item a review decided (`restored` or `kept_blocked`). An item is **unresolved** if it is the latest manifest record for its path and has no line here. A non-interactive session leaves everything unresolved.

### Mechanism

- **Snapshot at session start.** For each guarded file, record its bytes (hooks and config) or its hash (review category), plus mode, inode and, for symlinks, the link text. Config files are parsed by muzzle's own git-config reader: no execution, and no includes resolved outside `{project}`.
- **Watching.**
  - Linux: inotify on the hooks dir, `<gitdir>`, each worktree dir, the dirs of included config files, `{project}` and each review-category dir, for `IN_CREATE`, `IN_MODIFY`, `IN_ATTRIB`, `IN_MOVED_TO`, `IN_MOVED_FROM`, `IN_DELETE`, `IN_CLOSE_WRITE`.
  - macOS: kqueue `EVFILT_VNODE` on the same directories and files. Directory watches catch atomic rename-over writes, such as git's `config.lock` → `config`.
  - **Overflow** (`IN_Q_OVERFLOW`, or a kqueue error): the guard **rescans every guarded file** against its snapshot.
  - **Watch failure:** if a watch can't be set up (inotify watch limit, kqueue fd limit), the guard falls back to rescanning every second for the affected files. It emits one warning notice to the CLI and records it in `sandbox.applied`.
- **Quarantining a hook.** When a hook entry appears, changes content or mode, or becomes a symlink:
  1. Read it through the hooks-dir handle (`O_NOFOLLOW`; for a symlink, `readlinkat`). Copy its bytes or link text to `<state dir>/guard/<session>/quarantine/`.
  2. If a file snapshot existed, write it back with its original mode: to a temp name with `O_CREAT|O_EXCL|O_NOFOLLOW`, then `renameat` over the entry. The rename replaces the entry atomically, so git never finds the hook missing.
  3. Otherwise `unlinkat` it, and for a symlink snapshot recreate the link.
  4. Record a `guard.quarantine` audit event (file name, hash, size; never content).
- **Reverting config.** When a guarded config file changes:
  1. Parse the new content.
  2. If no dangerous key differs from the snapshot, stop.
  3. Take git's lock: create `config.lock` in the same directory with `O_CREAT|O_EXCL|O_NOFOLLOW`. If it already exists (a git command is mid-write), retry for up to 1 s, then proceed without it. An agent holding the lock forever must not block the revert.
  4. Write the reverted content: dangerous keys restored to their snapshot values, benign changes in the same write kept, and formatting outside the reverted keys preserved.
  5. `renameat` it over the config file.
  6. Record `guard.revert` with the key names. Values are never recorded, because they may hold credentials such as `credential.helper` arguments.
- **Gitdir changes.** If the `{project}/.git` entry changes identity, or a `.git` file's `gitdir:` line changes, the guard:
  1. re-resolves `<gitdir>`;
  2. opens new directory handles and re-arms watches;
  3. guards the new gitdir against an **empty baseline**. Every hook there is quarantined, and every dangerous config key is reverted to absent. The agent created that state, so none of it was reviewed.

  Records `guard.revert` with reason `gitdir_changed`.
- **Final sweep.** At shutdown, before PROC restores the terminal, every guarded file is compared with its snapshot again and the same actions are applied. Changes the watcher missed are still caught.
- **Leftovers from a crash.** At session start, if `<state dir>/guard/` holds unresolved quarantine items from a session with no seal, the developer is told how many and how to run `muzzle guard review <session>`.

**Residual window.** Between the agent's write and the watcher's reaction (milliseconds), a developer running `git commit` in *another* terminal could execute the new hook. This is documented. Closing it would need a deny inside `{project}`, which Landlock can't express.

### Session-end review

**Interactive:** after the final sweep, if anything was quarantined or reverted, or a review-category file changed, an overlay lists each item with a short, sanitized diff:
- **Quarantined hooks and reverted keys** default to **keep blocked**. The developer can restore the agent's version item by item (`r`, then `Enter` to confirm). This writes it back with the safe file operations and records `guard.restored`.
- **Review-category files** default to **keep** (they weren't reverted). The developer can revert to the snapshot (`v`, then `Enter`). Their diff is shown with a warning line naming what the file can execute (for example, `MCP server command`, `VS Code task`).

The outcome of each item is recorded in a `guard.review` event.

**Non-interactive:** no overlay. The stderr summary names the counts and `muzzle guard review <session>`, and blocked items stay blocked.

**Later, offline (`muzzle guard review`).** GATE lists the stored sessions with their unresolved counts and reviews one from its stored state alone:
- It opens `{project}` `O_DIRECTORY|O_NOFOLLOW` and refuses unless its device and inode match the `project` record.
- Each unresolved item gets the same overlay, choices and default as at session end (keep blocked; `r` then `Enter` restores the agent's version). Restoring walks to the item's parent from the project handle, never following a symlink, and writes through an exclusive temp file renamed into place (a hook symlink is recreated as a link).
- Each outcome is appended to `quarantine/resolved`. The session's log is sealed, so no audit event is written; the `resolved` file is the record.
- Review-category files are not part of it: nothing was blocked, and their snapshots are hashes only.

## Degraded Behavior (AUD-FAIL-003)

- `network_access` and `evaluate` return `deny` (`audit_degraded`) for every new decision, without prompting.
- Open prompts resolve to `deny` (*Prompt lifecycle*).
- The project guard keeps quarantining and reverting, because those actions only restrict.

## Implementation Notes

- **Built-in rules live in code.** They are built by `gate::builtin_rules` with `[builtin]` provenance, not stored in POL's base layer. The multi-method and multi-path `match` shapes they need are GATE's own.
- **No git library.** Two small in-crate readers replace `gix`:
  - `gate::push` reads loose objects and pack files (index v2, `OFS_DELTA`/`REF_DELTA`) and hashes every object it returns (SHA-1 or SHA-256, by object-id length). It never opens the commit graph, grafts, `refs/replace/`, alternates or the shallow file, so nothing the agent could forge is ever trusted.
  - `gate::guard::gitcfg` parses git config line by line (headers with or without subsections, inline entries, continuations, comments) and rewrites only the lines of reverted keys, so formatting and benign changes survive (GATE-GRD-010).

  Nothing ever executes `git`. The guard's fd-relative file operations (`openat`/`unlinkat`/`renameat` with `O_NOFOLLOW`) and its watchers (inotify through `/proc/self/fd/N` on pinned handles; kqueue `EVFILT_VNODE` on directories and files) use `libc` directly.
- **Testability.** The prompt overlay is behind the `Overlay` trait (open, write, read with timeout, close, nudge), so queueing, input-guard and timeout behavior are tested with a scripted fake.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|----------|--------|------------------------|-----------|
| Unknown hosts | Prompt (interactive) or deny (non-interactive), before any DNS lookup; `network.unknown` may only tighten in the project layer | Always deny | The break-glass requirement, without letting a repo relax it. |
| Rule conflicts | Most restrictive wins; nothing lifts `deny` | First match wins | Order-independent and safe under layer merging. |
| Unmatched intercepted requests | Allow, with built-in rules for GitHub's sensitive endpoints and package publishing, plus CRED's foreign-credential denial | Prompt all writes | Prompting every POST to an LLM API would make the tool unusable. The exfiltration routes through bound hosts are enumerated instead. |
| "Always" for action prompts | Not offered | Persist an allow rule | Can't override a higher-layer prompt rule. Permanent destructive approval belongs in policy, not a keypress. |
| Prompt integrity | Sigil, sanitized and provenance-tagged text, flushed and guarded input, confirm for "always", flood guard, repeat auto-deny | Draw and read a key | Prevents spoofing, typed-ahead approvals and approval fatigue. |
| Session approvals | Concrete (host:port, path, repo, refs) | Path templates | A template would let one approval cover other repos or resources. |
| Force-push detection | Local ancestry walk over hash-verified objects only; anything uncertain is non-fast-forward | Server-side only; trust commit-graph | The only signal available at the proxy. Everything the agent could forge is ignored. |
| Guard enforcement | Watch + immediate quarantine/revert + final sweep + review | Deny inside `{project}`; review only at end | Landlock can't deny there. Reverting immediately shrinks the window for unsandboxed execution to milliseconds. |
| Guard file operations | Pinned directory handles, no-follow, storage in the protected state dir | Paths inside `.git` | A planted symlink would otherwise turn the guard's own writes into an arbitrary-file primitive. |
| Config revert granularity | Dangerous keys only, honoring git's lock | Whole file | Keeps `git remote add` and `push -u` working, and doesn't corrupt a concurrent git write. |

## Open Questions & Future Decisions

### Resolved
1. ✅ Built-in GitHub sensitive-endpoint and publish rules (B3-5). Probe fixes applied 2026-12-10.

### Cascade obligations
- PROC: `pause_output()` must stop at a VT ground-state boundary, and the relay must track the agent's terminal modes for the postamble (applied to PROC in this batch).
- CLI (Batch 4): `muzzle guard review <session>`.

### Deferred
1. Rule packs for cloud CLIs (GCP and Azure REST deletes). AWS needs SigV4-aware parsing, which also blocks credential substitution (CRED).
2. GraphQL inspection beyond the operation type, such as specific mutation names.
3. Prompting for pushes to repositories other than the project's own remotes.
4. Gating local destructive actions (e.g. `rm -rf` outside git). Deep AST inspection is a v0.2+ non-goal.
5. GitLab and Bitbucket sensitive-endpoint rules.

## References

- HLD: Approach §3; Goal 4; Key Design Decisions
- PROC: PROC-PTY-003 (pause/overlay/resume), shutdown ordering, job control
- EGR: network-access and evaluate call points, address classes, interception trigger, body buffering
- CRED: `destination_mismatch` and `foreign_credential` signals
- POL: POL-PERSIST-001/002 (allowlist persistence and fallback), `[[gate]]`, `[gating]`, `[guard]`, named-entry merge
- AUD: `gate.decision`, `guard.*`, AUD-FAIL-003
- LNX: inability to deny inside `{project}` (motivation for the guard)
