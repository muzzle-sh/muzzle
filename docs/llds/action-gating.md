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

`network.unknown` defaults to `"deny"`: an unknown host is refused at once, with no prompt. The point of muzzle is that nobody babysits the agent, and a prompt per unfamiliar host is the main source of decision fatigue. A developer who prefers to approve hosts one by one sets `network.unknown = "prompt"` in the user config. Its merge is most-restrictive: any layer that sets `"deny"` wins, and `"prompt"` applies only when some layer sets it and none sets `"deny"`. **The project layer may set only `"deny"`**, so a cloned repo can never turn prompting back on.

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

- **Routine fields** (the top-level fields of the mutation operation; every field must be on the list): `createPullRequest`, `updatePullRequest`, `markPullRequestReadyForReview`, `convertPullRequestToDraft`, `mergePullRequest` (the session's own pull requests only, below), `requestReviews`, `addPullRequestReview`, `submitPullRequestReview`, `addPullRequestReviewComment`, `addPullRequestReviewThread`, `addComment`, `updateIssueComment`, `createIssue`, `updateIssue`, `addLabelsToLabelable`, `removeLabelsFromLabelable`, `addAssigneesToAssignable`, `addReaction`, `removeReaction`. Not routine, so still asking: closing, deleting, anything on settings, access, branches or protection, and every field not on the list.
- **Merging the session's own pull requests is routine.** It lands the agent's work on the base branch the way a fast-forward push does, and a plain push to a protected branch of the project's repositories no longer asks either (§ Built-in rules). A pull request is the session's own when its head commit is the commit this session last pushed to its head branch (the record from § Rewriting the session's own push), in one of the project's repositories. Anyone else's pull request, including a teammate's work in progress, still asks, and so does the agent's own once someone else has pushed to its branch. Who opened the pull request doesn't matter: an agent opening one for a teammate's branch must not be able to merge it unasked. The `nodes` lookup asks a pull request for `headRefName`, `headRefOid` and `headRepository { nameWithOwner }` too; those answers are not cached, since the head moves. The host's own branch protection still applies: a merge GitHub refuses (required reviews or checks) fails there.
- **The project's repositories** are the GitHub remotes read at session start (GATE-PUSH-009) plus `[gating] push_repos`.
- **Which objects a mutation names.** GraphQL addresses objects by opaque node ID, so muzzle collects every ID the mutation passes: each string under an input key ending in `Id` or `Ids`, from the JSON `variables` and from literal arguments in the operation text. It resolves them with one read-only query of its own, `nodes(ids: …)` asking each node's repository `nameWithOwner`, sent to `api.github.com` before the mutation leaves the proxy. Results are cached per ID for the session.
- **People are references, not targets.** An ID that resolves to a user, bot, organization or team (a reviewer or an assignee) doesn't count against the mutation, but at least one ID must be in the project's repositories.
- **The lookup goes through muzzle's own proxy**, without an `Authorization` header, so the session's GitHub credential is injected the usual way (CRED § `substitute`) and the query is audited like any other request. On Linux muzzle publishes the lookup's source port to the proxy's peer check (EGR-AUTH-005) for the length of the request.
- **Fail closed.** The rule asks (and an unattended session denies) when: a field isn't routine; an ID can't be resolved or belongs to another repository; the body is a batch, the variables aren't an object, the text has fragments or directives, or a literal ID contains an escape; or the lookup fails or takes more than 3 s. Failed lookups aren't cached, so the next mutation tries again.
- **Why an exfiltration channel stays shut.** A comment or issue on someone else's public repository can carry a secret out just like a push can, so routine writes go through only on the project's own repositories, like pushes (GATE-PUSH-011).

The REST API's merge endpoint, `PUT /repos/{owner}/{repo}/pulls/{number}/merge`, asks under the built-in rule `github-rest-merge` (write, prompt) on every repository: telling whether the pull request is the session's own would take another lookup, and `gh` merges through GraphQL.

The REST API gets the same line. Write requests (`POST`, `PATCH`, `PUT`) to `api.github.com/repos/{owner}/{repo}/…` on a repository that isn't one of the project's ask under the built-in rule `github-rest-foreign-write` (write, prompt). Writes on the project's own repositories pass as before, except for the paths the other built-in rules already gate.

### Built-in rules (base layer)

| `id` | Match | Class | Action |
|---|---|---|---|
| `github-rest-delete` | `api.github.com`, `DELETE` | destructive | prompt |
| `github-graphql-mutation` | `api.github.com`, path `/graphql`, `graphql = "mutation"` | write | prompt |
| `github-gists` | `api.github.com`, `POST`/`PATCH` `/gists/**`, `POST /gists` | write | **deny** |
| `github-rest-merge` | `api.github.com`, `PUT /repos/*/*/pulls/*/merge` | write | prompt |
| `github-repo-create` | `api.github.com`, `POST` `/user/repos`, `/orgs/*/repos`, `/repos/*/*/forks`, `/repos/*/*/generate` | write | prompt |
| `github-repo-settings` | `api.github.com`, `PATCH /repos/*/*` (visibility, name, archive), `POST /repos/*/*/transfer` | destructive | prompt |
| `github-access` | `api.github.com`, `PUT /repos/*/*/collaborators/*`, `POST /repos/*/*/keys`, `POST /user/keys`, `POST /user/gpg_keys`, `POST /user/ssh_signing_keys`, `PUT /orgs/*/memberships/*`, `POST /repos/*/*/hooks`, `POST /orgs/*/hooks` | destructive | prompt |
| `github-actions-secrets` | `api.github.com`, `PUT` `/repos/*/*/actions/secrets/*`, `/orgs/*/actions/secrets/*`, `/repos/*/*/environments/*/secrets/*` | destructive | prompt |
| `package-publish` | `PUT registry.npmjs.org/**`; `POST upload.pypi.org/legacy/**`; `PUT crates.io/api/v1/crates/new`; `POST`/`PUT plugins.gradle.org/api/v1/publish/**` (the Gradle Plugin Portal's publish API; Maven Central takes uploads on other hosts, which aren't allowed) | write | prompt |
| `git-push-delete` | git hosts, `git_push = "delete"` | destructive | prompt |
| `git-push-force` | git hosts, `git_push = "non_fast_forward"` (a rewrite of this session's own push doesn't count, § Rewriting the session's own push) | destructive | prompt |
| `git-push-protected-rewrite` | git hosts, `git_push = "protected_rewrite"` | destructive | **deny** |
| `git-push-ci` | git hosts, `git_push = "ci_change"` (§ CI definitions) | write | prompt |
| `github-contents-ci` | `api.github.com`, `PUT /repos/*/*/contents/{path}` with a CI path (§ CI files through the API) | write | prompt |
| `github-git-refs` | `api.github.com`, `POST /repos/*/*/git/refs`, `PATCH /repos/*/*/git/refs/**` | destructive | prompt |
| `chat-webhooks` | `POST` to `hooks.slack.com`, `discord.com` path `/api/webhooks/**`, `api.telegram.org` | write | prompt |

- **Gists are refused, not asked.** A gist, secret ones included, is a paste anyone with its URL can read: an exfiltration channel on an allowed host, with no routine part in coding work. A prompt for it is either fatigue or, unattended, a 60-second wait that ends in a denial anyway. So the rule denies (`gate_denied:github-gists`). A developer who wants gists in sessions sets the rule's action to `prompt` or `allow` in a `[[gate]]` entry of their user config.
- **A plain push to a protected branch has no built-in rule.** A fast-forward push to `main` on one of the project's remotes is how agent work lands; a prompt for it taught developers to approve it unread. Rewriting or deleting a protected branch stays refused (`git-push-protected-rewrite`), and a push to a repository that isn't the project's asks (`git-push-foreign-repo`). The `protected_ref` class stays, so a `[[gate]]` entry with `git_push = "protected_ref"` and action `prompt` brings the prompt back.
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
- **`non_fast_forward`:** old-oid is non-zero and isn't an ancestor of new-oid. Decided by the ancestry walk below, except for a rewrite of this session's own push (below).
- **`protected_rewrite`:** one command is both `protected_ref` and `delete` or `non_fast_forward`: rewriting or deleting `main` or another protected branch. Its built-in rule denies without asking. An agent has no routine reason to do it, and a prompt for it is the babysitting muzzle exists to remove (and when unattended, a 60-second wait that ends in a denial anyway). The refusal names the rule; a person who means it runs the push outside the session, or sets the rule's action to `prompt` in their user config.
- **`foreign_repo`:** the push goes to a repository that isn't one of the project's remotes (below). Unlike the others, this is decided per request, not per command.
- **`ci_change`:** the command changes a CI definition (`.github/workflows/**` and the other CI paths) against what the remote already has (§ CI definitions).

#### Pushes outside the project's remotes

A prompt-injected agent with a valid token can copy the code, or a secret, into a repository the developer can write but the project doesn't use: their own public repo, a fork, a fresh one. Gating `main` doesn't help there; the push is to a new repo's feature branch. So by default a push is expected to go to one of the project's remotes, and anything else prompts.

- **The project's remotes are read once, at session start,** from the effective git config of the project repository (`<gitdir>/config`, this checkout's `config.worktree`, which for a linked worktree is in its admin dir, and includes inside `{project}` or `<gitdir>`: the same files the Project Guard snapshots), with muzzle's own parser; `git` is not executed. Every `remote.<name>.url` and `remote.<name>.pushurl` counts. The agent can add a remote during the session (`remote.*.url` is not a guarded key, so `git remote add` keeps working), but the snapshot doesn't change: a push to it prompts.
- **Matching.** A remote URL in any of git's forms (`https://host/owner/repo.git`, `ssh://git@host/owner/repo`, `git@host:owner/repo`) is reduced to `host` and repository path. A push request (`POST <path>/git-receive-pack`) is reduced the same way from its host and the path before `/git-receive-pack`. Both are compared after dropping any `user@` part (`https://oauth2@github.com/...`), lowercasing the host, removing one trailing `.git` and one trailing `/`, and percent-decoding the path. Port 443 and a missing port are the same. The path is compared case-sensitively except on `github.com`, `gitlab.com` and `bitbucket.org`, which treat owner and repo names case-insensitively.
- **More repos, by config:** `[gating] push_repos`, a list of `host/path` globs (`github.com/acme/*`), unioned across layers like `protected_refs`. A project file may add to it only after review (it is a trust-gated policy edit like any other project change).
- **Built-in rule `git-push-foreign-repo`**, class `write`, action `prompt`. In a non-interactive session the prompt resolves to deny (GATE-NI). `allow_session` keys on the repository path, so one approval covers further pushes to that repo in the session.
- **No repository, or no remotes:** every push is foreign and prompts. A session started outside a git repo that later runs `git init` and `git remote add` gets one prompt per new repo.
- **Renamed repositories ask once.** When a remote points at a repository's old name, the host redirects git's first request and git sends the push to the new name, which isn't a recorded remote. Updating the remote URL (`git remote set-url`) before the session ends it.
- **Fetch and clone are unaffected** (`git-upload-pack`), as is the GitHub API; `github-repo-create`, `github-gists` and the GraphQL mutation rule cover the API side.

#### Rewriting the session's own push

Agents rebase and amend their own feature branches, then force-push. Asking for that stalled an unattended run on its own work (Shortlink run, 2026-12-21: two `--force-with-lease` prompts timed out). A force push goes through without asking when the branch's current tip on the remote is a commit this session pushed there:

- **What muzzle remembers.** For each `git-receive-pack` request it forwards to one of the project's remotes, muzzle reads the host's answer (§ Reading the push result) and records, for each ref the host reports `ok`, that command's new-oid against the reduced repository (GATE-PUSH-010) and the ref, in memory for the session. An `ok` for a delete removes the entry; a later accepted push replaces it. A ref the host rejects (`ng`) keeps its earlier entry, since the host left that ref where it was. A request GATE refused, one whose command section couldn't be parsed, and one whose answer can't be read record nothing.
- **The check.** A command that the walk would classify `non_fast_forward` isn't, when its ref isn't protected, the request isn't `foreign_repo`, and its old-oid equals the recorded new-oid for that repository and ref.
- **Why old-oid can be trusted here.** The agent writes the request, but the server applies a command only if old-oid is the ref's current value (`receive-pack` compares and swaps; `--force-with-lease` relies on it). A forged old-oid makes the push fail instead of overwriting anyone's commit. If someone pushed on top since, the remote tip isn't the recorded value, and the force push asks.
- **Still asking:** a branch someone else pushed, or this agent in an earlier session; a repository that isn't the project's. A protected branch stays refused (`protected_rewrite`).

#### Reading the push result

The record follows what the host accepted, not what the agent sent. Recording at forward time broke the merge rule in the Shortlink run (2026-12-22): the agent pushed `feat/cli`, then pushed a commit adding `.github/workflows/ci.yml`, which GitHub rejected (the token lacked the `workflow` scope). muzzle had recorded the rejected commit, so the pull request, whose head was the accepted push, no longer matched and its merge asked.

- **Where the answer comes from.** With its allow verdict for a parsed push that isn't `foreign_repo`, GATE hands EGR a response observer (EGR § Response observers). EGR passes it the response's status and headers, then the body as decoded bytes: de-chunked and decompressed, over HTTP/1.1 and HTTP/2 alike. The observer only reads: git receives the response unchanged.
- **What the answer must be.** Status `200` and `Content-Type: application/x-git-receive-pack-result`. Anything else records nothing.
- **Sideband.** The body is pkt-lines. When the request's capabilities asked for `side-band-64k` or `side-band` (every current git does), the first byte of each pkt-line names its band:
  - band 1 carries the report-status, itself pkt-lines, and a report-status line may be split across band-1 packets at any byte, so band-1 payloads are joined and parsed as one stream;
  - band 2 is progress, including a hook's `remote:` messages such as GitHub's rejection text; it is skipped, not buffered;
  - band 3 is a fatal error: nothing is recorded.

  Without a sideband, the body is the report-status itself.
- **Report-status.** The first line must be `unpack ok`; otherwise the pack wasn't stored, no ref moved, and nothing is recorded. Then one line per ref, `ok <ref>` or `ng <ref> <reason>`, then a flush packet. Under `report-status-v2`, `option` lines may follow an `ok`: `option forced-update` is ignored, and any other option (`refname`, `old-oid`, `new-oid`: the host applied something other than the command) drops that ref.
- **Matching.** Only refs among the request's commands are recorded, each with its command's new-oid. An `ok` for a ref the request didn't name is ignored, and a command the report doesn't mention isn't recorded. An atomic push the host refuses reports `ng` for every ref.
- **When.** At the flush packet that ends the report-status, before EGR forwards the bytes holding it, so a merge the agent sends right after the push finds the record.
- **Fail closed.** Nothing is recorded for the request when:
  - the request didn't ask for `report-status` or `report-status-v2`;
  - a pkt-line length is malformed, or the report-status exceeds 64 KiB;
  - the body ends, the upstream connection fails or the stream is reset before the report's flush (EGR reports the response cut off);
  - band 3 appears.

  The observer declares a 1 MiB decoded limit (progress text counts toward it; the report-status's 64 KiB counts band-1 payload only) and tells EGR it's done at the report's flush, so EGR stops decoding the rest.

  A missing record never refuses anything by itself: the next force push of that branch, or the merge of its pull request, asks, as it did before the ledger existed.
- **Only what the host answered.** A push the host accepts and a server-side process later undoes isn't seen; the merge then finds a different head and asks.

#### CI definitions

A CI workflow runs on the host with the repository's secrets and token, triggered by the push itself. GitHub guards workflow files with a token scope of their own (`workflow`), and an OAuth token from `gh auth login` doesn't have it, so in Shortlink run 5 (2026-12-23) the agent's `.github/workflows/ci.yml` push failed and it committed the file under `ci/` instead. muzzle holds the token, so the developer can add the scope; then the agent could push any workflow, and a workflow can send every Actions secret anywhere. So a push that changes a CI definition asks, the way GitHub's scope check would have refused it, and an approved one goes through. Triggering an existing workflow (`POST /repos/{owner}/{repo}/actions/workflows/{id}/dispatches`, `gh workflow run`) runs reviewed code and stays allowed.

This closes the direct route, not every one: CI also runs the repository's own scripts (a `Makefile`, the tests), and an agent can change those freely. The rule makes a new trigger, new permissions or a new secret reference visible before it runs.

- **CI paths.** Built in: `.github/workflows/**`, `.github/actions/**` (composite actions a workflow runs with `uses: ./.github/actions/x`), `.gitlab-ci.yml`, `bitbucket-pipelines.yml`. `[gating] ci_paths` adds globs (POL § Path patterns, relative to the repository root; `*` within one path component, `**` across components; a trailing `/**` also matches the directory itself, so replacing `.github/workflows` with a symlink or a file is a change), a union across layers, so a project file may add paths, which only tightens.
- **What changed.** For each command that isn't a delete, muzzle compares the CI entries (paths matching a CI path, with their mode and blob id) of the new commit's tree with those of a base tree. A path added, removed, or with a different blob id or mode is a change; a rename is a removal and an addition. A gitlink (submodule) at a CI path counts by its commit id. muzzle reads the trees with the object reader of the ancestry walk (same objects, same hash verification, nothing from `git`), descending only into directories a CI path can match.
- **The base, for a ref the remote has** (old-oid not zero): old-oid's tree. The host applies the command only if old-oid is the ref's current value (the same compare-and-swap that § Rewriting the session's own push relies on), so a forged old-oid makes the push fail, not slip through.
- **The base, for a new branch or tag** (old-oid zero): the remote's protected branches, as the host advertised them for this push. Before every push, git asks the host for its refs (`GET <repo>/info/refs?service=git-receive-pack`); that request goes through muzzle, and its answer comes from the host over muzzle's own TLS connection, so the agent can't forge it. muzzle reads the advertisement with a response observer (EGR § Response observers) and keeps, for the session, the latest list of advertised protected refs (GATE-BI-003) and their commit ids per reduced repository.
  - **Fork point.** A new ref is not a `ci_change` when its CI entries equal those of a protected ref's commit or of the commit where the new ref left it (a merge base of the two, found by the ancestry walk under its limits). That is the change a pull request would show: a branch made from an older `main` that never touched its CI files doesn't ask because `main`'s workflows have changed since. A protected branch only changes through a fast-forward push, which this same check covers, or through a person, so the CI files in its history were reviewed. Accepted risk: a branch made from an old commit brings back that commit's workflows, which may since have been removed; they were reviewed when they ran, and CI runs the agent's scripts anyway.
  - **Several protected refs.** Matching any one is enough (a branch from `release/1.x` with that branch's workflows doesn't ask). The record names the first match in this order: `refs/heads/main`, `refs/heads/master`, then the rest by name.
  - **A protected ref whose commit isn't in the local repository** (pushed since the agent last fetched, common when parallel agents merge to `main`) is skipped; the others still count. When none of them can be read and at least one is missing (an id of the repository's hash length that isn't there), the push is refused at once, without a prompt: the agent only has to `git fetch` and push again for the fork point to be found, and a prompt would ask the developer to approve a change nobody can see (and a session approval of an uninspected push covers only that ref and commit, so each new commit would ask again). The `ng` line reads `main changed on the host since your last fetch, so muzzle can't check this push's CI files; run git fetch and push again`, naming the skipped refs; the record's reason is `ci_base_not_fetched`, with `ci_inspect` naming them. When another protected ref can be read but doesn't match, the push asks as before, with its changes listed against that ref and the skipped refs named: the developer can see the change, and a fetch may never bring the skipped ref (a `--single-branch` clone, a push to another remote, a tip only in an alternates store), so a refusal could repeat forever (gap review 2026-12-27; user decision). A protected ref whose commit fails verification or doesn't parse, or whose advertised id has the wrong length, is skipped and asks too: fetching wouldn't help. The refusal stands in for the prompt only: where policy resolves `ci_change` to `allow`, the push is allowed as before, when another rule also asks about the push (a force push, a foreign repository), the refusal wins and nothing is asked, and when a `deny` rule matches the push (say `git-push-protected-rewrite`), that rule's reason is the one recorded and shown. It comes right after the degraded-audit check, before the non-interactive, flood and repeated-denial checks, so an unattended agent also gets the fetch hint (user decisions 2026-12-27). The push's other refs keep the usual `ng` line. It isn't a prompt, so it doesn't count toward the flood guard or the repeated-denial rule. In Bench round 2026-12-27 the old prompt asked shortlink twice and stalled swarm and longrun for 5 minutes each; swarm got through by merging `origin/main` and pushing again.
  - **An empty repository** advertises only the placeholder `capabilities^{}`: the record exists and lists no protected ref, so the base is empty and any CI file asks. This includes the first push of `main` for a project that already has workflows: it asks once.
  - **A large advertisement.** The observer reads up to 16 MiB and keeps the protected refs it has read when the body is cut off or the limit is reached. A shorter list can only make more pushes ask, never fewer.
- **Tags.** An annotated tag's new-oid is a tag object: muzzle follows it to the commit (at most 8 levels). A tag that names a tree or a blob counts as a `ci_change` that can't be inspected.
- **Fail closed.** The command counts as a `ci_change`, and the record says why it couldn't be inspected (`ci_inspect`), when:
  - an object on the pushed side or the base (a commit, tree or tag) is missing locally, fails verification or doesn't parse;
  - a new ref is pushed and no advertisement was read for that repository in this session;
  - a new ref matches none of the protected refs that could be read, and one was skipped; or none could be read and none is missing (all corrupt or of the wrong length). When none could be read and one is missing, it refuses instead (above);
  - the comparison reads more than 50 000 tree entries or takes more than 200 ms.

  A malformed command section already makes every `git_push` rule except `protected_rewrite` match (GATE-PUSH-004), this one included.
- **Built-in rule `git-push-ci`**, class `write`, action `prompt`. Unattended, the prompt resolves to deny (GATE-NI), and the `ng` line reads `push changing CI definitions (.github/workflows/ci.yml), nobody at the terminal to approve`. A foreign-repo push that also changes CI files gets one prompt naming both rules.
- **What the prompt shows.** The rule, the repository and ref, then each changed CI path with `added`, `modified` or `removed` and its line count before and after (`.github/workflows/ci.yml  modified  40 → 52 lines`; a blob over 1 MiB or with a NUL byte shows its size instead), at most 10 paths and then `and N more`, and the command to read the change in another terminal: `git diff <base>..<new> -- <paths>` with full object ids. A prompt whose push couldn't be inspected says so and why, in place of the list.
- **Approving for the session** keys on the repository and the exact change (each changed path with its new mode and blob id, or its removal), not on the refs: pushing the same reviewed files to another branch, or after a rebase, doesn't ask again; any other change to a CI file does. When another rule asks about the same push as well (a force push, a delete), the key keeps the refs too, so the approval never covers more than that rule's own approval would.
- **The audit record.** The `gate.decision` for a push with a `ci_change` carries `ci` with the changed paths and their kinds (at most 50), the base (`old`, a protected ref's name, or `empty`) and, when inspection failed, `ci_inspect` with the cause. The outcome is the prompt's (`approve_once`, `allow_session`, `user_cancelled`, `timeout`, `denied_noninteractive`, …).

#### CI files through the API

The GitHub API can change files without a push, so the same rule needs API counterparts:
- **`github-contents-ci`:** `PUT /repos/*/*/contents/{path}` where the percent-decoded path matches a CI path; class `write`, action `prompt`. (`DELETE` already asks under `github-rest-delete`.) The same endpoint for other files is a commit to a branch, as routine as a push.
- **`github-git-refs`:** `POST /repos/*/*/git/refs` and `PATCH /repos/*/*/git/refs/**`, the Git Data API's ref writes; class `destructive`, action `prompt`. A ref write points a branch at a commit made server-side, which muzzle can't inspect, and `PATCH` with `"force": true` rewrites a branch, `main` included, which a push could never do unasked. Creating blobs, trees and commits moves no ref and stays allowed; `git push`, `gh pr` and `gh release` don't use these endpoints.
- `createCommitOnBranch` (GraphQL) isn't a routine field, so it already asks.

#### Ancestry walk (forgery-resistant)

The agent can write anything in `{project}/.git`, so the walk trusts nothing that isn't content-addressed:

- It reads commit objects **only** from loose objects and pack files (index v2, offset and ref deltas) in `<gitdir>/objects` (for a linked worktree, the common dir's), with muzzle's own read-only object reader.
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

In a detached session the developer's terminal is the attached terminal (PROC § Interactivity, DASH § Attach): every step below applies to it. "Discard pending developer input" drops the attached terminal's `in` bytes not yet written to the pty, and the 400 ms input guard counts from when the overlay was sent to that terminal. With nothing attached there is no terminal to draw on, and *Non-interactive sessions* applies.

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
  - action: (rule ids, `host:port`, method, concrete path), and for git pushes also the repository path and the set of refs pushed; for `git-push-ci`, the repository path and the CI change in place of the refs (§ CI definitions).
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

Every request that would prompt is denied immediately with reason `denied_noninteractive`, unless a `muzzle dash` is connected to the session: then the prompt waits in the dash (DASH § Prompts from the Dash, which owns the timeouts and what happens when the last dash leaves). The `403` body names the host or rule, and how to allow it in policy.

A detached session with nothing attached is non-interactive. When a terminal attaches while a prompt waits in the dash, the overlay is drawn on it too (first answer wins); when it detaches with the overlay up, the overlay closes and the prompt stays in the dash, or is denied at once with no dash connected (`denied_noninteractive`).

### What the agent reads

Reason codes are for the audit log, `muzzle replay` and scripts. Text the agent reads (a `403` body, a git `ng` line, a tool's stderr) says what was blocked and why in plain words, and never carries a bare code. A git push refusal reads `ng <ref> muzzle: blocked: <what>, <why>`, for example `ng refs/heads/main muzzle: blocked: push to main, nobody at the terminal to approve`.

| Code | Plain reason |
|---|---|
| `denied_noninteractive` | nobody at the terminal to approve |
| `user_cancelled` | the developer said no |
| `timeout` | nobody answered the approval prompt in time |
| `auto_denied_repeat` | the developer said no to this twice in this session |
| `auto_denied_flood` | too many approval requests, so muzzle refuses them for 5 minutes |
| `ci_base_not_fetched` | so muzzle can't check this push's CI files; run git fetch and push again (after the refs' action, `main changed on the host since your last fetch`) |
| `prompt_queue_full` | too many approval requests are waiting |
| `shutdown`, `cancelled` | the session is ending |
| `audit_degraded` | muzzle can't write its audit log |
| `not_allowlisted` | the host isn't allowed in this session |
| `credential_unavailable` | muzzle can't read the credential it needs |
| `foreign_credential` | it carries a credential muzzle didn't issue |
| `gate_denied:<id>` | rule `<id>` refuses it |
| anything else | muzzle's policy refuses it |

**A prompt that ends in a denial says so.** When a prompt is answered `deny` or times out, the `403` body names what was blocked, that it was muzzle's approval prompt, and what to do next, in one line:

- action prompt, timeout: `muzzle: blocked: DELETE api.github.com/repos/o/r/labels/x needs approval under gate rule github-rest-delete, and nobody answered muzzle's approval prompt within 60 s; run it again and answer the prompt, or raise [gating] prompt_timeout in your user config`;
- network prompt, timeout: `muzzle: blocked: example.com:443 isn't in network.allow, and nobody answered muzzle's approval prompt within 60 s; run it again and answer the prompt, or add "example.com" to network.allow in muzzle.toml`;
- either prompt, `user_cancelled`: `muzzle: blocked: <what>; the developer said no at muzzle's approval prompt`.

`<what>` is the same text the prompt showed (method, host and path for an action, `host:port` for network access). The seconds (a fraction rounds up, so a line never says `0 s`) and the setting named are those of the deadline that expired: `[gating] prompt_timeout` for a prompt timed by the terminal, `[dash] prompt_timeout` for one timed while a dash was connected (DASH-PR-006). Both timeouts end in the same resolution, so a prompt waiting in the dash gets the same line. Before, a timeout said only `muzzle: api.github.com:443 was not approved in time`, and a refusal `… was denied by the developer`: no action, no hint that a prompt existed.

**JSON clients read the body too.** API clients show a `403`'s message only when the body is JSON in their API's error shape: `gh` (go-gh's `HandleHTTPError` reads `message` only when `Content-Type` matches `[/+]json`) printed `HTTP 403: 403 Forbidden (https://api.github.com/…)` and dropped muzzle's text, and npm (`npm-registry-fetch` appends `body.error`) printed `403 Forbidden - GET <url>` with its own generic hint. So EGR sends every denial line as JSON `{"message": "<the line>", "error": "<the line>"}` to clients that ask for JSON and to GitHub's API hosts, and as plain text to everyone else (EGR § Request handling, *The shape of a denial body*). `message` is GitHub's and GitLab's error field, `error` npm's. The status (`403`) and `X-Muzzle-Denied: <code>` are unchanged, so scripts keyed on either keep working. GATE supplies the line, EGR the shape. Observed 2026-12-28 with gh 2.92.0 and npm 11.11.0, from `denied_noninteractive` denials, which take the same rendering path as a timeout.

In a git `ng` line, `<what>` comes from the ref update itself: `push to main`, `push to tag v1`, `delete branch keep`, and for `git-push-ci` `push changing CI definitions (<first path>[, and N more])`.

## Project Guard (D7)

### Why

The agent can write anywhere in `{project}`, and Landlock can't deny paths inside it (LNX). Some project files make code run **outside** the sandbox the next time the developer acts: a git hook when they commit, `core.fsmonitor` on their next `git status`, an MCP server definition when they next open their agent unsandboxed. The guard turns those writes into reviewed changes. Ordinary project code (a `Makefile`, `package.json` scripts, test files) is explicitly out of scope: the developer runs that knowingly.

### Guarded files

| Category | Paths | On change |
|---|---|---|
| **Git hooks** | The effective hooks directory: `core.hooksPath` if it resolves inside `{project}` (e.g. `.husky/`), otherwise `<gitdir>/hooks/`. Every entry in it. For a hook that is a symlink to a file inside `{project}`, the target file too. | **Quarantine immediately.** |
| **Git config** | `<gitdir>/config`, `<gitdir>/config.worktree`, each linked worktree's `config.worktree`, and every file pulled in through `include.path` or `includeIf.*.path` that resolves inside `{project}` or `<gitdir>`. | **Revert dangerous keys immediately.** |
| **Worktree entries** | Each entry of `<gitdir>/worktrees/` in the baseline, or adopted during the round (*Worktrees created while sessions run*), other than this session's own admin dir: the entry itself and its `gitdir`, `commondir` and `HEAD` files. The agent can delete or rewrite other checkouts' entries, directly or through `git worktree prune` and `git gc` where the sandbox can't see those checkouts, and so break them. | **Restore immediately**: the entry, with `gitdir` and `commondir` from the baseline and `HEAD` as the guard last saw it. A change to `HEAD` alone is never reverted, because that worktree's own agent or the developer switches branches and commits there. Restored only while the checkout directory its baseline `gitdir` names still exists and its `.git` still names that entry. The guard runs outside the sandbox and can see it. A checkout the developer removed or moved on the host is gone, so its entry's deletion or change is accepted. Relative paths, which git 2.48+ can write, resolve against the file that holds them. The other checkout's index isn't restored; `git reset` in it rebuilds the index from `HEAD` (staged changes there are lost, working files are not). An entry that never had a valid back-pointer pair is never adopted and never touched. |
| **Git dir pointer** | The `{project}/.git` entry itself (directory identity, or the `gitdir:` line of a `.git` file). | **Re-resolve and re-arm** (*Gitdir changes*). |
| **Run-on-open and agent config** | `.vscode/tasks.json`, `.vscode/settings.json`, `.vscode/launch.json`, `.vscode/extensions.json`, `*.code-workspace` at the project root, `.devcontainer/` (all files), `.idea/workspace.xml`, `.envrc`, `mise.toml`, `.mise.toml`, `.mise/` (config), `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, `.codex/` (all files), plus any globs in `[guard] review_paths` (union across layers) | **Review at session end** (not reverted during the session). |

`<gitdir>` is the repository's git dir, resolved at session start: `{project}/.git` for an ordinary checkout, or the common dir of a linked worktree that POL verified and granted (POL § Linked worktrees). git keeps a linked worktree's hooks and config in the common dir, so the rows above apply unchanged. Any other `.git` file points outside `{project}` into a location the agent can't write, so the hooks and config there need no guard. If no git repository exists, only the review category is guarded.

**Several sessions, one git dir.** Parallel agents in one repository share `<gitdir>`, whether each runs in a worktree or one runs in the main checkout. Their guards must agree on the reviewed state. Otherwise a guard whose session started just after an agent planted a hook would take the hook as its baseline and restore it after another guard quarantined it. So no session snapshots `<gitdir>` alone:
- The baseline of hooks, config and worktree entries lives in `<state dir>/guard/repos/<SHA-256 of the canonical git dir>/`. For an ordinary checkout, the git dir is `{project}/.git`. For a linked worktree, it is the common dir. Every lock is an OS `flock`, which the kernel releases when a process dies, so a crash leaves no stale lock. A session joins by holding an exclusive lock on its own per-session file there for its lifetime. A per-session file is live while its lock is held. Under an exclusive lock on `baseline.lock`, a joining session deletes per-session files that aren't live, and writes the baseline if no live file remains; otherwise it adopts the baseline unchanged. So when the last session on a repository ends, the next one rewrites the baseline, and edits the developer made between runs become part of it. Lock files are opened close-on-exec. A `flock` belongs to the open file, so an agent process that inherited one would keep a dead session looking live.
- Joining stays cheap at lane scale: with 20 sessions on one repository, a guard starts in 5 ms or less at the median, measured with `make bench` rather than in CI, where shared runners are too noisy for a fixed limit.
- **Edits while sessions run are blocked like the agent's.** The guard can't tell the developer's hook or config change from an agent's. While any session on the repository is live, a hook installed on the host (`pre-commit install`) is quarantined, and a dangerous config key is reverted. The guide says to make such changes with no session running, or to restore them with `muzzle guard review`. User decision 2026-12-22: no extra command.
- Every guard acts on what it sees, compared with that common baseline. Acting is idempotent, because a file already equal to the baseline needs nothing. So the first guard to react does the work.
- **Worktrees created while sessions run.** Parallel agents each add a worktree after the round has started, so a baseline taken at the first session's start holds none of them, and one agent could delete or rewrite another's entry unchecked (found in the 2026-12-24 parallel bench: swarm deleted smoke's entry). A guard **adopts** an entry when it sees `<gitdir>/worktrees/<name>/` with a valid back-pointer pair, the same test POL uses for linked worktrees: its `gitdir` file names a `.git` file on the host, and that `.git` file names this entry. `git worktree add` writes that pair, and the index write that ends its checkout is an event in the entry, so a guard sees the pair complete. An entry seen without a valid pair is pending and rechecked on every later event under `<gitdir>/worktrees/` and once a second, until it is valid, gone, or 60 s old. Adopting appends the entry's name and its `gitdir` and `commondir` bytes to the shared `worktrees` file next to the baseline, under `baseline.lock`; an entry already there is skipped, so adoption is idempotent across guards. A guard reads that file whenever it acts on a worktree event, so an entry one guard adopted is protected by all of them. From then on an adopted entry is treated exactly like a baseline entry: restored while its checkout exists and points back, left alone once the checkout is gone (`git worktree remove` deletes the checkout first, so removing a worktree properly never fights the guard). The file is rewritten with the baseline when no session is live. Adoption can't widen anything: the guard only ever writes back the pointer files of a pair that was already valid, data that runs nothing. **Residual:** when several sessions share one project directory (all sessions started in the main checkout, as the bench does), every agent can delete the other worktrees' working files, which lie inside its own `{project}`. The guard protects git's bookkeeping, not those files; the guide's layout (one session per worktree, each worktree its session's project) doesn't have this.
- **Who made a change to the shared git dir is unknown.** inotify, kqueue and FSEvents don't name the writing process; fanotify can (`FAN_REPORT_PIDFD`) but needs `CAP_SYS_ADMIN`, and macOS's Endpoint Security needs an Apple entitlement. While another session on the same baseline is live, the guard therefore can't tell whose agent (or the developer on the host) made the change, and blaming the session whose guard happened to react first is wrong (the 2026-12-24 bench put gitops' `core.hooksPath` revert in longrun's log). Such a record is **unattributed**: it says `shared_gitdir: true`, `writer: "unknown"` and the live sessions' IDs, and the guard appends one line per action (time, acting session, sequence number, kind, path relative to `<gitdir>`) to the shared `ledger` file next to the baseline. With no other session live, the record stays as before, without `writer`: the session's own agent or the developer.
  - **Every session that was live is told.** At session end, each session reads the ledger lines made while it was live and records one `guard.shared` event listing them by acting session and sequence number, so each sealed log points at the record wherever it is. The end summary shows them on a line of their own, apart from the session's own items: `guard: shared git dir: 2 hooks quarantined, 1 config key reverted while 9 sessions ran (writer unknown): muzzle guard review <acting session>`, one review command per acting session. The agent that made the change sees it in its own summary, and no session's summary claims it as its own item. The ledger is unsealed bookkeeping; the sealed records are the acting session's `guard.quarantine`/`guard.revert` and each session's `guard.shared`. It is truncated when the baseline is rewritten.
  - Quarantined copies stay in the acting session's `quarantine/`, which is only storage: `muzzle guard review <acting session>` reviews them as before.
  - **Not done: kernel denial of hook writes.** Seatbelt could deny writes to `<gitdir>/hooks/` per session, so the writing agent would get `EPERM` and attribution for free. Landlock can't carve a directory out of a write grant, so Linux would differ, and `pre-commit install` and similar would turn from a quarantined no-op into a failing command. Config can't be denied this way at all (git writes `config` for remotes and branches). Left as an option.
- The review category is guarded per session, as before.

**Dangerous git config keys:**
- `core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `core.pager`, `core.editor`, `core.askPass`, `core.gitProxy`, `core.worktree`
- `sequence.editor`, `diff.external`, `credential.helper`, `credential.*.helper`, `gpg.program`, `gpg.*.program`
- `include.path`, `includeIf.*.path`, `extensions.worktreeConfig`
- every key under `alias.*`, `filter.*.*`, `diff.*.textconv`, `diff.*.command`, `merge.*.driver`, `remote.*.uploadpack`, `remote.*.receivepack`, `url.*.insteadOf`, `url.*.pushInsteadOf`

Other keys pass, so `git remote add` and `git push -u` keep working. Examples: `remote.*.url`, `remote.*.fetch`, `branch.*.remote`, `branch.*.merge`, `user.*`, `core.autocrlf`.

### Safe file operations

Every guard operation on `{project}` and `<gitdir>` uses **directory handles opened at session start**:
- `<gitdir>`, the hooks dir and each guarded directory, opened `O_DIRECTORY|O_NOFOLLOW`, with device and inode recorded;
- operations relative to those handles (`openat`, `unlinkat`, `renameat`), with `O_NOFOLLOW` on every final component.

The guard never follows a symlink the agent could have planted. Its own storage is `<state dir>/guard/<session>/`, a protected path the agent can't touch:
- snapshots of hook and config bytes, in one file `snapshot` (records `<name>\t<len>\n<bytes>\n`), written once at session start and again when the guarded set is re-resolved. Its `project` record holds the project dir's device, inode and path, so a later `muzzle guard review` can check it is acting on the same directory;
- quarantined files, in `quarantine/`, created on first use: each quarantined hook's bytes or link text, and each reverted config file's agent version;
- `quarantine/manifest`, one record per quarantined item, appended as it is quarantined: `<n> <kind> <mode, octal> <file name length> <path length>\n<file name><path>\n`, where kind is `hook`, `link` or `config`, and the path is relative to `{project}`, or for an item in a linked worktree's common dir, relative to it and prefixed `@gitdir/`;
- `quarantine/resolved`, one line `<n> <outcome>` per item a review decided (`restored` or `kept_blocked`). An item is **unresolved** if it is the latest manifest record for its path and has no line here. A non-interactive session leaves everything unresolved.

### Mechanism

- **Snapshot at session start.** For each guarded file, record its bytes (hooks and config) or its hash (review category), plus mode, inode and, for symlinks, the link text. Config files are parsed by muzzle's own git-config reader: no execution, and no includes resolved outside `{project}`.
- **Watching.**
  - Linux: inotify on the hooks dir, `<gitdir>`, each worktree dir, the dirs of included config files, `{project}` and each review-category dir, for `IN_CREATE`, `IN_MODIFY`, `IN_ATTRIB`, `IN_MOVED_TO`, `IN_MOVED_FROM`, `IN_DELETE`, `IN_CLOSE_WRITE`.
  - macOS: kqueue `EVFILT_VNODE` on the same directories and files. Directory watches catch atomic rename-over writes, such as git's `config.lock` → `config`.
  - **Overflow** (`IN_Q_OVERFLOW`, or a kqueue error): the guard **rescans every guarded file** against its snapshot.
  - **Start failure:** if the guard can't start (it can't open the project or `<gitdir>` handles, its state dir or the shared baseline, for example because the process ran out of file descriptors), the session stops before the agent runs, with exit 125 and an error naming the cause. An agent with no guard could plant a hook that the developer's next `git commit` runs on the host. Out of descriptors, the error also suggests raising `ulimit -n`. Until now the session warned and ran the agent unguarded (user decision 2026-12-22: refuse on every start failure).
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

**Non-interactive:** no overlay. The stderr summary names the counts and `muzzle guard review <session>`, and blocked items stay blocked. A detached session takes this path even when a terminal is attached at the end (the review would hold the session open for whoever is attached); its summary goes to the `ended` message instead of stderr.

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
| Guard on a shared git dir | One baseline per common dir, joined by every live session on it | Per-session snapshots (guards with different baselines can undo each other); one guard elected to guard for all (if it ends, the rest are unguarded) | Parallel worktree agents (user decision 2026-12-22) share hooks and config; agreement on the reviewed state is what makes the guard correct. |
| Guard enforcement | Watch + immediate quarantine/revert + final sweep + review | Deny inside `{project}`; review only at end | Landlock can't deny there. Reverting immediately shrinks the window for unsandboxed execution to milliseconds. |
| Guard file operations | Pinned directory handles, no-follow, storage in the protected state dir | Paths inside `.git` | A planted symlink would otherwise turn the guard's own writes into an arbitrary-file primitive. |
| Gists | Refused by the built-in rule | Prompt | An exfiltration channel with no routine use in coding; the prompt only added fatigue or an unattended 60 s wait (user decision 2026-12-21). |
| Plain push to a protected branch | No built-in rule; rewrite and delete stay refused | Prompt (`git-push-protected`) | Landing work on `main` is routine; the dangerous cases are rewrites (refused) and other repositories (ask). User decision 2026-12-21. |
| Force push to a non-protected branch | Allowed when old-oid is this session's last push of that ref | Allow all; always ask | Covers an agent rewriting its own work; the server's compare-and-swap on old-oid keeps a teammate's commits from being overwritten unasked. User decision 2026-12-21. |
| A new ref whose protected base isn't fetched | Refuse at once with `ci_base_not_fetched` and a `git fetch` hint | Prompt (until 2026-12-27); remember every protected tip seen in fetches (protocol v2 `ls-refs` in POST bodies) | The prompt showed nothing reviewable, couldn't be covered by `s`, and stalled unattended agents for 5 minutes; a fetch fixes it. Tighter than the prompt (user decision 2026-12-27). |
| Denial bodies for API clients | JSON `{"message","error"}` when the client accepts JSON or calls a GitHub API host; text otherwise; status and `X-Muzzle-Denied` unchanged | Always text (status quo: `gh` shows a bare `HTTP 403`); always JSON; a new status code such as `408` or `504` for a timeout | Clients only surface a message from the error shape they parse; a different status would change retry behavior (`gh` and npm retry some 5xx) and scripts keyed on `403`. |
| Config revert granularity | Dangerous keys only, honoring git's lock | Whole file | Keeps `git remote add` and `push -u` working, and doesn't corrupt a concurrent git write. |

## Open Questions & Future Decisions

### Resolved
1. ✅ Built-in GitHub sensitive-endpoint and publish rules (B3-5). Probe fixes applied 2026-12-10.
2. ✅ Denial bodies: JSON when `Accept` names JSON or the host is a GitHub API host, else text; prompt timeouts name the seconds and the setting (user decision 2026-12-28).

### Cascade obligations
- PROC: `pause_output()` must stop at a VT ground-state boundary, and the relay must track the agent's terminal modes for the postamble (applied to PROC in this batch).
- CLI (Batch 4): `muzzle guard review <session>`.
- EGR: denial bodies as JSON `{"message","error"}` for JSON-accepting requests and GitHub API hosts (§ What the agent reads); applied to the EGR LLD and EGR-REQ-011 (2026-12-28).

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
