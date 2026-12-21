# Action Gating, Break-Glass & Project Guard — EARS Specs

**LLD:** `docs/llds/action-gating.md` · **Prefix:** `GATE`

Terms used throughout:
- **Interactive**: as defined by CLI-INT-001 (stdin is a terminal, stdout is a terminal, muzzle is in the terminal's foreground process group at start, and `--non-interactive` is not set).
- **Evaluated request**: an intercepted request, a TLS-originated `https://` forward request, or a plain-HTTP forward request (EGR).
- **Session key**: for a network-access prompt, `host:port`; for an action prompt, the matched rule ids, `host:port`, method and concrete path, plus, for a git push, the repository path and the set of refs pushed.
- **Overlay**: the prompt drawn through PROC's pause/overlay/resume operations (PROC-PTY-003).
- **Guarded set**: the files listed in GATE-GRD-001.

## Network Access Decisions

- [x] **GATE-NET-001**: When EGR requests a network-access decision, the system shall decide by the first matching row:
  1. session degraded → deny, reason `audit_degraded`;
  2. resolved `network.unknown` is `"deny"` → deny, reason `not_allowlisted`;
  3. `host:port` is on the session overlay → allow;
  4. session non-interactive → deny, reason `denied_noninteractive`;
  5. flood guard active → deny, reason `auto_denied_flood`;
  6. the key was denied by the developer twice this session → deny, reason `auto_denied_repeat`;
  7. otherwise → prompt.
- [x] **GATE-NET-003**: When a network-access request is denied with reason `not_allowlisted`, the system shall send the client a body naming the host, the `network.allow` fix and the `network.unknown = "prompt"` opt-in, and, the first time per host in an interactive session, draw a one-line notice through the prompt overlay that takes no input and stays up for 3 s or until a prompt is waiting (the agent's output is held only while it is up).
- [x] **GATE-NET-002**: The system shall treat a network-access approval for the session, and a permanent allowlisting, as exact-host grants.

## Gate Rules

- [x] **GATE-RULE-001**: The system shall accept `[[gate]]` entries with `id`, `match` (`host` required; optional `methods`, `path`, `graphql` of `"mutation"` or `"query"`, `git_push` of `"delete"`, `"protected_ref"`, `"non_fast_forward"`, `"protected_rewrite"` or `"foreign_repo"`), `class` (`read`, `write` or `destructive`), `action` (`allow`, `prompt` or `deny`) and `reason`.
- [x] **GATE-RULE-002**: The system shall report to EGR, as requiring interception, the host of every rule whose `match` uses `methods`, `path`, `graphql` or `git_push`.
- [x] **GATE-RULE-003**: The system shall match `path` globs against the percent-decoded URL path after dot-segment removal, with `*` matching within one segment and `**` across segments.
- [x] **GATE-RULE-004**: When a request path contains `%2F` or `%00`, the system shall not match it against rules whose action is `allow`, and shall treat it as matching every `prompt` and `deny` rule whose host and methods match.
- [x] **GATE-RULE-005**: The system shall evaluate every evaluated request after CRED's foreign-credential check and before credential substitution.
- [x] **GATE-RULE-006**: When evaluating a request, the system shall collect all matching rules and apply the most restrictive action (deny over prompt over allow). When no rule matches, it shall allow the request.
- [x] **GATE-RULE-007**: An approve-once or matching session approval shall lift a `prompt` action to `allow`. No approval shall lift a `deny` action.
- [x] **GATE-RULE-008**: Before prompting for a request, the system shall apply rows 1 and 4 to 6 of GATE-NET-001 and deny with the corresponding reason.
- [x] **GATE-RULE-009**: When a rule's action is `deny`, the system shall respond `403` with reason `gate_denied:<id>`.
- [x] **GATE-RULE-010**: The system shall record a `gate.decision` for every network-access and request decision, with matched rule ids and their provenance, class, outcome and wait time.

## Body Buffering

- [x] **GATE-BUF-001**: Where a matching rule uses `graphql` or `git_push`, the system shall have EGR buffer only the body prefix the matcher needs, at most 64 KiB after decoding, and stream the rest.
- [x] **GATE-BUF-002**: If the needed prefix exceeds 64 KiB, or the body cannot be decoded, then the system shall treat the `graphql` or `git_push` condition as matching.

## GraphQL

- [x] **GATE-GQL-001**: The system shall take GraphQL operation text from a JSON body's `query` field, from each element's `query` field of a JSON array body, from an `application/graphql` body, or from the `query` URL parameter of a `GET` request.
- [x] **GATE-GQL-002**: The system shall tokenize GraphQL operation text with a lexer that recognizes comments, strings and block strings, so keywords inside them are not treated as operation types.
- [x] **GATE-GQL-003**: The system shall classify a GraphQL request as a mutation when any top-level operation definition is a `mutation` or `subscription`, regardless of `operationName`, and when the operation text cannot be lexed or parsed.
- [x] **GATE-GQL-004**: The system shall treat a GraphQL mutation as routine on the project's repositories, and not match the built-in `github-graphql-mutation`, only when every top-level field of every mutation operation is in the routine list (LLD § Routine writes), every node ID it names resolves either to a user, bot, organization or team or to a repository (or an object in one) among the project's remotes (GATE-PUSH-009) or `[gating] push_repos`, and at least one resolves to such a repository.
- [x] **GATE-GQL-005**: The system shall collect the node IDs a mutation names from every string under an input key `id`, `ids` or ending in `Id` or `Ids`, and every value of a variable declared `ID`, in the JSON `variables` and in literal arguments of the operation text, and shall treat the mutation as not routine when the body isn't a single JSON object with a `query`, the variables aren't an object, the text has fragments or directives or doesn't parse, or a literal ID contains an escape.
- [x] **GATE-GQL-006**: The system shall resolve node IDs not yet known with one read-only `nodes(ids:)` query to `api.github.com`, sent through the session's own proxy so the session's GitHub credential is injected and the request is audited, cache each result for the session, and treat the mutation as not routine when the lookup fails or takes more than 3 s.
- [x] **GATE-GQL-007**: The system shall match `github-rest-foreign-write` for a `POST`, `PATCH` or `PUT` to `api.github.com` whose path is `/repos/{owner}/{repo}` or below, when `github.com/{owner}/{repo}` (GATE-PUSH-010 reduction) is not a project remote and matches no `[gating] push_repos` glob.

## Built-in Rules

- [x] **GATE-BI-001**: The built-in base layer shall define these rules:

  | id | match | class | action |
  |---|---|---|---|
  | `github-rest-delete` | `api.github.com`, `DELETE` | destructive | prompt |
  | `github-graphql-mutation` | `api.github.com`, `/graphql`, `graphql = "mutation"` (a routine mutation on the project's repositories excluded, GATE-GQL-004) | write | prompt |
  | `github-rest-foreign-write` | `api.github.com`, `POST`/`PATCH`/`PUT` on `/repos/*/*/**` of a repository that isn't the project's (GATE-GQL-007) | write | prompt |
  | `github-gists` | `api.github.com`, `POST /gists`, `POST`/`PATCH /gists/**` | write | prompt |
  | `github-repo-create` | `api.github.com`, `POST` on `/user/repos`, `/orgs/*/repos`, `/repos/*/*/forks`, `/repos/*/*/generate` | write | prompt |
  | `github-repo-settings` | `api.github.com`, `PATCH /repos/*/*`, `POST /repos/*/*/transfer` | destructive | prompt |
  | `github-access` | `api.github.com`, `PUT /repos/*/*/collaborators/*`, `POST` on `/repos/*/*/keys`, `/user/keys`, `/user/gpg_keys`, `/user/ssh_signing_keys`, `/repos/*/*/hooks`, `/orgs/*/hooks`, `PUT /orgs/*/memberships/*` | destructive | prompt |
  | `github-actions-secrets` | `api.github.com`, `PUT` on `/repos/*/*/actions/secrets/*`, `/orgs/*/actions/secrets/*`, `/repos/*/*/environments/*/secrets/*` | destructive | prompt |
  | `package-publish` | `PUT registry.npmjs.org/**`, `POST upload.pypi.org/legacy/**`, `PUT crates.io/api/v1/crates/new` | write | prompt |
  | `git-push-delete` | git hosts, `git_push = "delete"` | destructive | prompt |
  | `git-push-protected` | git hosts, `git_push = "protected_ref"` | destructive | prompt |
  | `git-push-force` | git hosts, `git_push = "non_fast_forward"` | destructive | prompt |
  | `git-push-protected-rewrite` | git hosts, `git_push = "protected_rewrite"` | destructive | deny |
  | `git-push-foreign-repo` | git hosts, `git_push = "foreign_repo"` | write | prompt |
  | `chat-webhooks` | `POST` to `hooks.slack.com`, `discord.com` `/api/webhooks/**`, `api.telegram.org` | write | prompt |
- [x] **GATE-BI-002**: The system shall treat as git hosts `github.com`, `gitlab.com`, `bitbucket.org` and every host in the resolved `[gating] git_hosts`.
- [x] **GATE-BI-003**: The system shall treat as protected refs `refs/heads/main`, `refs/heads/master`, `refs/heads/release/**` and every pattern in the resolved `[gating] protected_refs`.

## Git Push Classification

- [x] **GATE-PUSH-001**: For a `POST` to a path ending in `/git-receive-pack` on a git host, the system shall decode the body (including `Content-Encoding: gzip`) and parse its pkt-line command section. It shall accept commands of the form `<old-oid> SP <new-oid> SP <ref>`, with optional `NUL <capabilities>` on the first, and object ids of 40 or 64 hex digits used consistently.
- [x] **GATE-PUSH-002**: When the command section begins with a `push-cert` block, the system shall parse the commands inside the certificate up to `push-cert-end`.
- [x] **GATE-PUSH-003**: The system shall end the command section at the first flush packet, ignore push options after it, and treat a body consisting only of `0000` as having no commands.
- [x] **GATE-PUSH-004**: If the command section is malformed or exceeds 64 KiB, then the system shall treat every `git_push` condition except `protected_rewrite` as matching.
- [x] **GATE-PUSH-005**: The system shall classify a command as `delete` when its new-oid is all zeros, and as `protected_ref` when its ref matches a protected-ref pattern.
- [x] **GATE-PUSH-006**: The system shall classify a command as `non_fast_forward` when its old-oid is non-zero and is not an ancestor of its new-oid according to the ancestry walk (GATE-PUSH-007).
- [x] **GATE-PUSH-007**: The ancestry walk shall read commit objects only from the project repository's loose objects and pack files, verify each object's hash on read, and ignore the commit-graph file, `info/grafts`, `refs/replace/`, `objects/info/alternates` and the shallow file. It shall not execute `git`.
- [x] **GATE-PUSH-008**: If either object is missing or fails verification, the repository is shallow, or the walk visits more than 100 000 commits or runs longer than 200 ms, then the system shall classify the command as `non_fast_forward`.

- [x] **GATE-PUSH-013**: The system shall classify a command as `protected_rewrite` when its ref matches a protected-ref pattern and it is `delete` or `non_fast_forward`.

- [x] **GATE-PUSH-009**: At session start, the system shall read the project's remotes (every `remote.<name>.url` and `remote.<name>.pushurl`) from the project repository's config files that the Project Guard covers, with its own parser and without executing `git`, and shall keep that set unchanged for the session.
- [x] **GATE-PUSH-010**: The system shall reduce each remote URL (`https://`, `ssh://` and scp-like `user@host:path` forms) and each `git-receive-pack` request to a host and repository path, dropping any `user[:password]@` part, lowercasing the host, treating port 443 as no port, percent-decoding the path, and removing one trailing `/` and one trailing `.git`; it shall compare paths case-insensitively on `github.com`, `gitlab.com` and `bitbucket.org`, and case-sensitively elsewhere.
- [x] **GATE-PUSH-011**: The system shall classify a `git-receive-pack` request as `foreign_repo` when its reduced host and path equal no project remote from GATE-PUSH-009 and match no glob in the resolved `[gating] push_repos`; a session with no project repository or no remotes treats every push as `foreign_repo`.
- [x] **GATE-PUSH-012**: When an approval for the session is given for a `git-push-foreign-repo` prompt, the system shall key it on the reduced host and repository path, so later pushes to the same repository in that session are not prompted for this rule.

## Prompt Presentation

- [x] **GATE-UI-001**: When opening a prompt, the system shall pause agent output (PROC-PTY-003), take the overlay, discard pending terminal input with `tcflush(TCIFLUSH)`, save the cursor, reset graphic attributes, show the cursor, and disable mouse reporting and bracketed paste.
- [x] **GATE-UI-002**: The prompt shall show the session sigil (4 random characters, also printed in muzzle's startup line), the requesting process where known, the host and port, and for action prompts the class, method, concrete path, matched rule ids and each rule's reason.
- [x] **GATE-UI-003**: When the target is a private IP literal, the prompt shall state that it is a private network address and show it.
- [x] **GATE-UI-004**: The system shall display every host, path, process name and reason in a prompt with control, bidi and zero-width characters escaped, and truncate hosts beyond 253 characters, paths beyond 120 and reasons beyond 160 with a middle ellipsis.
- [x] **GATE-UI-005**: The system shall prefix each displayed rule reason with the layer that supplied it: `[builtin]`, `[preset]`, `[managed]`, `[user]` or `[project]`.
- [x] **GATE-UI-006**: The system shall discard all developer input for 400 ms after drawing a prompt. After that, it shall discard whole escape sequences (CSI, SS3, OSC, DCS) and bracketed-paste content, and act only on single keypresses.
- [x] **GATE-UI-007**: When a prompt closes, the system shall clear it, restore the cursor, re-enable the terminal modes the agent had enabled (PROC-PTY-008), and resume agent output.
- [x] **GATE-UI-008**: After resuming, the system shall set the pty to one column narrower and then back to the developer's size, signalling `SIGWINCH` to the agent's foreground process group after each change, 50 ms apart.
- [x] **GATE-UI-009**: While the agent isn't on the alternate screen, before drawing a prompt the system shall write one index (`ESC D`) per box line and then move the cursor up by the same count, so that the box covers no line of the agent's output and the cursor restored at close is on the same text.
- [x] **GATE-UI-010**: The `always allow` confirmation box shall have the same number of lines as the prompt it replaces.

## Choices

- [x] **GATE-CH-001**: In a prompt, the system shall map `o` to approve-once, `s` to allow for the session, `a` to permanent allowlisting (network-access prompts only), and `d`, `Esc`, `Ctrl-C`, `Ctrl-Z` and `Ctrl-D` to deny with reason `user_cancelled`, recorded in `gate.decision` with outcome `user_cancelled`.
- [x] **GATE-CH-002**: When the developer presses `a`, the system shall ask for confirmation, and allowlist only if the next key is `Enter`. Any other key shall return to the choice line.
- [x] **GATE-CH-003**: The system shall not offer permanent allowlisting in action prompts.
- [x] **GATE-CH-004**: When the developer confirms permanent allowlisting, the system shall persist the exact host, with its port if not 443, to the project's `network.allow` through POL's writer, which records the hinted preset when it creates the file (POL-PERSIST-006). If POL refuses (POL-PERSIST-002), then the system shall grant approve-once and show the refusal reason and diff in a second overlay.
- [x] **GATE-CH-005**: When the developer allows for the session, the system shall add the prompt's session key to the session overlay.
- [x] **GATE-CH-006**: If the developer has not decided within the prompt timeout (default 60 s; `[gating] prompt_timeout`), then the system shall deny with reason `timeout`.
- [x] **GATE-CH-007**: While a prompt for a request is pending, the system shall hold that request without responding.

## Prompt Lifecycle and Limits

- [x] **GATE-Q-001**: The system shall show at most one prompt at a time, and queue further prompts in arrival order.
- [x] **GATE-Q-002**: When a request arrives whose session key matches a pending or queued prompt, the system shall attach it to that prompt and give it that prompt's decision.
- [x] **GATE-Q-003**: When a queued request's client connection closes, the system shall drop that waiter, and remove the queued prompt with outcome `cancelled` if no waiters remain. A shown prompt shall stay until decided.
- [x] **GATE-Q-004**: When the session becomes degraded, the system shall resolve every queued and shown prompt as deny with reason `audit_degraded` and close the overlay (AUD-FAIL-003).
- [x] **GATE-Q-005**: When shutdown begins or the agent exits, the system shall resolve every queued and shown prompt as deny with reason `shutdown` and close the overlay before PROC restores the terminal.
- [x] **GATE-Q-006**: When muzzle receives `SIGTSTP` while a prompt is shown, the system shall close the overlay and return the prompt to the head of the queue. On `SIGCONT`, it shall redraw it with a fresh timeout and a fresh input guard (GATE-UI-006).
- [x] **GATE-Q-007**: When the developer has denied the same session key twice in a session, the system shall deny later requests with that key without prompting, with reason `auto_denied_repeat`.
- [x] **GATE-Q-008**: When more than 10 prompts have been shown within 60 s, the system shall deny everything that would prompt for the next 5 minutes with reason `auto_denied_flood`, and show one notice offering `k` to keep prompting. Deduplicated and auto-denied requests shall not count as shown prompts.
- [x] **GATE-Q-009**: When the developer presses `k` on the flood notice after the input guard, the system shall end the auto-deny period and record `gate.decision` with outcome `flood_override`.
- [x] **GATE-Q-010**: If 32 prompt keys are already queued, then the system shall deny a new prompt-requiring request with reason `prompt_queue_full`.
- [x] **GATE-Q-011**: While the session is non-interactive, the system shall deny every request that would prompt with reason `denied_noninteractive`, with a `403` body naming the host or rule and the policy setting that would allow it.

## Project Guard

- [x] **GATE-GRD-001**: At session start, the system shall resolve the guarded set:
  - **hooks:** every entry in the effective hooks directory (`core.hooksPath` if it resolves inside `{project}`, else `<gitdir>/hooks/`), and the target of every hook symlink that resolves inside `{project}`;
  - **config:** `<gitdir>/config`, `<gitdir>/config.worktree`, each linked worktree's `config.worktree`, and every `include.path` or `includeIf.*.path` file that resolves inside `{project}`;
  - **gitdir pointer:** the `{project}/.git` entry;
  - **review:** `.vscode/tasks.json`, `.vscode/settings.json`, `.vscode/launch.json`, `.vscode/extensions.json`, `*.code-workspace` at the project root, files under `.devcontainer/`, `.idea/workspace.xml`, `.envrc`, `mise.toml`, `.mise.toml`, files under `.mise/`, `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, files under `.codex/`, and files matching the resolved `[guard] review_paths`.
- [x] **GATE-GRD-002**: Where `<gitdir>` lies outside `{project}` in a location the agent cannot write, the system shall not guard hooks and config there. Where no git repository exists, it shall guard only the review files.
- [x] **GATE-GRD-003**: The system shall treat these git config keys as dangerous: `core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `core.pager`, `core.editor`, `core.askPass`, `core.gitProxy`, `core.worktree`, `sequence.editor`, `diff.external`, `credential.helper`, `credential.*.helper`, `gpg.program`, `gpg.*.program`, `include.path`, `includeIf.*.path`, `extensions.worktreeConfig`, and every key under `alias.*`, `filter.*.*`, `diff.*.textconv`, `diff.*.command`, `merge.*.driver`, `remote.*.uploadpack`, `remote.*.receivepack`, `url.*.insteadOf` and `url.*.pushInsteadOf`.
- [x] **GATE-GRD-004**: At session start, the system shall snapshot each guarded hook and config file's bytes, mode, inode and symlink text, and each review file's hash, into `<state dir>/guard/<session>/`. It shall parse git config without executing anything and without resolving includes outside `{project}`.
- [x] **GATE-GRD-005**: The system shall perform every guard operation inside `{project}` relative to directory handles opened at session start with `O_DIRECTORY|O_NOFOLLOW`, with `O_NOFOLLOW` on every final component, and shall never follow a symlink in the guarded set.
- [x] **GATE-GRD-006**: The system shall watch the guarded set for creation, modification, attribute change, rename and deletion: with inotify on Linux, and with kqueue `EVFILT_VNODE` on directories and files on macOS.
- [x] **GATE-GRD-007**: When the watcher reports overflow or an error, the system shall rescan every guarded file against its snapshot.
- [x] **GATE-GRD-008**: If a watch cannot be established, then the system shall rescan the affected files every second, emit one warning notice to the CLI (CLI-OUT-002), and record it in `sandbox.applied`.
- [x] **GATE-GRD-009**: When a hook entry appears, changes content or mode, or becomes a symlink, the system shall copy its bytes or link text to the session's quarantine directory, replace it with the snapshot version and its original mode if one existed (a file snapshot through an exclusive temp file renamed over the entry, so the hook is never absent; a symlink snapshot after unlinking), otherwise unlink it, and record `guard.quarantine`.
- [x] **GATE-GRD-010**: When a guarded config file changes so that a dangerous key differs from the snapshot, the system shall rewrite the file with the dangerous keys restored to their snapshot values. It shall keep other changes and formatting, write through an exclusively created `config.lock`, retried for up to 1 s and then bypassed, and rename into place. It shall record `guard.revert` with the key names.
- [x] **GATE-GRD-011**: When the `{project}/.git` entry changes identity or its `gitdir:` target changes, the system shall re-resolve `<gitdir>`, open new directory handles, re-arm watches, and guard the new gitdir against an empty baseline: quarantine every hook and revert every dangerous key to absent. It shall record `guard.revert` with reason `gitdir_changed`.
- [x] **GATE-GRD-012**: When shutdown begins, the system shall compare every guarded file with its snapshot and apply GATE-GRD-009 and GATE-GRD-010 before PROC restores the terminal.
- [x] **GATE-GRD-013**: At session start, when `<state dir>/guard/` holds unresolved quarantine items (GATE-GRD-018) from a session with no seal, the system shall print their count and the `muzzle guard review <session>` command.
- [x] **GATE-GRD-014**: When an interactive session ends with quarantined hooks, reverted keys, or changed review files, the system shall show a review overlay listing each item with a sanitized diff:
  - quarantined and reverted items default to staying blocked, and `r` followed by `Enter` restores the agent's version, recorded as `guard.restored`;
  - review files default to kept, and `v` followed by `Enter` reverts to the snapshot;
  - the system shall record each item's outcome in `guard.review`.
- [x] **GATE-GRD-015**: When a non-interactive session ends with guard items, the system shall print their counts and `muzzle guard review <session>` to stderr, keep blocked items blocked, and record `guard.review` with outcome `deferred_noninteractive`.
- [x] **GATE-GRD-016**: While the session is degraded, the system shall continue quarantining and reverting.
- [x] **GATE-GRD-017**: The system shall record the project directory's device, inode and path as the `project` record of the session's guard snapshot. For each quarantined hook and each reverted config file, it shall store the agent's version in the session's quarantine directory and append a `quarantine/manifest` record with its number, kind (`hook`, `link` or `config`), original mode, stored file name and path relative to `{project}`.
- [x] **GATE-GRD-018**: When a review decides a quarantined item (`restored` or `kept_blocked`), the system shall append its number and outcome to `quarantine/resolved`. The system shall treat an item as unresolved when it is the latest manifest record for its path and has no `resolved` line.
- [x] **GATE-GRD-019**: The system shall list stored guard sessions with their project path, device, inode and unresolved count, and shall review a stored session's unresolved items offline: refusing unless `{project}`, opened `O_DIRECTORY|O_NOFOLLOW`, has the recorded device and inode; offering each item with the GATE-GRD-014 choices and default; restoring through GATE-GRD-005 operations and an exclusive temp file renamed into place; and recording each outcome per GATE-GRD-018.

## Degraded State

- [x] **GATE-FAIL-001**: While the session is degraded, the system shall deny every network-access and request decision that would otherwise allow or prompt, with reason `audit_degraded`, without prompting (AUD-FAIL-003).

## Agent-visible refusal text

- [x] **GATE-MSG-001**: The system shall not put a bare reason code in text the agent reads (`403` bodies, git `ng` lines); it shall state the blocked action and the reason in plain words, using the table in the action-gating LLD (*What the agent reads*). Audit events and `muzzle replay` keep the codes.
- [x] **GATE-MSG-002**: When a git push is refused, the system shall report each refused ref as `ng <ref> muzzle: blocked: <action>, <plain reason>`.
