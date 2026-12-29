# LLD: muzzle dash (DASH)

## Context and Design Philosophy

`muzzle dash` is one terminal view of every muzzled session on the machine (HLD Approach 6, Goal 8). It answers two questions for a developer running many agents: *which session needs me*, and *what did muzzle stop*. It also holds one approval inbox for all of them, and it is where sessions are run from: start one, attach to its terminal, detach back to the list, stop it (*Detached Sessions and Attach*).

It looks at what muzzle itself observes: requests, the process tree, prompts, denials and guard events, and, while attached, the terminal the person is looking at. It never reads an agent's transcript, never calls a model and never types into an agent on its own (only the person at an attached terminal does), so it works the same for Claude Code, Codex or a shell script. Agent-specific views such as `claude agents` cover the conversation: people use either, both or neither.

Three rules shape the design:
- **Only a person answers.** The approval channel is out of every agent's reach (*Security of the channel*). No MCP tool, and no other agent-reachable path, can approve.
- **The dash adds a place to answer; it doesn't take one away.** The terminal overlay (GATE § Break-Glass Prompt) stays. The first answer wins, wherever it comes from.
- **The dash can't slow a session down.** A session never waits on a dash client: a slow or stuck client is dropped, never waited for (*Event stream*); a slow attached terminal is repainted from the screen model, never waited for (*Attach*).

Per-session control sockets, not a broker daemon or polled files (HLD § Decided).

## Session Registration

Every session with a supervisor (every `muzzle run`) registers in the **run dir** for its lifetime.

- **Where:** `<state dir>/run/`, created `0700`. The state dir is a protected path that every sandbox denies (POL), so no agent can list, read or connect to anything in it.
- **Socket path length.** `sun_path` holds 104 bytes on macOS and 108 on Linux. When `<state dir>/run/<session id>.sock` would be longer, the run dir moves to a short location that every sandbox also denies: on macOS `<Darwin user temp dir>/muzzle-run/` (the `confstr(_CS_DARWIN_USER_TEMP_DIR)` dir, already denied apart from `xcrun_db`); on Linux `$XDG_RUNTIME_DIR/muzzle/` when that is set, owned by the user and `0700` (no sandbox grant names `/run` or `$XDG_RUNTIME_DIR`, so Landlock and the connect supervisor deny it; checked in the code 2026-12-25, tested in a VM in Phase 5). The chosen dir is written to `<state dir>/run-dir` so the dash finds it. If neither fits, the session starts without a socket and prints one warning; the dash can't see it.
- **Entries per session** (file name = session ID):
  - `<id>.sock`: the control socket, bound by the supervisor before the agent spawns, mode `0600`.
  - `<id>.json`: static facts, written once with an exclusive temp file renamed into place: session ID, sigil, name, description, project path, agent command (`argv[0]` basename and the argument count, never the arguments: prompts can hold secrets), supervisor pid, start time, interactive or not, and detached or not (only a detached session can be attached).
  - `<id>.lock`: an exclusive `flock` the supervisor holds for its lifetime (close-on-exec), as the guard's per-session files do (GATE § Several sessions, one git dir). A session is **live** while its lock can't be taken.
- **Each entry appears complete.** Another process (a dash, a sweeping session) may look at any moment, so every entry is made under a temporary name (`.<id>.…`) and renamed into place only when finished: the lock first, already locked; then the facts; then the socket, already `0600` and listening. A visible lock is always held, and a visible socket always has its facts and accepts connections.
- **End:** at shutdown, after the seal, the supervisor removes its three entries, socket first and lock last.
- **Stale entries** (a crash): whoever finds entries of a session whose lock it can take, or that has no lock (a dash, or a starting session cleaning the run dir), removes them and that session's temporary files; a temporary file with no session's entries is removed once older than 60 s. A connect that fails with `ECONNREFUSED` or `ENOENT` leads to the same lock check; a live lock with a refusing socket is left alone and retried.
- **Cost.** Registration is pre-spawn work (bind, one small file, one lock) and must keep the start-up bar (HLD: 5 ms p50 for all pre-spawn setup); it has no budget of its own, and it stays on the main thread (a registration thread saved 0.44 ms, not worth the concurrency).

### Names

- **Default name:** the project directory's basename (`shortlink`, or a worktree's own name). When another live session already uses that name, the sigil is appended: `acme-app·K7QF`.
- **`muzzle run --name <text> --desc <text>`** sets them. Name ≤ 40 characters, description ≤ 120, both sanitized like every other agent-reachable string (GATE: control, bidi and zero-width characters escaped).
- **Rename in the dash.** `r` edits the name and `e` the description. The session rewrites `<id>.json`, records `session.renamed` (old and new name and description) in its audit log, and broadcasts the change. The final name goes into the session index line (AUD), so `muzzle sessions` and `muzzle replay` show it after the session ends.

## Control Socket Protocol

A Unix stream socket carrying newline-delimited JSON, one message per line, at most 64 KiB per line; a longer line closes the connection. Every message has a `type`. Versioned by `hello`.

**Client → session:**
- `hello {version, token, role}`: must be first, within 2 s of connecting. `role` is `dash` (the default, so older dashes keep working) or `watch`: a watcher (`muzzle attach` for the sessions it isn't attached to) receives everything but may not answer, rename, acknowledge, override a flood or stop, and doesn't count as a connected dash.
- `answer {prompt, choice}`: `choice` is `approve_once`, `allow_session`, `allowlist` or `deny`. `prompt` is the prompt's ID from `prompt.open`.
- `rename {name?, desc?}`
- `ack {item}`: dismisses an attention item (*Attention*).
- `flood_override {}`: ends the flood guard's auto-deny period, as `k` does at the terminal (in the dash the key is `F`).
- `stop {}`: ends the session (*Stop*).
- `attach {cols, rows}`, then `in {data}`, `resize {cols, rows}`, `detach {}`: an attach connection (*Attach*). `data` is base64.

**Session → client:**
- `welcome {version, snapshot}`: the full current state: the `<id>.json` facts, status, every open prompt, unacknowledged attention items, and the last 50 feed entries.
- `prompt.open {id, kind, class, rules, host, port, method, path, reasons, details, remaining_ms}`: the same fields and the same sanitized text as the terminal overlay, CI details included (GATE-CH-008).
- `prompt.close {id, outcome, via}`: `via` is `terminal`, `dash` or `system` (timeout, shutdown, degraded, cancelled).
- `feed {time, kind, ...}`: a denial (host, rule, reason code and plain reason) or a guard event (kind, path, `shared_gitdir`).
- `status {state, detail, activity, attention}` (*Status*): `activity` is `working` or `idle` (*Attention*: hidden items).
- `renamed {name, desc}`, `ended {exit, summary}`; the summary has `allowed`, `denied`, `prompts` and, when the guard acted, `guard {quarantined, reverted}` (a client prints `muzzle guard review <session>` from it).
- On an attach connection: `attached {cols, rows}`, `out {data}` (base64, at most 16 KiB of terminal bytes each), `detached {reason, exit?}` (`reason`: `client`, `taken_over`, `ended`).
- `error {code, message}`, followed by close for protocol errors.

**Version:** the dash and the session both send their protocol version; a session refuses a client whose major version differs, with `error {code: "version"}` naming both versions.

## Security of the Channel

An agent runs with the developer's uid, so a uid check alone would let it answer its own prompts. Three independent checks, any one of which keeps an agent out:

1. **Unreachable path.** The run dir is under the state dir (or the short fallback), which every sandbox denies: Seatbelt denies the path, and on Linux the connect supervisor refuses `connect()` to a Unix-socket path outside the session's grants (LNX § Unix-socket paths). Abstract sockets are not used.
2. **Peer check on accept.** `getpeereid` / `LOCAL_PEERPID` on macOS, `SO_PEERCRED` on Linux: the peer's uid must be the session's, and the peer must not be sandboxed: on macOS `sandbox_check(pid, NULL, 0)` reports no sandbox; on Linux `/proc/<pid>/status` must not show `Seccomp: 2` or `NoNewPrivs: 1`, which every muzzle agent has (a dash run inside another seccomp sandbox, such as a Flatpak terminal or a systemd unit with `NoNewPrivileges`, is refused too, and told why). The pid is read at accept and the check is a hardening layer, not the boundary (pid reuse). On Linux it can't see an agent whose connect the connect supervisor makes for it (an allowed Unix-socket connect): `SO_PEERCRED` then names the supervisor, which isn't sandboxed. Such an agent still has no token, and the run dir is outside every grant, so it is refused all the same.
3. **Token.** `muzzle dash` creates `<state dir>/run/dash.token` (32 random bytes, `0600`, exclusive create) when it's missing and sends it in `hello`; the session reads the file and compares in constant time. The token never enters any agent's environment or any file the sandbox can read. Deleting the file revokes every dash; the next dash makes a new one. Two dashes starting together race on the exclusive create: the one that loses gets `EEXIST`, and reads the file the winner wrote (retrying the read for up to 1 s while it is still shorter than 32 bytes).

The same checks guard every message type. An attach is the strongest thing a client can do (typing into the agent's terminal), but it needs nothing an answer doesn't: whoever passes them can already approve any prompt. A failed check closes the connection without reading further, and the session records `dash.refused` with the reason (`uid`, `sandboxed`, `token`, `version`, `timeout`). Accepted clients are recorded as `dash.connected` and `dash.disconnected`.

## Prompts from the Dash (cross-segment: GATE § Break-Glass Prompt)

- **A connected dash** is a client whose `hello` said `dash` and that hasn't attached. Only these make a session without a terminal wait (below): a watcher or an attach connection never does (user choice 2026-12-26: `muzzle attach` must not hold other sessions' prompts open).
- **Every open prompt is in the inbox.** The terminal shows one prompt at a time (GATE: queued in arrival order). The dash shows every queued and shown prompt of every session, so a developer can answer them in any order. An answer resolves only that prompt, with the same effects as at the terminal: all waiters get the decision, `allow_session` adds the session key, `allowlist` persists through POL's writer and asks for `Enter` first.
- **First answer wins.** The session takes the first answer it receives for a prompt and sends `prompt.close` to every client; a later answer gets `error {code: "closed"}`. When the prompt is the one on the terminal, the overlay closes as for a terminal decision and the next queued prompt is shown. `gate.decision` records `via`.
- **Keys:** the dash uses the terminal overlay's keys, so muscle memory carries over: `o` once, `s` for the session, `a` then `Enter` to always allow (network prompts only), `d` deny. A prompt can't be answered in its first 400 ms on screen, and the answer goes to the prompt that is selected and was visible for that time, never to one that arrived under the cursor.
- **Sessions without a terminal.** Today such a session denies at once (`denied_noninteractive`). While at least one dash is connected to it, a prompt instead opens in the dash and waits. If no dash is connected when the prompt would open, it is denied at once, as before.
- **Timeout.** While a dash is connected, a prompt's deadline is `[dash] prompt_timeout` after it opened (default 300 s, 10–3600 s, user config only), and the terminal overlay counts down to the same deadline. Without a dash it is `[gating] prompt_timeout` (60 s) as before. Each `prompt.open` carries the deadline as milliseconds remaining when the message is sent (never a wall-clock time, so a clock change on either side doesn't move it), and every view counts down to the same instant from its own monotonic clock. While a dash is connected, `SIGTSTP` and `SIGCONT` close and redraw the terminal overlay but keep the prompt's deadline: GATE's fresh timeout on `SIGCONT` applies only with no dash connected.
- **The last dash leaves.** When the last connected dash disconnects while prompts are open: a session without a terminal denies them at once (`dash_disconnected`, plain reason "the dashboard closed before anyone answered"); an interactive session moves them back to the terminal timeout, counted from when each opened, and denies any already past it (`timeout`).
- **Degraded audit log:** the session still accepts a dash, view-only: it shows under Needs attention as `audit log failing`, and answers are refused (every prompt is denied anyway, AUD-FAIL-003). Refusing the dash would hide the problem.
- **Queue and flood rules stay per session** (GATE § Queuing): a prompt queued while a dash is connected counts as shown for the flood guard, and a dash `deny` counts toward the repeated-denial rule; the 32-key cap, deduplication, `auto_denied_repeat`, and the flood guard (more than 10 prompts opened in 60 s). The flood notice and its `k` override appear in the dash as an attention item.

## Detached Sessions and Attach (cross-segment: PROC § Pty Relay, CLI § `muzzle run`, GATE § Break-Glass Prompt)

### Starting

- **`muzzle run --detach [run options] -- <cmd>`** runs in two parts. The **foreground part** runs in the caller's terminal and does everything that may need the developer: the project-policy review, Claude sign-in, the certificate offer, and every pre-spawn check that can fail with 125. It then starts the **supervisor**: muzzle re-executes itself (a fresh process, so no threads are forked) in a new session (`setsid`), with stdin, stdout and stderr on `/dev/null`, the same options, and `--trust-policy` pinned to the hash of the policy the foreground part accepted, so a file changed in between aborts. The foreground part waits on a pipe until the supervisor reports the agent spawned (or its abort code and reason), prints the startup line and `attach: muzzle attach <name>`, and exits 0, or with the supervisor's 125, 126 or 127. A supervisor that reports nothing within 30 s is killed, and the foreground part exits 125 saying so.
- **The supervisor** is a normal session with a pty and no developer terminal: the relay copies the agent's output into the screen model and to the attached terminal, if any. Its notices and its session-end summary go to the audit log and the `ended` message; nothing is printed. `SIGHUP` keeps its meaning (shutdown), since no terminal can send it.
- **Pty size** at start: the caller's terminal size, else 120×40. Each attach resizes the pty to the attached terminal (clamped to 500×200).
- **From the dash:** `n` opens a form: directory (default: the dash's working directory), command (default: the last one started from this dash, else `claude`), name and description (defaults as in *Names*). `↑`/`↓` move between fields, as do `Tab` in the name and description fields and `Shift-Tab` in any field. In the directory and command fields `Tab` completes the field's last word as a file path, the way a shell does: the directory field as a whole, relative to the dash's working directory; the command field's last word relative to the form's directory, with a backslash before a space, quote or backslash in an inserted name, since the command is split into words. One match fills in (with `/` after a directory or a link to one), several fill in their longest common prefix, none changes nothing; matching is case-sensitive. A word with an unescaped quote in it, a command with an unbalanced quote, or a command when the directory field is empty, isn't completed. Hidden entries match only a word whose last part starts with `.`; names that aren't UTF-8 or hold control characters are never offered, since they would reach the dash's screen. Completion reads directory listings only, and takes at most 50 ms in a directory of 10 000 entries. Fields are edited at their end only (typing and `Backspace`); there is no cursor. `Enter` leaves the dash's screen and runs `muzzle run --detach --report-fd <pipe>` in the dash's own terminal, so a policy review or sign-in happens right there, as it would in a shell. The session gets the dash's environment, exactly as if the command had been typed in the shell the dash was started from after changing to the directory (user choice 2026-12-26; per-directory shell hooks such as direnv don't run). On success the dash attaches to the new session at once; on failure it shows the reason and goes back to the list. The command line typed in the form is passed to `muzzle run` and not kept: the dash remembers only the last command's name and arguments in memory, for the next form.

### Attach

- **Who can be attached:** detached sessions only. A session started in a terminal without `--detach` is shown but answers `attach` with `error {code: "not_attachable"}`; the dash says to use its own terminal.
- **Connection:** an attach is its own connection (`hello`, then `attach {cols, rows}`), so terminal bytes never queue behind events. The session resizes the pty, replies `attached`, and sends a **repaint**: the screen model's contents and the agent's terminal modes (alternate screen, cursor, bracketed paste, mouse reporting, application keys) as one `out` sequence, so the attached terminal shows exactly the current screen.
- **Relay:** `in` bytes are written to the pty master as typed; `resize` resizes the pty; `out` carries the agent's output as it arrives. Nothing is translated: the attached terminal is the agent's terminal.
- **One at a time.** A new attach takes over: the previous one gets `detached {reason: "taken_over"}`. Event connections are unaffected; up to 8 clients still applies to all connections together.
- **Never waits on the terminal.** Output for the attached terminal is buffered up to 1 MiB. Past that, the buffer is dropped and replaced by a fresh repaint from the screen model, so a slow or stopped terminal never blocks the agent and never sees a garbled screen.
- **The attached view.** The attaching client (the dash or `muzzle attach`) draws the agent's screen from its own screen model fed by `out`, as tmux does, so the agent can never overwrite or scroll away the client's **status line**, the terminal's bottom row: the session's name and sigil, how many other sessions need attention and how many prompts are waiting, and the detach key, for example `shop·K7QF · 1 prompt waiting in api · Ctrl-] detach`. The pty is one row shorter than the terminal. The client passes the agent's terminal modes (mouse reporting, bracketed paste, cursor keys), its bell and its window title through to the real terminal; other sequences take effect only on the client's model. Redraws are diffs of the model, so a keystroke's echo costs one small write.
- **Scrollback.** Lines the agent scrolls off its main screen go into the attached terminal's own scrollback, as if the agent ran in that terminal, so its scrolling, search and copy work as usual.
  - *Which lines:* a row leaves the main screen when the agent scrolls a region whose top is the screen's first row (newline, `IND` or `NEL` at the bottom, `CSI S`), as xterm keeps them; a pty that shrinks pushes its top rows off too. A region starting lower, the alternate screen (vim, less) and programs that redraw the whole screen in place produce no history, as in a terminal. A row that wrapped is kept as its own line (copying it gives a line break there).
  - *History in the supervisor:* the screen model keeps the last **1 000 lines**, at most **1 MiB** in all (oldest dropped first), each as its cells' text and attributes, re-encoded as plain text and SGR only (no other sequence can come out of it), capped at 32 KiB (attributes dropped past the cap). Each line is numbered from the session's start (line numbers never repeat in a session).
  - *Erase-scrollback:* the agent's `CSI 3 J` (sent by `clear`, and by Claude Code when it reprints its transcript) clears the kept history, from either screen. `ESC c` (reset) doesn't, as in xterm. While attached, the session sends `history {cleared: true}` in its place in the stream, and the client erases its terminal's scrollback too (user choice 2026-12-27: as if the agent ran there, so Claude's reprint replaces the old copy rather than adding one). In the dash's terminal that clears every session's earlier lines.
  - *On attach:* a client that wants history sends `attach {cols, rows, history_from}`: the number of the first line it doesn't have, 0 for all. `attached` then carries `history {oldest, next}`: the oldest kept line's number and the next one's. The session sends the kept lines from `max(history_from, oldest)` as `history {from, lines}` messages (each line base64, whole lines per message, within the 64 KiB line limit), then the repaint. A `history_from` above `next` (a different session, or a counter from before a restart) is treated as 0. If the agent erased scrollback after the client's last line (a dash that was detached meanwhile), `cleared` comes first, so the dash's terminal drops them too, with no `… not kept` note. Protocol minor version 1 adds this; a client that doesn't send `history_from` gets no history messages, and a client never waits for history.
  - *While attached:* lines are sent as they scroll off, each batch before the `out` that scrolled them, in the same 1 MiB buffer. An overflow (DASH-ATT-005) drops the buffer but not the attach's next-line cursor: the session sends the lines from that cursor on as the buffer drains, then the repaint, so no kept line is skipped and a stopped terminal can't overflow forever.
  - *The client* writes each batch into its terminal's scrollback: lines first, then the redraw, never a frame between a batch and its `out`. It re-parses each line at its own width and writes it cell-exact (cut at the width, a wide character split by the cut dropped, attributes reset before and after; never wrapped, so a wider line can't spill onto the next), on the terminal's top rows, at most a screenful at a time, then as many newlines on the bottom row of a full-screen scroll region, so the terminal itself scrolls them off its top and keeps them in order; then the redraw. It never clears the screen with `CSI 2 J` (some terminals push the screen into scrollback), only home and `CSI J`. When the first line it gets is above the number it asked for, it first writes `… N earlier lines not kept`. Its own model has no scrollback: the session is the one source of history.
  - *The real terminal stays on its main screen while attached* (the dash leaves its alternate screen first, and the agent's alternate screen exists only in the client's model), so history keeps going into scrollback while the agent is in vim.
  - *Separator:* before the first line of a batch whose session isn't the one whose lines the dash last wrote into its terminal, the dash writes a dim `── name·SIGIL ──` line (user choice 2026-12-27). `muzzle attach` writes none.
  - *The dash* remembers, per session ID, the `next` it was last given, and asks from there, so detaching and attaching again doesn't write the same lines twice into the dash's terminal. `muzzle attach` is a new process each time and asks for all (0).
- **Detach key** (`Ctrl-]` by default; `[dash] detach_key` in user config, `ctrl-` plus one of `]\^_` or a letter not used by common agents). The attaching client (the dash or `muzzle attach`) watches its own input for the key, never forwards it, and sends `detach`. The session keeps running.
- **Prompts while attached.** The attached terminal is the session's terminal: GATE's overlay is drawn there, with its 400 ms input guard, as it is in an interactive session, and the dash inbox shows the same prompt (first answer wins). The screen model holds the agent's output only, never the overlay, so a repaint (attach, take-over, overflow) while a prompt is shown is followed by the overlay drawn again. With nothing attached, the session follows the rules for a session without a terminal: prompts wait in a connected dash, else they are denied at once. A detach while the overlay is up closes the overlay and leaves the prompt to the dash, as when the last terminal leaves.
- **The session ends while attached:** the attached terminal gets the last output, then `detached {reason: "ended", exit}`; the dash shows the list with the ended row, `muzzle attach` prints the summary and exits with the agent's status.
- **The connection drops** without `detached` (the supervisor died, or the client did): the session treats it as a detach (`attach.ended` reason `closed`), and the client restores its terminal and says the session is gone; `muzzle attach` exits 1. A dash that exits or is killed while attached is a dropped connection: its sessions keep running.
- **`muzzle attach <name | sigil | session-ID prefix>`** from any terminal on the host (not inside a session, like `muzzle dash`): finds the live session (exact name, then sigil, then ID prefix; more than one match lists them and exits 2), attaches with the same token (creating it as the dash does), watches every other live session with role `watch` for its status line, and restores the terminal on every exit path. Exit codes: 0 after a detach, the agent's status if the session ended while attached, 1 if no live session matches or it can't be attached.

### Stop

- `X` on a live session asks `Stop <name>? Y/n` just below the header, where the session's details can't push it off screen (the quit confirmation sits there too); `y`, `Y` or `Enter` sends `stop`. When the selected session ends, the selection stays at the same place in the list, on the row that moved up into it, rather than following the ended session down to Ended. The session runs PROC's normal shutdown (the process tree is signalled, then killed after the grace period) with reason `stopped`, seals its audit log, and sends `ended`. Any session can be stopped, detached or not; an interactive session's own terminal then shows the session-end summary as after any shutdown.

## Status

Three sections, re-sorted live:

| Section | A session is here when |
|---|---|
| **Needs attention** | it has an open prompt, an unacknowledged denial burst, an unresolved guard item, or the flood guard is active |
| **Working** | not in attention, and within the last 10 s: a request to one of the agent's **model hosts** was in flight, any request went through the proxy, or the session's process tree used more than 2 % of one CPU on average (children that already exited count, so a build of many short processes reads as Working) |
| **Idle** | alive and none of the above |

Ended sessions stay at the bottom, dimmed, with their exit status and the summary counts, until dismissed (`x`) or the dash exits.

- **Model hosts** come from the agent's preset: `claude-code` → `api.anthropic.com`; `codex` → `api.openai.com`, `chatgpt.com`. A request is in flight from the moment its headers are forwarded until its response ends; for tunneled hosts, which muzzle can't see inside, only "any request" counts.
- **What the process tree can't say (spike 2026-12-25).** Under Claude Code, a foreground command and a background one have the same shape: each is a `zsh -c` child of `claude`, and long-lived helpers (`git`, `caffeinate`, MCP servers) are children too. "Waiting on a shell" and "watching a command" can't be told apart from the tree, so the dash doesn't claim either. It shows facts as the status detail instead: `thinking` while a model request is in flight, and `running: cargo test (2m10s)` for the newest descendant process started after the agent's last model request that is still alive (name only, sanitized).
- **CPU and processes** come from PROC's tracker (descendant set) sampled once a second: `proc_pid_rusage` on macOS, `/proc/<pid>/stat` on Linux. Sampling is skipped while no dash is connected.

### Attention

- **Prompt:** until it closes.
- **Denial burst:** 3 or more denials with the same rule (for action denials) or the same host (for network denials) within 60 s. It stays until acknowledged with `x`; after that, the same rule or host raises a new burst only from denials after the acknowledgment.
- **Guard item:** an unresolved quarantine or revert in the session's own log (GATE-GRD-018), until the session ends or `x` hides it in this dash (a `muzzle guard review` while the session runs isn't seen by it). Changes to a shared git dir whose writer is unknown are shown once per repository, not pinned on one session (pending the parked guard-attribution design).
- **Flood guard** active, until it ends or `F` (shift-f) is pressed; `k` stays navigation only, so moving up during a flood can't end it.
- **Degraded audit log:** until the session ends; nothing in the dash clears it.

What each item says, and what clears it, so a session never sits in Needs attention without saying why:

| Item | Reason (from the session) | Clears it (shown by the dash) |
|---|---|---|
| Prompt | `prompt waiting` | answering it (not listed in the detail pane: prompts are shown in full) |
| Denial burst | `52 denials of example.org`, `4 denials by rule git-push-force`: every matching denial since the burst was raised, kept current | `x clears` |
| Guard item | `quarantined: .git/hooks/pre-commit`, `git config reverted: core.hookspath in .git/config` (relative to the project when inside it, else absolute) | `blocked; muzzle guard review after the session · x hides` (a live session doesn't see a review, so the item stays until the session ends or `x`) |
| Flood guard | `flood guard denying prompts` | `F ends it` |
| Degraded | `audit log failing` | (none) |

- **Order:** by kind, then arrival within a kind: prompts, a degraded audit log, the flood guard, bursts, guard items. So a new prompt is never hidden behind an old burst.
- **The row:** an attention row's detail is the first visible item's reason, `(+N)` when N more are visible, then ` · ` and the activity detail (`thinking`, `running: …`) when there is one. So a session that is busy and has a burst reads `52 denials of example.org (+1) · running: cargo test`.
- **The detail pane:** the selected session's visible non-prompt items come first, under its name and description and above its prompts, one per line: the reason, then what clears it. Prompts are shown in full below, as before.
- **`x`** acknowledges or hides the first visible burst or guard item, in the order listed; the next one moves up.
- **Hidden items and the section:** the session also reports its **activity**, the section it would be in without attention items (Working or Idle). When every attention item a session has is hidden in this dash, the dash places it by its activity instead of under Needs attention. Only guard items can be hidden (bursts are cleared in the session by `ack`), so this is the guard-only case. A session that doesn't send activity (an older muzzle) stays under Needs attention.

## The Dash Process

- `muzzle dash` runs on the host, outside any session (it refuses to start inside one, detected as nested sessions are (`MUZZLE_SESSION`, CLI), exit 2 with a one-line reason).
- **Discovery:** it watches the run dir (kqueue on macOS, inotify on Linux) and rescans every 2 s, so sessions started after the dash opened appear within 2 s, usually at once. It connects to each new socket, checks stale ones as above, and reconnects with backoff (100 ms doubling to 5 s) to a live session whose connection dropped.
- **Layout:** one list of sessions by section (name, agent, status detail, sigil, age), and nothing else on screen by default. The selected session's open prompts and its attention lines (DASH-UI-011/012) are always drawn indented under its row, so a prompt can be read and answered without opening anything. Its details are a dropdown under its row: `Space` opens it, `Space` or `Esc` closes it, and it closes when the selection moves to another row (by key or by a prompt elsewhere taking the selection), when the dash attaches, and when a confirmation, the help screen or the new-session form opens (a rename or description being typed leaves it open). One dropdown is open at a time. It shows only the essentials, each on one readable line:
  - the directory and the description (if any);
  - for an ended session, its exit status and summary;
  - denials grouped by host and reason, newest group first, at most 5 groups: `denied <host> ×<n> · <plain reason> · <age> ago` (the count over the session's kept feed, the age of the group's latest);
  - guard blocks the same way, grouped by path, at most 5: `guard <kind> <path> ×<n> · <age> ago`;
  - a last line `… <k> more` when groups were left out.
  Nothing else: the raw feed lines, rule names and repeated reasons are left out (the audit log and `muzzle replay` have everything). The model still keeps the last 50 feed entries per session, which the groups are counted from. When the list and an open dropdown are taller than the screen, the list scrolls so the selected row and all of its dropdown stay visible; a rename or description being typed is drawn under the row too. Idle rows show no status detail, so they read as idle. When a session opens a prompt and the selected session has none open, the selection moves to the asking session (not while a rename, description or confirmation is being typed, which would retarget it); the 400 ms guard starts from the move. `↑`/`↓` or `j`/`k` select a session, `Tab`, `→` or `l` cycle its prompts forward and `←` or `h` back, `o`/`s`/`a`/`d` answer, `r` rename, `e` describe, `x` acknowledge or dismiss, `F` end a flood guard's auto-deny, `n` new session, `Enter` attach, `X` stop, `?` help, `q` quits. Detached rows carry a marker, so it is clear which can be attached. Quitting with prompts open asks for confirmation, because sessions without a terminal will deny them.
- **Terminal handling:** alternate screen, raw mode restored on every exit path (panic, signal), redraw on resize. All session-supplied text is sanitized before drawing, except an attached session's terminal bytes, which are the agent's own terminal by design.
- **While attached** the dash leaves its alternate screen and hands its terminal to the session; it keeps every other connection and its model up to date, and redraws its list on detach. Quitting the dash while attached isn't possible: detach first.
- **Rendering:** no TUI library. `render::lines(model, width, height, now)` builds the screen as plain lines (session strings escaped first, styling added after truncation, so a cut never splits an escape), and the terminal layer repaints only the lines that changed. Raw mode is `termios` through `libc`, already a dependency. A widget library (`ratatui` with `crossterm`) was the first plan; one screen of lists and text didn't need it, and no new dependency is added.
- **Sessions it can't see:** sessions started by a muzzle without the dash (before this release) have no socket and don't appear. The guide says so.

## Event Stream (inside the session)

- **One denial per refused request.** The gate's `gate.decision` is the denial (it carries the rule); the proxy's network event that follows for the same request and destination isn't counted again. A denial only the proxy decides (a loopback port nobody listens on) has no gate decision and counts from its network event.
- The supervisor keeps, per connected client, a bounded queue of 1 024 messages. The proxy, GATE and the guard hand events to a fan-out that never blocks: when a client's queue is full, that client is disconnected (`dash.disconnected` with reason `slow`), and it resyncs from `welcome` on reconnect.
- At most 8 clients per session; a ninth gets `error {code: "busy"}`.
- The attached terminal's output doesn't go through this queue (*Attach*: its own 1 MiB buffer, repainted on overflow).
- With no client connected, nothing is buffered and nothing is sampled: a session nobody watches pays only the accept loop.

## Non-Functional Targets

- A prompt opened in a session appears in a connected dash within 100 ms (median), measured end to end on the reference hardware.
- With 100 live sessions and no events, the dash uses under 1 % of one CPU and under 30 MB RSS.
- Idle is idle: with no events, the dash (list or attached), `muzzle attach` and a detached supervisor each use under 1 % of one CPU, whatever sessions came, failed or went before; every loop blocks on its real events (output, input, signals, a child's exit, a stop or overlay request), with fallback timers no shorter than a second, and the dash rescans every 2 s or at a due retry. A session the dash couldn't connect to and that is no longer listed is forgotten with its retry.
- A connected dash adds no more than 5 % to the proxy's per-request latency (HLD: < 1 ms), measured with the bench's request loop.
- Idle session cost with no dash: unchanged start-up bar; RSS within the HLD's 15 MB.
- Attached terminal (HLD): the relay through an attach adds < 1 ms at p99 per keystroke and per output chunk over a session's own terminal; attach shows the current screen in < 100 ms. Measured on the reference hardware with a fake agent echoing input.
- Scrollback: a batch of history lines costs the attached terminal one write (lines, scroll, redraw) in < 5 ms for 1 000 lines; attach with a full history still shows the current screen in < 100 ms.
- A detached supervisor, screen model and full history (1 000 lines, 1 MiB) included, stays within the HLD's 15 MB idle RSS; its pre-spawn setup keeps the 5 ms bar (the foreground part's review and checks are not pre-spawn work of the session).

## Audit

New events: `dash.connected`, `dash.disconnected` (reason: `closed`, `slow`, `shutdown`), `dash.refused` (reason), `session.renamed`, `attach.started`, `attach.ended` (reason: `client`, `taken_over`, `ended`, `closed`), `session.stopped` (the dash's pid). Attached terminal bytes are never written to the audit log. `gate.decision` gains `via` (`terminal`, `dash`, `system`). New reason code `dash_disconnected`.

## Decisions & Alternatives

| Decision | Chosen | Alternatives | Rationale |
|---|---|---|---|
| Session details | An inline dropdown under the selected row (`Space`), one open at a time, closed on moving away; essentials only (directory, description, grouped denials and guard blocks, at most 5 groups each); prompts and attention lines always shown under the selected row | A details pane under the list (the old layout: a wall of up to 50 feed lines nobody reads); a dropdown per session that stays open as the selection moves (several open at once crowd the list); everything shown today laid out more tidily | User 2026-12-28: the pane was unreadable; what's needed at a glance is what the session needs and what it was denied, grouped; the full record is in the audit log |
| Transport | Per-session Unix socket in the run dir | Broker daemon; polled files | HLD: no daemon, failure isolation, no file answer channel. |
| Who may answer | Unreachable path + peer uid and not-sandboxed + token | uid only | An agent shares the uid. |
| Keys | The terminal overlay's (`o`/`s`/`a`+`Enter`/`d`) | `a` once, `s` session, `d` deny | One set of keys to learn; `a` already means "always" at the terminal. |
| Non-interactive sessions | Wait while a dash is connected | Always deny | The point of the dash: background agents get answered. |
| Status | Model-request, request and CPU signals; process facts as detail | Process-tree states | The tree can't tell waiting from watching (spike). |
| Attention reasons | The session writes each item's reason; the dash adds what clears it from the item's kind | The session sends the hint too | The hints are about the dash's keys, which the session shouldn't know; the reason is a fact only the session has. User 2026-12-27: reason, then activity, on the row. |
| Hidden guard items | The session's activity places the session when all its items are hidden | Stay under Needs attention until `muzzle guard review` | User 2026-12-27: a hidden item shouldn't keep the session pinned. |
| Agent arguments in the registry | Command name only | Full argv | Prompts passed as arguments can hold secrets. |
| Detach | Foreground part, then a re-executed supervisor with the reviewed policy's hash pinned | `fork` after setup; reviewing in the supervisor | A fork after the proxy's threads start is unsafe; the review needs the caller's terminal. |
| Screen for attach | A screen model in the supervisor (`vt100` crate, MIT, depends on `vte`) | Writing our own; asking the agent to repaint (`SIGWINCH`); replaying recent raw output | Exact screen at once for any program; a full emulator is weeks of work; agents that don't repaint would show nothing; replayed bytes garble. The one new dependency. |
| Scrollback for an attached terminal | Lines scrolled off are written into the real terminal's scrollback; the supervisor keeps and numbers the last 1 000 | A scroll mode in the client (tmux copy-mode); the agent's own history (`Ctrl-O`) | User choice 2026-12-27: the terminal's own scrolling, search and copy; no new keys; works for every agent and script. |
| Agent's erase-scrollback while attached | Passed to the attached terminal | Never clear the user's terminal | User choice 2026-12-27: Claude Code erases and reprints its transcript on resize; not passing it would add a full copy each time. |
| Source of history | The supervisor, sent as `history` messages | The client's model scrollback | One source covers attach, re-attach and overflow alike; a client's model misses what was dropped or came before it. |
| Attach transport | Its own connection on the same socket, NDJSON with base64 | A raw byte mode after `attach` | One framing and one parser; base64's third more bytes is nothing at terminal rates. |
| Slow attached terminal | Drop the buffer and repaint from the model | Block the agent; disconnect | Never waits, never garbles, never loses the session. |
| Several attachers | One; a new one takes over | Several, shared input | Two people typing into one agent is a bug, not a feature. |
| Other sessions' prompts while attached | A status line on the terminal's bottom row, drawn by the client from its own screen model | Terminal bell; nothing | User choice 2026-12-26: always visible, and it shows the detach key. Drawing from a model is what keeps an agent's scrolling or scroll-region reset from moving it. |

## Open Questions & Future Decisions

- Read-only `muzzle mcp` over the same stream (HLD Components): later, never with `answer`.
- A dash-side notification (terminal bell or OS notification) when something enters Needs attention.
- How shared-git-dir guard events are shown, once the parked guard-attribution design is settled.
- Detaching a session started without `--detach` (HLD: deferred).

## References

- HLD: Approach 3 and 6, Goal 8, Threat model boundary, Decided (per-session control sockets).
- GATE: Break-Glass Prompt (presentation, choices, lifecycle, queuing), Project Guard.
- PROC: process tracker, pty relay, shutdown. POL: state dir, protected paths, project review. LNX/MAC: Unix-socket connect rules. AUD: events, session index. CLI: `run` options (`--detach`), `attach`, exit codes, Interactive.
