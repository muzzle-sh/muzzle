# Process Supervision

**EARS prefix:** `PROC` · **Crate:** `sandbox-core` (spawn contract, lifecycle), `sandbox-linux` / `sandbox-macos` (tracking back-ends) · **HLD:** Goal 7; System Design → Linux/macOS containment (processes); Key Design Decisions (pty relay, macOS best-effort cleanup)

## Context and Design Philosophy

Coding agents spawn long-lived helpers: language servers, dev servers, file watchers, build workers. When a session ends, none of them may outlive it holding ports or continuing to act. While it runs, they must inherit the agent's sandbox, proxy and trust environment.

This LLD owns:
- the **spawn sequence**;
- the **pty relay** and the pause/overlay hook GATE uses;
- **signals and job control**;
- **descendant tracking** and **termination**;
- the macOS **port sweep**;
- the **exit-status contract**.

Guiding principles:

1. **Nothing outlives the session** while the supervisor is alive. Linux guarantees this through the subreaper. macOS is best-effort, backed by the slot marker and the port sweep. When the supervisor itself dies, survivors are cut off from the network but can still exist. This is documented (D9).
2. **Children inherit automatically:** environment, sandbox and terminal, through normal OS inheritance.
3. **Never harm the host.** No signal is ever sent to a process that hasn't been positively identified as part of the session at the moment of sending.
4. **The terminal is always restored.**
5. **Transparent exit status.** `muzzle run -- cmd` behaves like `cmd` in scripts.
6. **Startup budget:** PROC's share (pty, fork, handshake round-trip to `exec`) is **≤ 150 µs on Linux** and **≤ 400 µs on macOS**. A bare `fork`+`exec` on macOS costs about 290 µs, so the macOS budget leaves about 110 µs for muzzle's own work; it is measured end to end rather than net of the kernel. With the other macOS shares (CLI 50, POL 200, MAC 500, EGR 250 µs), macOS start-up stays well within the 5 ms bar.

## Spawn Sequence

```
supervisor main(), before any thread exists:
  0. block SIGCHLD, SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGTSTP, SIGCONT, SIGWINCH in the process mask
     (all later threads inherit the mask; the main loop receives these via signalfd/kqueue)
     raise the soft RLIMIT_NOFILE to the hard limit (macOS: no higher than kern.maxfilesperproc),
     remembering the soft limit muzzle started with
  1. resolve policy (POL); open audit (AUD); Linux: PR_SET_DUMPABLE 0
     macOS: claim slot; compile or load the cached profile (MAC)
  2. start the proxy (EGR) and other threads
  3. Linux: PR_SET_CHILD_SUBREAPER
  4. if interactive: openpty(); copy the developer's termios and winsize to the slave.
     If detached: openpty() with the pty's default termios and the size the foreground part passed (DASH § Starting)
  5. build everything the child needs: argv, env array, BPF program, Landlock path fds / profile bytecode
  6. socketpair() for the handshake; fork() from the main thread
     child (async-signal-safe only; no allocation, no locks):
       a. restore an empty signal mask and SIG_DFL for every signal the supervisor ignored or handled;
          restore the soft RLIMIT_NOFILE muzzle started with
       b. setsid(); if pty: TIOCSCTTY on the slave, dup2 slave → 0,1,2
       c. close every fd ≥ 3 except the handshake fd (close_range on Linux, closefrom on macOS)
       d. Linux: PR_SET_PDEATHSIG(SIGKILL); if getppid() ≠ supervisor pid → _exit(1)
       e. apply the sandbox (LNX: NO_NEW_PRIVS → Landlock → seccomp → send listener; MAC: sandbox_apply(bytecode))
       f. wait for "go"; execve(agent, argv, env); on failure write errno to the handshake and _exit(127)
     supervisor:
       g. Linux: receive the listener fd, start the notification supervisor; send "go"
       h. handshake EOF → exec succeeded; errno → exec failed (see Exit Status)
  7. after building the agent's env: overwrite the supervisor's own initial environment strings in place
     (closes the macOS KERN_PROCARGS2 view of muzzle itself; D2c)
  8. run loop
```

- **Fork on the main thread**, which lives until cleanup is complete. That matters because `PR_SET_PDEATHSIG` is tied to the thread that forked.
- **The child only applies prepared artifacts.** No compiling, no allocating, no locking. This is why MAC compiles before the fork.
- **The open-file limit is raised for muzzle only.** A session holds a few descriptors per open proxy connection and, in a repository with linked worktrees, about one per worktree entry for the guard (GATE-GRD-020; 110 with 100 worktrees). macOS's default soft limit is 256, so a session in a repository with a few hundred worktrees would run out. The supervisor raises its soft limit to the hard limit at start, as the Go runtime does; macOS rejects a soft limit above `kern.maxfilesperproc`, so that is the cap there. If the raise fails, muzzle keeps the limit it has. The child puts the original soft limit back before `exec` (one `setrlimit` call, async-signal-safe): programs that use `select()` break on descriptors above 1024, so the agent sees the limit the developer's shell gave it.
- **Inherited file descriptors are closed** (step c). A connected socket inherited from the developer's shell or editor would otherwise let the agent bypass connect supervision.
- **Environment.** The agent's environment is the supervisor's environment, minus CRED-stripped variables, plus contributions:
  - EGR: proxy URLs carrying the per-session token, CA variables, `GIT_CONFIG_*`;
  - CRED: placeholders;
  - LNX/MAC: `TMPDIR`;
  - CLI: `MUZZLE_SESSION=<session id>` (nested-session refusal).

  PROC assembles it but owns none of the variables. A child that clears its environment loses proxy access, and its direct connections are denied. That is fail-closed, not a bypass.

## Interactivity

**Interactive** ≡ stdin is a terminal **and** stdout is a terminal **and** muzzle is in the terminal's foreground process group at start **and** `--non-interactive` is not set (D8; the CLI owns the term). Only interactive sessions get a pty, and only they can show GATE overlays.

If muzzle starts in a background process group (`tcgetpgrp(0) ≠ getpgrp()`), it runs without the pty relay, as though non-interactive. That avoids `SIGTTOU` from `tcsetattr`.

**Detached** (`muzzle run --detach`, DASH § Detached Sessions and Attach) is a third mode. The supervisor has no developer terminal (stdin, stdout and stderr are `/dev/null`, and it leads its own session), yet the agent gets a pty, because a terminal can be attached later. A detached session counts as interactive exactly while a terminal is attached, and as non-interactive otherwise.

## Pty Relay (interactive and detached)

- **Loop.** A single `poll`/`kqueue` loop on the main thread copies:
  - developer stdin (raw mode) → master
  - master → developer stdout
  - `SIGWINCH` → `TIOCSWINSZ` on the master
- **Detached:** the developer's side is the attached terminal, if any, reached through the control socket (DASH § Attach): its `in` bytes → master; master → the **screen model** (always) and the attached terminal's buffer; its `resize` → `TIOCSWINSZ` and the model's size. With nothing attached, output still feeds the model, and nothing else. The relay's GATE hooks act on the attached terminal: pausing holds that terminal's output, and the overlay draws there.
- **Terminal state tracking.** The relay runs master output through a minimal VT parser. It tracks whether the stream is in the **ground state** (not inside an escape, CSI, OSC, DCS or string sequence), and which DEC private modes the agent has set: alternate screen, mouse reporting (1000/1002/1003/1006), bracketed paste (2004), application cursor keys (1), cursor visibility (25).
- **GATE hook:**
  - `pause_output()` keeps forwarding until the parser is in the ground state, then buffers master output up to 1 MiB and stops reading, so the agent's writes block. If the stream isn't in the ground state within 100 ms, it writes `CAN` (`0x18`) to the developer's terminal, which aborts any sequence in progress, and pauses there.
  - `overlay()` hands the terminal to GATE. Developer input goes to GATE.
  - `modes()` returns the tracked modes, so GATE can disable them while drawing and restore them afterward.
  - `resume()` flushes the buffer.
- **End of output.** Reading the master returns `EIO` on Linux, or `0`/`EIO` on macOS, once every slave fd is closed. That is a hang-up, not an error. After the agent is reaped, muzzle drains the master until `EIO`/`0` or **200 ms**, whichever comes first, then stops relaying.
- **Terminal closed.** `SIGHUP` to muzzle, or end-of-file on the developer's stdin, triggers shutdown. Master end-of-file does not. A detached session has no developer's stdin: an attached terminal going away is a detach, never a shutdown.
- **Job control.**
  - Ctrl-Z in raw mode is a byte delivered to the agent's foreground group. muzzle isn't stopped by it.
  - If muzzle *itself* receives `SIGTSTP` (from `kill`), it restores the terminal, forwards `SIGTSTP` to the agent's process group, and stops itself (`raise(SIGSTOP)`).
  - On `SIGCONT` it re-enters raw mode, reapplies the window size, and forwards `SIGCONT`.
- **Restore.** (Interactive; a detached supervisor has no terminal to restore.) The developer's termios is saved on entry. It is restored on every exit path: normal exit, error, a panic (through an unwind guard), and the handlers for `SIGTERM`, `SIGINT`, `SIGHUP` and `SIGQUIT`. `SIGKILL` can't be handled, and the README documents `reset` for that case.

## Signals

| Signal to muzzle | Interactive | Non-interactive | Detached |
|---|---|---|---|
| `SIGINT` | Not received (raw mode) | Forwarded to the agent's process group | Same as non-interactive (Ctrl-C at an attached terminal is a byte to the pty) |
| `SIGTERM`, `SIGHUP`, `SIGQUIT` | Forwarded to the agent's process group; shutdown begins | Same | Same |
| `SIGTSTP`, `SIGCONT` | See Job control | Forwarded; muzzle stops and continues alongside | Same as non-interactive |
| `SIGWINCH` | Propagated to the pty | n/a | n/a (the attached terminal sends `resize`) |
| `SIGPIPE` | Ignored in the supervisor, reset to default in the child | Same | Same |

The agent can't signal muzzle (LNX signal isolation; MAC `same-sandbox`).

## Descendant Tracking

### Linux

- **Subreaper.** With `PR_SET_CHILD_SUBREAPER`, every orphaned descendant is re-parented to the supervisor and can't reach init while the supervisor lives.
- **Enumeration.** muzzle walks `/proc/<pid>/task/<tid>/children` recursively. If that interface is unavailable (`CONFIG_PROC_CHILDREN` off), it falls back to scanning the parent field of every `/proc/*/stat`. The session's descendant set is used by shutdown and by LNX signal isolation.
- **Reaping.** On `SIGCHLD`, muzzle calls `waitid(P_ALL, WNOHANG)` repeatedly, so zombies don't build up. The agent's status is recorded when its pid is reaped.
- **Supervisor death** (D9):
  - The agent itself gets `PDEATHSIG`, but it can clear that with `prctl`. Grandchildren are re-parented to init.
  - Survivors can't open new connections, because trapped syscalls return `ENOSYS`, and they can't use a proxy, because tokens are per session.
  - They can still use already-open connections and write within their grants.
  - Documented for v1. cgroup and watchdog handling is deferred to v0.2.

### macOS

- **Event tracking.** A kqueue `EVFILT_PROC` registration with `NOTE_FORK | NOTE_EXEC | NOTE_EXIT` is made on each known pid.
  - On `NOTE_FORK`, muzzle calls `proc_listchildpids`, registers each new child, and immediately enumerates *its* children recursively.
  - Registration failing with `ESRCH` is treated as an exit.
  - `NOTE_FORK` bursts are coalesced into one enumeration per loop iteration, so a fork storm (`cargo build`, `rustc`) doesn't cost one scan per fork.
- **Listener ledger.** `proc_pidinfo(PROC_PIDLISTFDS)` + `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` (`SOCKINFO_TCP`, `TSI_S_LISTEN`, `insi_lport` in network byte order) are sampled on `NOTE_FORK`/`NOTE_EXEC` and on a 1 s timer. Each sample records the port, the pid and the process start time.
- **Slot marker identification.** A process is **positively identified** as belonging to this slot's sandbox when `sandbox_check(pid, "file-read-data", SANDBOX_FILTER_PATH, <slot marker>) == 0` while the same check on the slot control file is denied, and it is same-uid with a start time after the session began.
- **Supervisor death.** There's no `PDEATHSIG` on macOS, so the agent and its tree survive. They are network-dead, because the proxy is gone and the next session in that slot uses a different token. **Documented for v1** (D9).

## Session Shutdown

Triggers:
- the agent exits;
- muzzle receives `SIGTERM`, `SIGHUP` or `SIGQUIT`;
- the developer's terminal is closed (`SIGHUP` or end-of-file on stdin);
- a dash sends `stop` (DASH § Stop), recorded as reason `stopped`.

Sequence:

1. **Stop new work.** The proxy refuses new connections, the connect supervisor denies new connects, and the pty relay stops forwarding output to the developer's terminal (it drains to `/dev/null`). A detached session keeps sending output to an attached terminal until the agent is reaped, so the person sees how it ended.
2. **Graceful phase.** `SIGTERM` goes to the agent's process group and to every tracked descendant. muzzle waits for the grace period (default 2 s; user config `[session] shutdown_grace`, 0–30 s), reaping as processes exit.
3. **Forced phase.** `SIGKILL` goes to every survivor.
   - **Linux:** each kill is sent through `pidfd_open(pid)`. Before sending, muzzle re-checks that the pidfd's process still has a session parent chain, then uses `pidfd_send_signal`. It re-enumerates and repeats until no descendants remain, for at most 50 rounds, 20 ms apart (about 1 s at most): a killed process takes a moment to finish exiting, more on a loaded machine, and back-to-back rounds would report a dying process as a survivor.
   - **macOS:** immediately before each `kill`, muzzle re-checks the process's start time (`PROC_PIDTBSDINFO`) and its slot-marker identification.
4. **macOS sweep** of slot-marked processes:
   - (a) every listener-ledger port still held by a slot-marked process;
   - (b) every slot-marked process re-parented to launchd (an **escape**).

   Both get `SIGTERM`, 500 ms, then `SIGKILL`. Processes without the marker are **never** killed, even if they hold a ledger port. A developer's own `npm run dev` that reuses port 3000 is safe.
5. **Report.** `proc.cleanup` (AUD) records every termination (pid, name, signal, phase), every sweep kill, and every escape found.
6. **Close the notification listener** (Linux), so no trapped syscall can hang.
7. **Restore the terminal**, after the forced phase. Then hand off to the CLI for sealing and exit.

## Exit Status

| Agent outcome | muzzle's exit |
|---|---|
| Exited with code *n* | *n* |
| Killed by signal *s* | Restore the terminal, reset *s* to `SIG_DFL`, and `raise(s)`, so callers see a genuine signal death (`WIFSIGNALED`). If muzzle survives the raise (e.g. *s* is ignored-by-default), exit `128 + s`. |
| Could not execute: `ENOENT` | 127, "command not found" |
| Could not execute: `EACCES`/`EPERM` and the path is outside the policy's read grants | 126, with the message `denied by policy: <path> is not in any read grant`, plus an audit record |
| Could not execute: other `EACCES`/`ENOEXEC` | 126, "not executable" |

muzzle's own failures (policy, kernel, audit) use exit codes owned by the CLI LLD, which must stay distinct from the codes above.

A detached supervisor's own exit status has no reader. The agent's outcome, mapped as above, goes into `session.end`, the `ended` message and the session index, and `muzzle attach` exits with it when the session ends while attached (DASH § Attach). The 126/127 cases are reported to the waiting foreground part, which exits with them.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|----------|--------|------------------------|-----------|
| Linux tree containment | Subreaper + `PDEATHSIG` + pidfd-verified kills until none remain | PID namespace; required cgroup | A PID namespace needs a user namespace (rejected in HLD). cgroups aren't universal. |
| macOS identification | Slot marker via `sandbox_check` | Heuristics (ppid=1, start time) | Exact, so escapes can be killed safely. |
| Port sweep target | Only slot-marked processes | Any process started after the session on a ledger port | Never kill the developer's own servers. |
| Open-file limit | Supervisor raises its soft limit to the hard limit; the child restores the original before `exec` | Keep the inherited limit; raise it for the agent too | Hundreds of worktrees need more than macOS's 256; `select()`-based programs break above 1024, so the agent keeps what it was given. User decision 2026-12-22. |
| Inherited fds | `close_range`/`closefrom` in the child | Trust CLOEXEC | Ambient connected sockets would bypass supervision. |
| Signal state | Mask blocked before threads; child resets mask and dispositions | Set late | Avoids stolen `SIGCHLD`, and agents starting with blocked or ignored signals. |
| Exit on signal death | Re-raise | `128 + signo` only | Shell loops and `make` detect `WIFSIGNALED`. |
| Crash of the supervisor | Documented gap (D9) | Watchdog or cgroup in v1 | Survivors are network-dead. Deferred to v0.2. |

## Open Questions & Future Decisions

### Resolved
1. ✅ Interactive definition (D8). ✅ Supervisor-death behavior (D9). ✅ All probe fixes applied (2026-12-10).

### Deferred
1. cgroup v2 placement for atomic `cgroup.kill` (v0.2).
2. A watchdog process that kills the tree when the supervisor dies (v0.2).

### Empirical checks pending (TODO)
- `CONFIG_PROC_CHILDREN`: **enabled on Ubuntu 22.04 (5.15) and 24.04 (6.8)**, and `/proc/<pid>/task/<tid>/children` lists children correctly (verified 2026-12-10 in Lima VMs). Debian, RHEL, Fedora and Arch are covered by the CI distro matrix (REL-CI-004); the `/proc/*/stat` fallback (PROC-TRACK-001) keeps this non-blocking.
- macOS fork-storm tracking cost and escape window under `cargo build`, measured in `make bench`.

## References

- HLD: Goal 7; containment; pty-relay decision
- LNX: handshake, listener, signal isolation (uses the descendant set), `ENOSYS` on supervisor death
- MAC: slots, marker, compile-before-fork
- GATE: pause/overlay hook; project guard
- EGR: per-session proxy token in the environment
- AUD: `proc.exit`, `proc.cleanup`
- CLI: abort exit codes; owns "interactive"
