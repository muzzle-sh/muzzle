# Process Supervision — EARS Specs

**LLD:** `docs/llds/process-supervision.md` · **Prefix:** `PROC`

Terms used throughout:
- **Interactive**: stdin is a terminal, stdout is a terminal, muzzle is in the terminal's foreground process group at start, and `--non-interactive` is not set (CLI-INT-001).
- **Session descendant**: the agent or any process whose parent chain leads to the agent.
- **Slot-marked** (macOS): `sandbox_check` reports that the process's sandbox allows reading the session slot's marker file and denies reading the slot control file.

## Spawn

- [x] **PROC-SPAWN-001**: Before creating any thread, the supervisor shall block `SIGCHLD`, `SIGTERM`, `SIGINT`, `SIGHUP`, `SIGQUIT`, `SIGTSTP`, `SIGCONT` and `SIGWINCH` in its signal mask.
- [x] **PROC-SPAWN-002**: The supervisor shall fork the agent from its main thread, and that thread shall remain alive until shutdown completes.
- [x] **PROC-SPAWN-003**: Between `fork` and `exec`, the child shall perform no memory allocation and take no locks. It shall only apply artifacts prepared before `fork`.
- [x] **PROC-SPAWN-004**: Before `exec`, the child shall restore an empty signal mask and the default disposition for every signal.
- [x] **PROC-SPAWN-005**: Before `exec`, the child shall call `setsid`. While the session is interactive, it shall also make the pty slave its controlling terminal and its stdin, stdout and stderr.
- [x] **PROC-SPAWN-006**: Before applying the sandbox, the child shall close every file descriptor numbered 3 or higher except the handshake descriptor.
- [x] **PROC-SPAWN-007**: On Linux, the child shall set `PR_SET_PDEATHSIG` to `SIGKILL`, and exit immediately if its parent is no longer the supervisor.
- [x] **PROC-SPAWN-008**: The child shall `exec` only after the supervisor signals readiness over the handshake. If `exec` fails, the child shall report the errno over the handshake before exiting.
- [x] **PROC-SPAWN-009**: The system shall build the agent's environment from the supervisor's environment, minus the variables the credential broker strips, plus the variables contributed by the egress proxy, the credential broker, the platform sandbox, and the CLI (`MUZZLE_SESSION`).
- [x] **PROC-SPAWN-010**: After building the agent's environment, the supervisor shall overwrite its own initial environment strings in memory.
- [x] **PROC-SPAWN-012**: Before creating any thread, the supervisor shall raise its soft `RLIMIT_NOFILE` to its hard limit, and on macOS to no more than `kern.maxfilesperproc`. If the raise fails, then it shall continue with the limit it has.
- [x] **PROC-SPAWN-013**: Before `exec`, the child shall set its soft `RLIMIT_NOFILE` back to the value the supervisor started with.
- [x] **PROC-SPAWN-011**: On Linux, the supervisor shall set `PR_SET_CHILD_SUBREAPER` before forking the agent.

## Pty Relay

- [x] **PROC-PTY-001**: While a session that isn't detached is interactive and muzzle is in the terminal's foreground process group, the system shall run the agent on a supervisor-owned pty. It shall relay the developer's terminal (in raw mode) and the pty master in both directions, and propagate window-size changes to the pty.
- [x] **PROC-PTY-002**: If a session that isn't detached starts in a background process group, then the system shall run the agent without a pty relay, as in a non-interactive session.
- [x] **PROC-PTY-003**: The pty relay shall provide a pause operation, an overlay operation and a resume operation:
  - **pause** forwards agent output until it is at a VT ground-state boundary (not inside an escape sequence), or writes `CAN` (`0x18`) to the developer's terminal if no boundary occurs within 100 ms; it then buffers agent output up to 1 MiB and stops reading the master;
  - **overlay** routes the developer's terminal input and output to the caller (GATE);
  - **resume** flushes the buffered output and restores normal relaying.
- [x] **PROC-PTY-004**: When reading the pty master returns `EIO` or end-of-file, the system shall treat it as hang-up, not as an error.
- [x] **PROC-PTY-005**: After the agent is reaped, the system shall keep relaying pty master output until it reads `EIO` or end-of-file, or for at most 200 ms, whichever comes first.
- [x] **PROC-PTY-006**: The system shall restore the developer's saved terminal attributes on normal exit, on error exit, on panic, and on receiving `SIGTERM`, `SIGINT`, `SIGHUP` or `SIGQUIT`.
- [x] **PROC-PTY-007**: When muzzle receives `SIGTSTP` while interactive, the system shall restore the terminal, forward `SIGTSTP` to the agent's process group, and stop itself. On `SIGCONT`, it shall re-enter raw mode, reapply the window size, and forward `SIGCONT`.
- [x] **PROC-PTY-009**: When the session is detached, the system shall run the agent on a supervisor-owned pty with the pty's default terminal attributes and the size from DASH-DET-001's calling terminal, else 120 columns × 40 rows, with the supervisor's stdin, stdout and stderr on `/dev/null`.
- [x] **PROC-PTY-010**: In a detached session, the pty relay shall copy master output to the screen model (DASH-ATT-006) and to the attached connection, if any, and the attached connection's input to the master; the pause, overlay and resume operations (PROC-PTY-003) shall act on the attached connection.
- [x] **PROC-PTY-011**: In a detached session, the system shall not treat an attached connection closing as a hang-up or a shutdown trigger, and shall save and restore no terminal attributes.
- [x] **PROC-PTY-008**: The pty relay shall track which of these DEC private modes the agent has enabled on the pty: alternate screen, mouse reporting (1000, 1002, 1003, 1006), bracketed paste (2004), application cursor keys (1) and cursor visibility (25). It shall report them to the overlay caller.

## Signals

- [x] **PROC-SIG-001**: When muzzle receives `SIGTERM`, `SIGHUP` or `SIGQUIT`, the system shall forward the signal to the agent's process group and begin session shutdown.
- [x] **PROC-SIG-002**: While the session is non-interactive, when muzzle receives `SIGINT`, the system shall forward it to the agent's process group.
- [x] **PROC-SIG-003**: The supervisor shall ignore `SIGPIPE`.
- [x] **PROC-SIG-004**: In a detached session, the system shall handle `SIGINT`, `SIGTSTP` and `SIGCONT` as in a non-interactive session, attached or not.

## Tracking

- [x] **PROC-TRACK-001**: On Linux, the system shall enumerate session descendants from `/proc/<pid>/task/<tid>/children`, and fall back to scanning the parent pid of every `/proc/*/stat` when that interface is unavailable.
- [x] **PROC-TRACK-002**: On Linux, when the supervisor receives `SIGCHLD`, it shall reap every exited child without blocking, and record the agent's exit status when the agent is reaped.
- [x] **PROC-TRACK-003**: On macOS, the system shall register `EVFILT_PROC` with `NOTE_FORK`, `NOTE_EXEC` and `NOTE_EXIT` for each tracked process. On `NOTE_FORK`, it shall register each new child and then recursively enumerate and register that child's children.
- [x] **PROC-TRACK-004**: On macOS, if registering a process fails with `ESRCH`, then the system shall treat that process as exited.
- [x] **PROC-TRACK-005**: On macOS, the system shall coalesce `NOTE_FORK` events received in one loop iteration into a single enumeration pass.
- [x] **PROC-TRACK-006**: On macOS, the system shall record the TCP listening ports of tracked processes, with pid and process start time, on every `NOTE_FORK` and `NOTE_EXEC` and at least once per second while the session runs.

## Shutdown

- [x] **PROC-STOP-001**: When the agent exits, muzzle receives `SIGTERM`, `SIGHUP` or `SIGQUIT`, the developer's stdin reaches end-of-file in an interactive session, or a client sends `stop` (DASH-STOP-001), the system shall begin session shutdown.
- [x] **PROC-STOP-012**: In a detached session, the system shall keep relaying agent output to an attached connection during shutdown until the agent is reaped.
- [x] **PROC-STOP-002**: When shutdown begins, the system shall:
  - stop the egress proxy from accepting new connections;
  - have the connect supervisor deny new connects;
  - stop forwarding agent output to the developer's terminal.
- [x] **PROC-STOP-003**: During shutdown, the system shall send `SIGTERM` to the agent's process group and to every tracked session descendant, then wait up to the grace period while reaping. The grace period defaults to 2 s and is configurable from 0 to 30 s with the user config's `[session] shutdown_grace`.
- [x] **PROC-STOP-004**: After the grace period, the system shall send `SIGKILL` to every remaining session descendant. On Linux it shall re-enumerate and repeat until none remain, up to 50 rounds, waiting one poll interval (20 ms) after each round so killed processes can finish exiting.
- [x] **PROC-STOP-005**: On Linux, before each shutdown signal, the system shall open a pidfd for the target, verify through it that the process is still a session descendant, and deliver the signal with `pidfd_send_signal`.
- [x] **PROC-STOP-006**: On macOS, immediately before each shutdown signal, the system shall verify that the target's start time matches the tracked value, or that the target is slot-marked.
- [x] **PROC-STOP-007**: On macOS, after the forced phase, the system shall find two kinds of process:
  - slot-marked processes still holding a recorded listening port;
  - slot-marked processes whose parent is launchd and whose start time is after session start.

  It shall send each `SIGTERM`, wait 500 ms, then send `SIGKILL`.
- [x] **PROC-STOP-008**: The system shall never signal a process during shutdown or sweep unless that process was verified at signal time as a session descendant (Linux) or as tracked or slot-marked (macOS).
- [x] **PROC-STOP-009**: The system shall record a `proc.cleanup` audit event listing every process signalled during shutdown and sweep (pid, name, signal, phase) and every escaped process found.
- [x] **PROC-STOP-010**: On Linux, after the forced phase, the system shall close the seccomp notification listener.
- [x] **PROC-STOP-011**: The system shall restore the developer's terminal after the forced phase and before handing off to the CLI for audit sealing.

## Exit Status

- [x] **PROC-EXIT-001**: When the agent of a session that isn't detached exits with code *n*, muzzle shall exit with code *n*.
- [x] **PROC-EXIT-002**: When the agent of a session that isn't detached is killed by signal *s*, muzzle shall restore the terminal, reset *s* to its default disposition and raise *s* against itself. If it is still running afterwards, it shall exit with code `128 + s`.
- [x] **PROC-EXIT-003**: If `exec` of the agent fails with `ENOENT`, then muzzle shall exit with code 127 and report that the command was not found.
- [x] **PROC-EXIT-004**: If `exec` of the agent fails with `EACCES` or `EPERM` and the executable's path is not covered by any read grant, then muzzle shall exit with code 126, report `denied by policy: <path> is not in any read grant`, and record an audit event.
- [x] **PROC-EXIT-006**: In a detached session, the system shall record the agent's outcome, mapped as PROC-EXIT-001 to PROC-EXIT-005, in `session.end`, the `ended` message and the session index, report an exec failure to the waiting calling process (DASH-DET-002), and exit 0 after sealing.
- [x] **PROC-EXIT-005**: If `exec` of the agent fails for any other reason, then muzzle shall exit with code 126 and report the error.

## Performance

- [x] **PROC-PERF-001**: Pty creation, fork, and the handshake round-trip to `exec` together shall take at most 150 µs on the reference Linux benchmark hardware and at most 400 µs on the reference macOS benchmark hardware.
