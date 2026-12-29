# Linux Sandbox

**EARS prefix:** `LNX` · **Crate:** `sandbox-linux` · **HLD:** System Design → Linux containment; Key Design Decisions (Option A, old kernels)

## Context and Design Philosophy

This LLD turns a `ResolvedPolicy` (POL) into kernel-enforced confinement for the agent and all its descendants on Linux. It needs **no root and no daemon**. It uses only features an unprivileged process can apply to itself before `exec`, plus one optional tier: a **user namespace** that gives the session a private `/tmp`, where the system allows unprivileged user namespaces (*Private `/tmp`*). Everything else works without it:

- **Landlock**: filesystem access control.
- **seccomp-bpf**: syscall filtering.
- **seccomp user notification**: lets the supervisor perform `connect`, `bind`, `listen` and (on older kernels) `kill` itself.

The sandbox is applied in the forked child immediately before `exec`, is inherited by every descendant, and cannot be removed.

Guiding principles:

1. **Fail closed.** A missing required kernel feature aborts the session unless `--unsafe-no-kernel-sandbox` is given. If the supervisor's notification listener goes away, trapped syscalls fail. They never pass through.
2. **Same meaning as macOS.** Policy rules mean the same thing on both OSes. Linux-only capabilities, such as rewriting wildcard binds, may enforce *stricter* behavior where macOS can't. Every such case is listed under *Platform differences*.
3. **No time-of-check/time-of-use gaps for security decisions.** The supervisor never inspects something the agent can change afterwards and then lets the kernel re-read it. It reads once and performs the operation itself, on a duplicated handle.
4. **Startup budget.** LNX's share of the < 5 ms startup: **≤ 400 µs** to detect features, build the Landlock ruleset, and install the seccomp filter.

## Kernel Feature Detection

The supervisor probes at session start, without privileges:

| Feature | Probe | Minimum kernel | Required? |
|---|---|---|---|
| Landlock ABI version | `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`. `EOPNOTSUPP` means it is compiled in but not in the active LSM list. | 5.13 (ABI 1) | **Required** |
| seccomp user notification | `seccomp(SECCOMP_GET_NOTIF_SIZES)` | 5.0 | **Required** |
| `pidfd_open`, `pidfd_getfd`, `openat2` | the syscall returns something other than `ENOSYS` | 5.6 | **Required** |
| ptrace-mode access to descendants | Yama `ptrace_scope` ≤ 1, or Yama absent | — | **Required**, because `pidfd_getfd` and `process_vm_readv` need `PTRACE_MODE_ATTACH_REALCREDS` |
| Landlock ABI ≥ 2 (`REFER`) | ABI version | 5.19 | Optional |
| `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` | the filter installs with the flag | 5.19 | Optional |
| Landlock ABI ≥ 3 (`TRUNCATE`) | ABI version | 6.2 | Optional |
| `PIDFD_THREAD` | `pidfd_open(tid, PIDFD_THREAD)` | 6.9 | Optional |
| Landlock ABI ≥ 6 (signal and abstract-socket scoping) | ABI version | 6.12 | Optional |
| Unprivileged user + mount namespace (private `/tmp`) | a forked probe performs the private-`/tmp` steps on a throwaway directory (*Private `/tmp`*); result cached per boot | 3.8; blocked by Ubuntu 23.10+'s AppArmor default | Optional |

If a required feature is missing, the session aborts. The error names the missing feature, the detected kernel version, the requirement (`Linux ≥ 5.13 with Landlock enabled; Yama ptrace_scope ≤ 1`) and the escape hatch.

### What the optional features change

Optional features never change policy meaning. They only change *how* the same meaning is enforced:

| Feature | Absent | Present |
|---|---|---|
| ABI 2 `REFER` | Cross-directory `rename` and `link` fail with `EXDEV`, even inside granted trees. This is a **documented limitation on kernels 5.13–5.18**, reported at startup as a `sandbox.applied` warning plus one stderr line. | Cross-directory `rename` and `link` work. Landlock still guarantees that the destination never gains more access than the source. |
| ABI 3 `TRUNCATE` | seccomp denies path-based `truncate` and `open`-family calls with `O_TRUNC` on a read-only access mode. `openat2` returns `ENOSYS`, because its flags live in memory where BPF can't read them. | Landlock mediates truncation. Path-based `truncate` stays denied for determinism. `openat2` is allowed. |
| ABI 6 scoping | Signal isolation is enforced by trapping `kill`-family syscalls (*Signal isolation*). `F_SETOWN`-family calls are denied. Abstract unix sockets are denied by seccomp (*Sockets*). | Landlock scoping restricts signals, including SIGIO and SIGURG delivered through `F_SETOWN`, to the agent's own Landlock domain, plus abstract-socket scoping. `kill` is not trapped. |
| `WAIT_KILLABLE_RECV` | A notification interrupted by a signal is detected through its restart (*Connect supervision*). | Notifications aren't interrupted by non-fatal signals once received. |

### `--unsafe-no-kernel-sandbox`

Each unavailable layer is skipped, and available layers still apply:

| Layer available | Still enforced under the flag | Lost |
|---|---|---|
| Landlock missing | seccomp rules and connect supervision (if available) | All filesystem confinement, including protected and persistence paths, and muzzle's own config and audit dirs |
| seccomp present, user notification missing | Static seccomp denials (socket types, io_uring, ptrace, namespaces, ioctl) | Connect, bind and listen supervision: **egress is advisory only** (proxy variables set, nothing enforced), and signal isolation below ABI 6 |
| Neither | Nothing at kernel level | Everything. The proxy and broker run with advisory routing only. |

The supervisor reports the exact lost list to the CLI banner and to `session.start` (AUD-EVT-002).

## Filesystem: Landlock

### Ruleset

- **Handled rights:** every filesystem right the detected ABI supports. Anything not granted is denied.
- **Rights per mode** (POL-PATH-006):
  - `read` → `EXECUTE | READ_FILE | READ_DIR`
  - `write` → every handled right
  - `deny` and `deny_write` need no rule, because Landlock denies by default, and POL-MERGE-004/005 guarantee that no granted path contains a denied one.
- **Rule creation:** each granted path is opened `O_PATH|O_CLOEXEC` and added with `LANDLOCK_RULE_PATH_BENEATH`.
- **Paths that don't exist at session start are skipped**, and listed in `sandbox.applied`. MAC skips them too, so a grant on a missing path is **inert for the whole session on both OSes**.
- **Not mediated by Landlock, at any ABI:** `stat`, `readlink`, `O_PATH` opens, `chdir`, `chmod`, `chown`, `utimes`, `setxattr`. POL's integrity checks (POL-LOC-005) cover the effect of these on muzzle's own files.

### Base grants (built-in, applied before policy)

| Path | Mode | Why |
|---|---|---|
| `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/opt` (canonical forms) | read | Executables and shared libraries |
| `/etc` entries: `ld.so.cache`, `ld.so.conf`, `ld.so.conf.d`, `localtime`, `passwd`, `group`, `nsswitch.conf`, `hosts`, `resolv.conf`, `host.conf`, `gai.conf`, `ssl`, `ca-certificates`, `pki`, `alternatives`, `os-release`, `lsb-release`, `debian_version`, `redhat-release`, `system-release`, `alpine-release`, `mime.types`, `gitconfig`, `java`, and every entry named `java-*` (listed at session start) | read | Dynamic linking, user lookup, TLS roots, OS identification (pip's `distro` opens the release files it finds and fails on a denial), git's system config (git aborts when it exists but can't be read), the JDK's own config (Debian's and Fedora's packaged JDKs link `conf/security/java.security` into `/etc/java-<n>-openjdk` or `/etc/java`, and the JVM won't start without it; it holds security and logging settings, no secrets) |
| `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty`, `/dev/ptmx` | write | Standard devices |
| The session's pty slave (`/dev/pts/<N>`), interactive sessions only | write | The agent's terminal. **Not** the whole `/dev/pts`: other entries are the developer's other terminals, including the one muzzle runs on. |
| `/proc` (the whole mount) | read | System and own-process introspection for the agent **and every descendant** (see `/proc` exposure) |
| `/sys/fs/cgroup`, `/sys/devices/system/cpu` | read | CPU-count detection (Go, Rust, Node) |
| `{tmp}` | write | Per-session temp dir. `TMPDIR` points here. |

The host's `/tmp` and `/dev/shm` are **not** granted. Both are shared:
- `/tmp` with other users and host tools;
- `/dev/shm` with every same-uid app's POSIX shared memory, including browsers.

A session gets its own `/tmp` instead where it can (*Private `/tmp`*); `/tmp` can also be added as an ordinary path grant by trusted layers, which turns the private `/tmp` off. `/dev/shm` is granted for writing only when the resolved policy sets `[ipc] posix_shm = true` (POL), which the project layer can't set. **Known consequence:** Python `multiprocessing` primitives that use POSIX semaphores need `/dev/shm`.

### Private `/tmp`

Agents hard-code `/tmp` (`uvicorn … > /tmp/server.log`, `/tmp/test.sh`) and ignore `TMPDIR`; with `/tmp` sealed, a dev server never started because its log couldn't be written. Landlock can't grant `/tmp` minus what's already there (a grant covers everything beneath it), and seccomp can't see paths, so trapping every `open` would be the only per-file mediation, at a cost to every build. Instead the session gets a `/tmp` of its own, through a user and mount namespace set up in the child before Landlock:

1. The supervisor creates the **tmp root** `<{tmp}>.root` (mode 0700) holding one empty directory with `{tmp}`'s name. `{tmp}` is `/tmp/muzzle-<session>`.
2. The child calls `unshare(CLONE_NEWUSER | CLONE_NEWNS)`, writes `deny` to `setgroups` and maps only its own uid and gid, makes every mount private (`MS_REC | MS_PRIVATE`), so nothing propagates back to the host, and opens `{tmp}` with `O_PATH` (inside the new namespace: the kernel binds only from mounts of the caller's own namespace).
3. It bind-mounts the tmp root onto `/tmp`, then `{tmp}` (through its `O_PATH` fd) onto `/tmp/muzzle-<session>`, so `TMPDIR` keeps its path and the supervisor still sees the same directory.
4. Landlock then grants `/tmp` (now the tmp root) for writing; the rest of the order is unchanged (LNX-SC-015).

**What the agent sees:** an empty `/tmp` it can use freely, plus its `{tmp}`; nothing of the host's `/tmp`. That is stricter than macOS, where `/tmp` is shared and only new entries are the agent's. Files it leaves in `/tmp` are deleted with the tmp root when the session ends. `{tmp}` is removed then too, with each directory made owner-writable first: Go marks its module cache read-only, which used to leave the whole `{tmp}` behind. Unix sockets it binds under `/tmp` are still refused: the supervisor resolves socket paths in its own namespace, where `/tmp` is the host's.

**Side effects of the user namespace**, none of them a widening:
- Files owned by other users (root's in `/usr`) show as `nobody` (65534); permission checks still use the real ids.
- After `exec` the agent's uid is not 0 in the namespace, so it holds no capabilities there; seccomp also denies `mount`, `umount2`, `pivot_root`, the new mount API (`fsopen`, `fsconfig`, `fsmount`, `fspick`, `move_mount`, `open_tree`, `mount_setattr`) and `unshare`/`setns`.
- Not set up when muzzle runs as root (uid 0 mapped to itself would keep capabilities in the namespace), or when a policy grant other than `{tmp}` is at, above or beneath `/tmp`: a project under `/tmp` would vanish from the agent's view, and a grant of `/tmp` itself already gives the host's `/tmp`.

**Availability.** Unprivileged user namespaces work by default on Fedora, Debian, Arch and openSUSE. Ubuntu 23.10+ lets only programs with an AppArmor profile carrying `userns` create them. The `.deb` installs `/etc/apparmor.d/muzzle` for `/usr/bin/muzzle`; for other install paths, `muzzle doctor` prints the profile and the two `sudo` commands that install it. Whether it works is decided by a forked probe that runs steps 2–3 on a throwaway directory and exits. The result is cached in the state dir under a key of what it depends on: the boot id, Ubuntu's `apparmor_restrict_unprivileged_userns`, the profile file's modification time (or its absence) and muzzle's own path. Installing the profile changes the key, so it takes effect from the next session. `doctor` probes afresh and leaves the cache alone (it modifies nothing). Where unavailable, `/tmp` stays sealed as before and `doctor` says why; sessions say nothing (no babysitting).

### `/proc` exposure

`/proc/<pid>/environ` of any same-uid process is readable by any other. Yama restricts attach, not read. That includes the developer's shell, which may hold exported tokens.

Landlock grants by directory hierarchy, so "every process's own `/proc/<pid>`" can't be granted on its own: a grant on the agent's `/proc/<pid>` covers the agent but not its children, and every process a session starts is a child of the agent. Denying children their own `/proc/self` broke real tools (verified 2026-12-14): libuv reads `/proc/self/stat` for `process.memoryUsage()`, so Yarn 2+ (and any Node tool that reports memory) fails with `EACCES … uv_resident_set_memory` when the agent runs it. The design is:

- **Grant `/proc` read as a whole**, and rely on Landlock's **ptrace scoping** for other processes' sensitive files. Since the first Landlock ABI (5.13), a process in a Landlock domain fails `ptrace_may_access` against any process outside that domain or its nested domains, in every access mode. The `/proc/<pid>` files that carry secrets are gated on that check: `environ`, `mem`, `maps`, `smaps`, `pagemap`, `auxv`, `stack`, `syscall`, `io`, the `fd/<n>` and `map_files` links, `cwd`, `root` and `exe`. So the developer's shell, the supervisor and any other session stay closed (verified on 6.8 and 5.15: `environ`, `mem` and `maps` of an outside same-uid process fail with `EACCES`).
- **What a sandboxed process can see of processes outside the session:** what `ps` shows any user on a default Linux system: `cmdline`, `comm`, `stat`, `status`, the list of open fd numbers (not their targets), and `cgroup`. A secret passed on another process's command line is visible, as it already is to every user of the machine. The supervisor never puts secrets in its own argv.
- Within the session, processes see each other's `/proc` entries fully. They are all the agent.
- The supervisor also makes itself **non-dumpable** (`PR_SET_DUMPABLE 0`) at startup, before reading any secret: its `/proc/<pid>/{environ,mem,fd}` are then inaccessible even to same-uid processes outside any sandbox. `cmdline` stays readable, so **secrets never go in muzzle's argv**.

## Syscalls: seccomp-bpf

### Architecture check

The first instructions check `seccomp_data.arch`:
- x86_64 hosts accept only `AUDIT_ARCH_X86_64`. `AUDIT_ARCH_I386` (via `int 0x80`) is killed, and x32 syscall numbers (bit `0x40000000`) are denied.
- aarch64 hosts accept only `AUDIT_ARCH_AARCH64`. `AUDIT_ARCH_ARM` (compat) is killed.

### Argument width

Every comparison on an argument the kernel treats as `int` compares **only the low 32 bits**: pids, `ioctl` cmd, `fcntl` cmd, socket domain, type and protocol, `open` flags. The kernel truncates these arguments, so comparing all 64 bits would let the agent slip past a rule by setting high bits (the CVE-2019-10063 class). Each such rule has a test with the high bits set.

### Denied outright (`EPERM` unless noted)

| Syscalls | Why |
|---|---|
| `socket`, except `AF_UNIX` stream and seqpacket, `AF_INET`/`AF_INET6` with type `SOCK_STREAM` and protocol `0`/`IPPROTO_TCP`, and `AF_NETLINK` with `NETLINK_ROUTE`. The type is masked with `0xf` to strip `SOCK_NONBLOCK`/`SOCK_CLOEXEC`. | Closes UDP/DNS, raw, packet and SCTP channels (SCTP can associate from `sendmsg` without `connect`), and unix datagram sends (which bypass `connect`). **Known breakage:** `syslog(3)`, `sd_notify` and journald clients fail or drop silently. Listed in the REL matrix. |
| `sendto`, `sendmsg`, `sendmmsg` with `MSG_FASTOPEN` | TCP Fast Open turns a send into a `connect`. |
| `io_uring_setup`, `io_uring_enter`, `io_uring_register` | io_uring operations bypass seccomp. |
| `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp` | Cross-process memory access. |
| `unshare`, `setns`; `clone` with any `CLONE_NEW*` flag | Namespaces. |
| `clone3` (→ `ENOSYS`) | Its flags are in memory. `ENOSYS` makes libc fall back to `clone`. |
| `pidfd_open`, `pidfd_send_signal`, `pidfd_getfd` (→ `ENOSYS`) | A pidfd would bypass signal isolation. Runtimes fall back to `kill`. |
| `seccomp(SECCOMP_SET_MODE_FILTER)` with `SECCOMP_FILTER_FLAG_NEW_LISTENER` | A stacked user-notification listener could answer `CONTINUE` and pre-empt the supervisor. Ordinary nested filters stay allowed (browsers use them). |
| path-based `truncate` | Mandatory for POL-PROT-003 below kernel 6.2, and kept at every ABI for determinism. |
| `open`, `openat`, `creat` with `O_TRUNC` and access mode `O_RDONLY`; `openat2` (→ `ENOSYS`). Only when Landlock ABI < 3. | Before ABI 3, `open(O_RDONLY\|O_TRUNC)` truncates without Landlock checking write access. |
| `ioctl` with `TIOCSTI`, `TIOCLINUX`, `FIOSETOWN`, `SIOCSPGRP`; `fcntl` with `F_SETOWN`, `F_SETOWN_EX` (the last four only when Landlock ABI < 6) | Keystroke injection; SIGIO or SIGURG delivered to arbitrary pids. |
| `prlimit64`, `setpriority`, `sched_setaffinity`, `sched_setscheduler`, `sched_setparam`, `sched_setattr`, `ioprio_set` when the target pid/who ≠ 0 | Degrading or killing other processes, including the supervisor, through resource limits. Acting on self stays allowed. |
| `keyctl`, `add_key`, `request_key` | Kernel keyring secrets. |
| `bpf`, `perf_event_open`, `userfaultfd`, `open_by_handle_at`, `fanotify_init`, `mount`, `umount2`, `pivot_root`, `chroot`, `swapon`, `swapoff`, `reboot`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module` | Attack surface, or privileged anyway. |

### Trapped (`SECCOMP_RET_USER_NOTIF`)

- Always: `connect`, `bind`, `listen`.
- Only when Landlock ABI < 6: `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`.

### Order of installation

In the forked child, in this order:
1. Reset the signal mask and dispositions (PROC).
2. `PR_SET_NO_NEW_PRIVS`.
3. Landlock `restrict_self`.
4. Install seccomp with `NEW_LISTENER`, plus `WAIT_KILLABLE_RECV` where available.
5. Send the listener fd to the supervisor over the handshake `socketpair` (`SCM_RIGHTS`).
6. Wait for "go".
7. `exec`.

`NO_NEW_PRIVS` means setuid and setgid binaries (`sudo`, `ping`) don't elevate inside the session.

## Notification Supervisor

### Threading

A pool of **8 threads** each block in `SECCOMP_IOCTL_NOTIF_RECV`. The kernel hands each notification to exactly one waiting thread (a FIFO semaphore, so idle threads don't wake as a herd), and that thread handles it to completion: denials, binds, listens and signal decisions without blocking, and an allowed `connect` by performing it. A connect to a loopback or unix peer can block when the listener's backlog is full; it then occupies only its own thread, and the other seven keep answering.

Nothing is handed between threads. An earlier design had one receiver thread queue allowed connects to a worker pool; waking a parked worker cost about 11 µs at p50 and most of the LNX-PERF-002 tail, so it was removed. The trade-off: if all 8 threads are blocked in connects, every other notification (denials included) waits until one finishes, at most 5 s.

For a blocking socket, the connect is bounded by setting `SO_SNDTIMEO` on the duplicate to **5 s** (or the agent's own timeout, if shorter), restored afterwards. If our timeout fires, the attempt is dissolved with an `AF_UNSPEC` connect and the agent receives `-ETIMEDOUT`. A non-blocking socket returns `EINPROGRESS` at once, which is passed through.

Shutdown sets a stop flag and interrupts the threads with a thread-directed real-time signal (installed without `SA_RESTART`, unblocked only on these threads), repeating until all have exited; an in-flight connect is interrupted the same way. The listener is closed after the threads are joined.

### Inspecting a notification (all trapped syscalls)

1. `SECCOMP_IOCTL_NOTIF_RECV` gives the TID and the arguments.
2. Map the TID to its thread-group id: `PIDFD_THREAD` on 6.9+, otherwise the `Tgid:` line of `/proc/<tid>/status`. Then `pidfd_open(tgid)`.
3. Copy the pointer arguments (e.g. `sockaddr`) **once** with `process_vm_readv` into private memory. Copy no more than `addrlen`, capped at `sizeof(sockaddr_storage)`.
4. Check `SECCOMP_IOCTL_NOTIF_ID_VALID`. If it fails, the target died or the request was cancelled. Discard it.
5. If any of steps 2–4 fails, for example because the agent made itself non-dumpable: reply `-EACCES` and record `net.connect` with reason `supervisor_cannot_inspect`.

### Address classification (single canonical classifier)

- IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is unmapped and classified as IPv4.
- **Loopback** means `127.0.0.0/8` or `::1`.
- **Unspecified** (`0.0.0.0`, `::`):
  - as a `connect` destination it is rewritten to `127.0.0.1` / `::1` (the kernel treats it as local), then classified as loopback;
  - as a `bind` address it is rewritten (see *Bind and listen*).
- `sin6_scope_id` is ignored for loopback. A non-loopback address with a scope id is non-loopback.
- The duplicated socket's `SO_DOMAIN` must match the `sockaddr` family. A mismatch (e.g. from a concurrent `dup2` on the fd number) gets `-EINVAL`.

### Connect supervision

**Mechanism.** Duplicate the agent's socket with `pidfd_getfd`. That shares the open file description, so the agent's options and `O_NONBLOCK` apply. Perform `connect` on the duplicate using the private copy of the address, close the duplicate, and return the result to the agent (`0` or `-errno`, e.g. `-EINPROGRESS` for non-blocking sockets).

**A signal interrupts a pending notification** (kernels without `WAIT_KILLABLE_RECV`, e.g. Go's SIGURG preemption): the agent's syscall restarts and arrives as a new notification for the same socket. If the duplicate is already connected to that same peer, the supervisor returns `0` instead of `-EISCONN`.

**Unix-socket paths (no TOCTOU).**
1. Resolve `sun_path` exactly once: `openat2(dirfd, path, O_PATH, RESOLVE_NO_MAGICLINKS)`, where `dirfd` is `/proc/<tgid>/cwd` for relative paths.
2. Decide on the canonical path of the resulting fd (`readlink /proc/self/fd/<n>`).
3. Connect the duplicate to `/proc/self/fd/<n>`.

A symlink swapped after resolution can't redirect the connection.

**Decision rules:**

| Destination | Allowed when |
|---|---|
| Proxy loopback address and port | Always. The supervisor publishes the connecting socket's local port to EGR. |
| Other loopback TCP | The port is in `network.loopback_ports` (POL), or is **session-listened**: `/proc/net/tcp{,6}` shows a listening socket on it whose inode a session `bind` recorded. Checked again after the connect; if a host process took the port in between, the connection is shut down and the caller gets `-ECONNREFUSED`. This lets the agent `curl` the server it just started without listing the port. |
| Non-loopback IP | **Never.** All external traffic goes through the proxy. |
| Unix socket path | The canonical path is in `network.unix_sockets`, or lies under a `write` grant. |
| Abstract unix socket | **Never**: no macOS equivalent, and host services listen there (X11, D-Bus). |
| `AF_UNSPEC` (disconnect) | Always. |

**Degraded audit** (AUD-FAIL-003): every `connect` except `AF_UNSPEC` gets `-EACCES`, with reason `audit_degraded`.

### Bind and listen

| Call | Behavior |
|---|---|
| `bind` to a loopback IP | Performed on the duplicate as given. The port and the socket's inode are recorded as session-bound (audit, PROC, and the session-listened check). |
| `bind` to `0.0.0.0` | **Rewritten** to `127.0.0.1`, same port. |
| `bind` to `::` | **Rewritten** to `::1` when `IPV6_V6ONLY` is set on the socket. Otherwise to `::ffff:127.0.0.1`, so the many clients that hard-code `127.0.0.1` keep working. |
| `bind` to another non-loopback IP | Denied (`-EADDRNOTAVAIL`). |
| `bind` to a unix path | Allowed under a `write` grant. Created by binding the duplicate to `/proc/self/fd/<dirfd>/<name>`, where `dirfd` is the parent resolved once with `openat2(RESOLVE_NO_MAGICLINKS)`. |
| `bind` to an abstract unix name | Denied. |
| `listen` on an IP socket that isn't bound yet | The supervisor first binds the duplicate to the loopback address of its family, port 0. This prevents the kernel's automatic bind to `0.0.0.0`. Then it performs `listen`. |
| `listen` on a bound socket | Performed after checking that the duplicate's `getsockname` is loopback or a unix path. |

Rewriting means a local server is reachable from the developer's own browser and tools but never from the network. Programs that print their listen address will show `127.0.0.1`.

### Signal isolation (Landlock ABI < 6)

For each trapped `kill`-family call, the supervisor resolves the target:
- a pid;
- `0`, meaning the caller's process group;
- `-pgid`.

It allows the signal only if every target process is a **session descendant**, i.e. the agent or one of its descendants, verified through pidfd and the parent chain. Processes the supervisor adopted as subreaper count as session descendants (the supervisor has no other children). It then sends the signal itself with `pidfd_send_signal`.

**Self-directed thread signals** (`tkill`, `tgkill`, `rt_tgsigqueueinfo` aimed at a thread of the caller's own process) are let through unchanged with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`. `pidfd_send_signal` is process-directed, and redirecting these would break `pthread_kill`, `pthread_cancel`, glibc's setxid broadcast and Go's preemption. `CONTINUE` is safe here: the target is the caller itself, alive and blocked in the syscall, so its pid can't be reused, and the target arguments are registers the agent can't change. `-1` and every other target get `-EPERM`. On ABI ≥ 6, Landlock scoping enforces the same rule without trapping. Either way the agent can signal only its own process tree, which matches MAC.

### Failure modes

- **Supervisor crash:** the listener fd closes, and every pending and later trapped syscall fails with `ENOSYS`.
- **Supervisor hang:** a stuck supervisor thread would block trapped syscalls. Threads block only in allowed connects, each bounded by 5 s, so at worst all 8 are busy for 5 s; PROC's shutdown path interrupts them and closes the listener fd.

## Platform Differences (stricter on Linux)

| Behavior | Linux | macOS | Why it differs |
|---|---|---|---|
| Wildcard bind and `listen` | Rewritten to loopback: no LAN exposure | Allowed. Seatbelt's `localhost` filter matches `0.0.0.0`, and inbound LAN connections were accepted in testing (2026-12-10). | Seatbelt can't express this. Documented gap. |
| Reading other processes' environment | Blocked (Landlock ptrace scoping on `/proc/<pid>/environ`) | **Not blockable.** `KERN_PROCARGS2` works from inside Seatbelt. | Documented gap. Mitigations live in CRED and PROC. |
| `/tmp` | Private per session where user namespaces are allowed; sealed otherwise | Shared; new entries only, from a session-start snapshot (MAC-FS-008) | Seatbelt can't remap paths; Landlock can't subtract. |

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|----------|--------|------------------------|-----------|
| Connect, bind and listen enforcement | User notification + `pidfd_getfd` emulation; the supervisor performs the call | Landlock ABI 4 port rules; `FLAG_CONTINUE`; `NOTIF_ADDFD` | Port rules don't see addresses. `CONTINUE` is TOCTOU. `ADDFD` loses the agent's socket state. |
| Wildcard binds | Rewrite to loopback (user decision D3) | Deny; allow | Denying breaks dev servers that default to `0.0.0.0`/`::`. Allowing exposes them on the LAN. |
| Abstract unix sockets | Denied (bind and connect) | Session prefix | No macOS meaning. Host services listen there. Few tools need them. |
| `/proc` | Full tree, read-only, with Landlock's ptrace scoping keeping other processes' `environ`, `mem`, `maps` and fd targets closed (revises D4, 2026-12-14) | Curated system entries plus the agent's own pid dir (D4, 2026-12-10) | D4 assumed the full tree leaks every same-uid process's environment; Landlock's ptrace scoping blocks that (verified on 6.8 and 5.15). The curated set denied every descendant its own `/proc/self`, which broke Yarn 2+ and any Node tool reporting memory. The cost is `ps`-level visibility (`cmdline`, `status`) of other processes. |
| `/dev/pts` and `/dev/shm` | Session slave only; no shm by default | Whole tree | Other terminals (keystroke theft, prompt spoofing); other apps' shared memory. |
| Signal isolation below 6.12 | Trap `kill` family and allow only descendants | Deny only supervisor pids | The agent could otherwise signal any same-uid host process. Trapping restores parity with macOS's same-sandbox rule. |
| Landlock ABI 1 | Supported, `EXDEV` documented (user decision D5) | Raise floor to 5.19 | Keeps stock Ubuntu 22.04. |
| `truncate` / `O_TRUNC` | Denied via seccomp as specified | Rely on Landlock | Landlock can't stop either below ABI 3. |
| A usable `/tmp` | Private `/tmp` via an unprivileged user + mount namespace, where allowed (user decision 2026-12-19) | Trap every `open`-family call and perform `/tmp` operations in the supervisor against a snapshot; keep `/tmp` sealed | Trapping costs every file open of every build a supervisor round trip and is a large new attack surface. A private `/tmp` costs nothing per call and hides the host's `/tmp` entirely. |
| Denies inside `{project}` | Not enforceable. POL-MERGE-006 stays. Git escapes are handled by GATE's project guard (D7). | Per-child grants; trap `openat` | A grant on an inode covers everything beneath it. Trapping `openat` is too costly. |

## Open Questions & Future Decisions

### Resolved
1. ✅ New ptys inside the session (pexpect, node-pty, `script`): by default only `/dev/ptmx` and the session's own slave are granted, so the agent can't open the slave of a pty it creates (the kernel's `TIOCGPTPEER` open also goes through Landlock). The user-layer switch `[terminal] new_ptys = true` (POL) grants `/dev/pts` with every handled right, which also exposes the developer's other terminals to keystroke theft; it is off by default and documented in the README (2026-12-12).
2. ✅ D3 bind rewrite; D4 curated `/proc`; D5 ABI 1 supported; D6 `network.loopback_ports`; D7 project guard moved to GATE; D9 crash behavior documented (PROC). All 2026-12-10.

### Open
(none)

### Deferred
1. Landlock ABI 4 network rules as a second layer on 6.7+.
2. cgroup v2 placement (PROC Deferred 1).

### Empirical checks
Results (2026-12-10, Lima VMs on Apple Silicon (aarch64): Ubuntu 22.04 kernel 5.15.0-203 (Landlock ABI 1) and Ubuntu 24.04 kernel 6.8.0-147 (ABI 4)):
- **`O_RDONLY|O_TRUNC` truncates under ABI < 3: confirmed.** With write access denied (opening for write fails), `open(O_RDONLY|O_TRUNC)` succeeded and truncated the file to 0 bytes on 5.15, and on 6.8 when `TRUNCATE` isn't handled. With ABI 3 `TRUNCATE` handled, the same call fails with `EACCES` and the file is intact. LNX-SC-010 is required as specified.
- **Stacked listener: the kernel already refuses it.** With muzzle's listener installed, a second `SECCOMP_FILTER_FLAG_NEW_LISTENER` filter fails with `EBUSY` on both kernels (the kernel rejects a second listener in the same filter chain); plain nested filters still install. So the `CONTINUE` pre-emption can't happen. LNX-SC-008 is kept as defense in depth: it costs one BPF comparison and makes the refusal deterministic (`EPERM`) and auditable whatever the kernel does.


## References

- HLD: Linux containment; Key Design Decisions
- POL: modes, nesting, protected/persistence, `network.loopback_ports`, `network.unix_sockets`
- AUD: AUD-FAIL-003, AUD-EVT-002/003
- PROC: spawn contract, descendant set (used by signal isolation), shutdown closing the listener
- EGR: proxy local-port publication; per-session proxy token
- Kernel docs: Landlock, `seccomp_unotify(2)`, `pidfd_getfd(2)`, `openat2(2)`
