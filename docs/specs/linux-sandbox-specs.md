# Linux Sandbox — EARS Specs

**LLD:** `docs/llds/linux-sandbox.md` · **Prefix:** `LNX`

Terms used throughout:
- **Sandboxed process**: the agent or any of its descendants on Linux.
- **Supervisor**: the muzzle process outside the sandbox.
- **Session descendant**: the agent or any process whose parent chain leads to the agent.

## Feature Detection

- [x] **LNX-DET-001**: At session start on Linux, the system shall detect the effective Landlock ABI version, seccomp user-notification support, the availability of `pidfd_open`, `pidfd_getfd` and `openat2`, and the Yama `ptrace_scope` value.
- [x] **LNX-DET-002**: If Landlock is unavailable (including compiled-in but not active), seccomp user notification is unavailable, any of `pidfd_open`/`pidfd_getfd`/`openat2` is unavailable, or Yama `ptrace_scope` is greater than 1, and `--unsafe-no-kernel-sandbox` is not set, then the system shall abort session start. The error shall name each missing feature, the detected kernel version, the requirement (`Linux ≥ 5.13 with Landlock enabled; Yama ptrace_scope ≤ 1`), and the `--unsafe-no-kernel-sandbox` flag.
- [x] **LNX-DET-003**: While running with Landlock ABI 1, the system shall emit a `sandbox.applied` warning and one stderr line stating that renaming or hard-linking files across directories fails with `EXDEV` on this kernel.

## Unsafe Mode

- [x] **LNX-UNSAFE-001**: Where `--unsafe-no-kernel-sandbox` is set, the system shall apply every available kernel layer and skip only the unavailable ones.
- [x] **LNX-UNSAFE-002**: Where `--unsafe-no-kernel-sandbox` is set and one or more layers were skipped, the system shall report each lost protection to the CLI banner and to `session.start`. If seccomp user notification is unavailable, the report shall state that egress is advisory only.

## Filesystem (Landlock)

- [x] **LNX-FS-001**: The system shall create a Landlock ruleset that handles every filesystem access right supported by the detected ABI.
- [x] **LNX-FS-002**: The system shall grant `EXECUTE`, `READ_FILE` and `READ_DIR` for each `read` path, and every handled right for each `write` path, using path-beneath rules on handles opened with `O_PATH`.
- [x] **LNX-FS-003**: The system shall skip any grant whose path does not exist at session start, and list it in `sandbox.applied` (POL-PATH-007).
- [x] **LNX-FS-004**: The system shall apply the built-in Linux base grants:
  - **read:** `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/opt`; the `/etc` entries `ld.so.cache`, `ld.so.conf`, `ld.so.conf.d`, `localtime`, `passwd`, `group`, `nsswitch.conf`, `hosts`, `resolv.conf`, `host.conf`, `gai.conf`, `ssl`, `ca-certificates`, `pki`, `alternatives`, `os-release`, `lsb-release`, `debian_version`, `redhat-release`, `system-release`, `alpine-release`, `mime.types`, `gitconfig`, `java`, and each entry whose name starts with `java-` when the session starts; `/sys/fs/cgroup`, `/sys/devices/system/cpu`;
  - **write:** `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty`, `/dev/ptmx`, and `{tmp}`.
- [x] **LNX-FS-005**: While the session is interactive, the system shall grant write access to the session's own pty slave device and to no other entry under `/dev/pts`.
- [x] **LNX-FS-006**: The system shall grant read access to `/proc` as a tree, so that the agent and every descendant can read its own `/proc/self`.
- [x] **LNX-FS-007**: The base layer shall not grant the host's `/tmp` or `/dev/shm`, nor write access to `/proc`.

## Private /tmp

- [x] **LNX-TMP-001**: At session start, unless muzzle runs as uid 0 or a policy grant other than `{tmp}` is at, above or beneath `/tmp` (a project in `/tmp` would vanish), the system shall decide whether a private `/tmp` is available from a cache in the state dir holding the result under a key of the boot id, `kernel.apparmor_restrict_unprivileged_userns`, the modification time of `/etc/apparmor.d/muzzle` (or its absence) and muzzle's executable path, and otherwise by forking a probe that performs LNX-TMP-002 steps on a throwaway directory, then cache the result.
- [x] **LNX-TMP-002**: Where a private `/tmp` is available, the supervisor shall create `<{tmp}>.root` (mode 0700) containing an empty directory named like `{tmp}`, and the pre-exec child shall, before `PR_SET_NO_NEW_PRIVS`: `unshare(CLONE_NEWUSER | CLONE_NEWNS)`, write `deny` to `/proc/self/setgroups` and map only its own uid and gid, make all mounts private recursively, open `{tmp}` with `O_PATH`, bind-mount `<{tmp}>.root` onto `/tmp`, and bind-mount `{tmp}` onto its own path beneath it; Landlock shall then grant `/tmp` write access. If any step fails, the child shall fail the spawn with a report.
- [x] **LNX-TMP-003**: When a session with a private `/tmp` ends, the system shall remove `<{tmp}>.root` with `{tmp}`.
- [x] **LNX-TMP-005**: When a session ends, the system shall remove `{tmp}` completely, adding owner write and search permission to each directory it descends into before removing its entries, without following symlinks.
- [x] **LNX-TMP-004**: The `.deb` package shall install `/etc/apparmor.d/muzzle`, a profile for `/usr/bin/muzzle` that allows `userns`, and load it on install when `apparmor_parser` is present.
- [x] **LNX-FS-011**: A sandboxed process shall be unable to read `/proc/<pid>/environ`, `/proc/<pid>/mem` or `/proc/<pid>/maps` of a same-uid process outside the session.
- [x] **LNX-FS-008**: The system shall set `TMPDIR` in the agent's environment to `{tmp}`.
- [x] **LNX-FS-010**: Where the resolved policy sets `[terminal] new_ptys = true`, the system shall grant `/dev/pts` with every handled right.
- [x] **LNX-FS-009**: Where the resolved policy sets `[ipc] posix_shm = true`, the system shall grant `/dev/shm` with every handled right.

## Supervisor Self-Protection

- [x] **LNX-SELF-001**: At startup, before reading any credential value, the supervisor shall make itself non-dumpable (`PR_SET_DUMPABLE 0`).
- [x] **LNX-SELF-002**: The supervisor shall never place a credential value in its own argv.

## seccomp Filter

- [x] **LNX-SC-001**: On x86_64 hosts, the seccomp filter shall kill any syscall whose architecture is not `AUDIT_ARCH_X86_64`, and deny any syscall number with bit `0x40000000` (x32) set. On aarch64 hosts, it shall kill any syscall whose architecture is not `AUDIT_ARCH_AARCH64`.
- [x] **LNX-SC-002**: For every rule that compares an argument the kernel treats as a 32-bit integer (pid, ioctl cmd, fcntl cmd, socket domain, type and protocol, open flags), the seccomp filter shall compare only the low 32 bits.
- [x] **LNX-SC-003**: The seccomp filter shall deny `socket` unless the call is one of:
  - (domain `AF_UNIX`, type `SOCK_STREAM` or `SOCK_SEQPACKET`);
  - (domain `AF_INET` or `AF_INET6`, type `SOCK_STREAM`, protocol `0` or `IPPROTO_TCP`);
  - (domain `AF_NETLINK`, protocol `NETLINK_ROUTE`).

  The type shall be evaluated after masking off `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
- [x] **LNX-SC-004**: The seccomp filter shall deny `sendto`, `sendmsg` and `sendmmsg` calls whose flags include `MSG_FASTOPEN`.
- [x] **LNX-SC-005**: The seccomp filter shall deny `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp`, `unshare`, `setns`, `keyctl`, `add_key`, `request_key`, `bpf`, `perf_event_open`, `userfaultfd`, `open_by_handle_at`, `fanotify_init`, `mount`, `umount2`, `pivot_root`, `chroot`, `swapon`, `swapoff`, `reboot`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module` and `delete_module`.
- [x] **LNX-SC-006**: The seccomp filter shall deny `clone` calls whose flags include any `CLONE_NEW*` flag.
- [x] **LNX-SC-007**: The seccomp filter shall return `ENOSYS` for `clone3`, `pidfd_open`, `pidfd_send_signal` and `pidfd_getfd`.
- [x] **LNX-SC-008**: The seccomp filter shall deny `seccomp(SECCOMP_SET_MODE_FILTER)` calls whose flags include `SECCOMP_FILTER_FLAG_NEW_LISTENER`, and shall allow other nested filter installations.
- [x] **LNX-SC-009**: The seccomp filter shall deny path-based `truncate` at every Landlock ABI version.
- [x] **LNX-SC-010**: While the Landlock ABI is below 3, the seccomp filter shall deny `open`, `openat` and `creat` calls whose flags combine `O_TRUNC` with access mode `O_RDONLY`, and shall return `ENOSYS` for `openat2`.
- [x] **LNX-SC-011**: The seccomp filter shall deny `ioctl` with command `TIOCSTI` or `TIOCLINUX`.
- [x] **LNX-SC-012**: While the Landlock ABI is below 6, the seccomp filter shall deny `ioctl` with command `FIOSETOWN` or `SIOCSPGRP`, and `fcntl` with command `F_SETOWN` or `F_SETOWN_EX`.
- [x] **LNX-SC-017**: The seccomp filter shall deny `fsopen`, `fsconfig`, `fsmount`, `fspick`, `move_mount`, `open_tree` and `mount_setattr`.
- [x] **LNX-SC-013**: The seccomp filter shall deny `prlimit64`, `setpriority`, `sched_setaffinity`, `sched_setscheduler`, `sched_setparam`, `sched_setattr` and `ioprio_set` calls whose target pid or `who` argument is not 0.
- [x] **LNX-SC-014**: The seccomp filter shall trap `connect`, `bind` and `listen` to the supervisor. While the Landlock ABI is below 6, it shall also trap `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo` and `rt_tgsigqueueinfo`.
- [x] **LNX-SC-015**: In the pre-exec child, the system shall apply, in order: `PR_SET_NO_NEW_PRIVS`, Landlock `restrict_self`, and the seccomp filter with `SECCOMP_FILTER_FLAG_NEW_LISTENER`, plus `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` where supported. It shall then pass the listener fd to the supervisor and `exec` only after the supervisor confirms that notification handling has started.
- [x] **LNX-SC-016**: Where Landlock ABI 6 or later is available, the system shall enable Landlock signal scoping and abstract-unix-socket scoping.

## Notification Handling

- [x] **LNX-NOTIF-001**: For each trapped syscall, the supervisor shall:
  1. map the notifying thread id to its thread-group id;
  2. obtain a pidfd for that process;
  3. copy each pointer argument once into private memory, capped at `sizeof(sockaddr_storage)` for addresses;
  4. confirm the notification is still valid with `SECCOMP_IOCTL_NOTIF_ID_VALID`.

  Only then shall it act.
- [x] **LNX-NOTIF-002**: If the supervisor cannot map, open, read or duplicate for a notification, then it shall reply `-EACCES` and record `net.connect` with reason `supervisor_cannot_inspect`.
- [x] **LNX-NOTIF-003**: The supervisor shall make every decision from its private copy of the arguments, and perform the allowed operation itself on a duplicate of the agent's socket obtained with `pidfd_getfd`. It shall never let the kernel re-read agent memory for an allowed call.
- [x] **LNX-NOTIF-004**: The supervisor shall receive notifications on a pool of 8 threads, each blocked in `SECCOMP_IOCTL_NOTIF_RECV`; the thread that receives a notification shall handle it to completion, performing an allowed `connect` itself, and shall never hand it to another thread.
- [x] **LNX-NOTIF-005**: If an allowed `connect` performed by the supervisor has not completed within 5 s, then the supervisor shall interrupt it and reply `-ETIMEDOUT`.
- [x] **LNX-NOTIF-006**: When a `connect` notification arrives for a socket whose duplicate is already connected to the same peer as the requested address, the supervisor shall reply `0`.
- [x] **LNX-NOTIF-007**: If the duplicated socket's address family differs from the family of the copied address, then the supervisor shall reply `-EINVAL`.

## Address Classification

- [x] **LNX-ADDR-001**: The supervisor shall classify an IPv4-mapped IPv6 address as the IPv4 address it maps.
- [x] **LNX-ADDR-002**: The supervisor shall classify `127.0.0.0/8` and `::1` as loopback, and every other IP address except the unspecified addresses as non-loopback.
- [x] **LNX-ADDR-003**: When a `connect` destination is the unspecified address (`0.0.0.0` or `::`), the supervisor shall connect to `127.0.0.1` or `::1` respectively, and apply the loopback rules.

## Connect

- [x] **LNX-NET-001**: When a sandboxed process connects to the proxy's loopback address and port, the supervisor shall perform the connect and publish the connecting socket's local port to the egress proxy.
- [x] **LNX-NET-002**: When a sandboxed process connects to a loopback TCP port other than the proxy's, the supervisor shall perform the connect only if the port is listed in `network.loopback_ports` or is session-listened (LNX-NET-009). Otherwise it shall reply `-EACCES`.
- [x] **LNX-NET-003**: When a sandboxed process connects to a non-loopback IP address, the supervisor shall reply `-EACCES`.
- [x] **LNX-NET-004**: When a sandboxed process connects to a pathname unix socket, the supervisor shall:
  1. resolve the path exactly once with `openat2(O_PATH, RESOLVE_NO_MAGICLINKS)`, relative to the process's cwd for relative paths;
  2. decide on the resolved canonical path;
  3. if allowed, connect the duplicate through `/proc/self/fd/<n>`.

  The connect is allowed only if the canonical path is listed in `network.unix_sockets` or lies under a `write` grant.
- [x] **LNX-NET-005**: When a sandboxed process connects to or binds an abstract unix socket name, the supervisor shall reply `-EACCES`.
- [x] **LNX-NET-006**: When a sandboxed process calls `connect` with `AF_UNSPEC`, the supervisor shall perform it.
- [x] **LNX-NET-007**: While the session is degraded (AUD-FAIL-003), the supervisor shall reply `-EACCES` to every `connect` except `AF_UNSPEC`, recording reason `audit_degraded`.
- [x] **LNX-NET-008**: The supervisor shall record a `net.connect` audit event for every `connect` decision except `AF_UNSPEC`, including the destination, the decision, and the matched rule's provenance.
- [x] **LNX-NET-009**: The supervisor shall treat a loopback port as session-listened only while `/proc/net/tcp` or `/proc/net/tcp6` shows a listening socket on that port whose inode is that of a socket a sandboxed process bound (LNX-BIND-001). If a connect allowed only by this check completes and the check then fails, the supervisor shall shut the connection down and reply `-ECONNREFUSED`.

## Bind and Listen

- [x] **LNX-BIND-001**: When a sandboxed process binds a loopback IP address, the supervisor shall perform the bind as requested and record the port and the socket's inode as session-bound.
- [x] **LNX-BIND-002**: When a sandboxed process binds `0.0.0.0`, the supervisor shall bind `127.0.0.1` with the same port.
- [x] **LNX-BIND-003**: When a sandboxed process binds `::`, the supervisor shall bind `::1` with the same port if `IPV6_V6ONLY` is set on the socket, and `::ffff:127.0.0.1` with the same port otherwise.
- [x] **LNX-BIND-004**: When a sandboxed process binds a non-loopback IP address other than the unspecified address, the supervisor shall reply `-EADDRNOTAVAIL`.
- [x] **LNX-BIND-005**: When a sandboxed process binds a pathname unix socket, the supervisor shall:
  1. resolve the parent directory exactly once with `openat2(RESOLVE_NO_MAGICLINKS)`;
  2. allow the bind only under a `write` grant;
  3. bind through `/proc/self/fd/<dirfd>/<name>`.
- [x] **LNX-BIND-006**: When a sandboxed process calls `listen` on an IP socket that is not yet bound, the supervisor shall first bind the duplicate to the loopback address of the socket's family with port 0, then perform `listen`.
- [x] **LNX-BIND-007**: When a sandboxed process calls `listen` on a bound socket, the supervisor shall perform `listen` only if the socket's local address is loopback or a unix path.

## Signal Isolation

- [x] **LNX-SIG-001**: While the Landlock ABI is below 6, when a sandboxed process sends a signal through a trapped `kill`-family syscall, the supervisor shall:
  1. resolve the target to a pid, the caller's process group (`0`) or a process group (`-pgid`);
  2. verify that every target process is a session descendant;
  3. deliver the signal itself with `pidfd_send_signal`, except that a `tkill`, `tgkill` or `rt_tgsigqueueinfo` aimed at a thread of the caller's own process shall be let through unchanged (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`), so it reaches that thread.

  It shall reply `-EPERM` for target `-1` and for any target that includes a process that is not a session descendant.
- [x] **LNX-SIG-002**: No sandboxed process shall be able to deliver a signal to the supervisor, or to any process that is not a session descendant, by any mechanism the filter or Landlock scoping can mediate.

## Failure Behavior

- [x] **LNX-FAIL-001**: If the supervisor's notification listener is closed, then every pending and subsequent trapped syscall from sandboxed processes shall fail (kernel `ENOSYS`), and no trapped call shall succeed without supervisor action.
- [x] **LNX-FAIL-002**: Apart from receiving notifications, a supervisor thread shall block only while performing an allowed `connect` (bounded by LNX-NOTIF-005); denials, binds, listens and signal decisions shall not block.

## Performance

- [x] **LNX-PERF-001**: Feature detection, Landlock ruleset construction and seccomp filter installation together shall complete in at most 400 µs on the reference Linux benchmark hardware.
- [ ] **LNX-PERF-002**: A supervised loopback `connect` (notification through reply) shall add at most 50 µs at p99 on the reference Linux benchmark hardware.
