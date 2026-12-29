# macOS Sandbox

**EARS prefix:** `MAC` · **Crate:** `sandbox-macos` · **HLD:** System Design → macOS containment; Key Design Decisions (Option A, macOS trust)

## Context and Design Philosophy

This LLD turns a `ResolvedPolicy` (POL) into a **Seatbelt** (SBPL) profile and applies it to the agent before `exec`. It needs no root, no entitlements, no System Extension and no Endpoint Security. The profile is inherited by every descendant and cannot be removed.

Guiding principles:

1. **Deny by default.** `(deny default)`, then only what the base and the policy require.
2. **Same meaning as Linux.** Seatbelt's extra expressiveness is used only to enforce POL semantics and to close macOS-only escape channels: LaunchServices, Apple Events, the pasteboard, the Keychain and preferences. Where Seatbelt *can't* match Linux, the gap is documented under *Platform Differences*.
3. **Fail closed.** If generating, compiling or applying the profile fails, the session aborts.
4. **Startup budget.** MAC's share is **≤ 500 µs on a warm cache**. Applying cached bytecode measured 14–23 µs, so the time is dominated by profile generation and the cache lookup. A cold cache costs about 5 ms, once per (policy, slot, OS build) combination.

## Supported Platforms

macOS 13 and later, on Apple Silicon and Intel. Older releases abort at startup. *Pending check:* whether Homebrew's current support tiers still include 13. If not, raise the floor to the oldest release Homebrew supports.

## Measured Behavior (spike, macOS 15.6 arm64, 2026-12-10)

| Behavior | Result |
|---|---|
| `sandbox_init` with SBPL text | **5.1–11.6 ms** per call. Compiling the profile dominates. |
| `sandbox_compile_string`, then `sandbox_apply` | Compile about 3.7–5.6 ms, even for a 3-rule profile. **Applying cached bytecode: 14–23 µs.** |
| A second `sandbox_apply` on top of the first (layering) | Fails (`-1`). Profiles cannot be layered. |
| `KERN_PROCARGS2` on another same-uid process from inside the sandbox | **Succeeds** and returns its environment, even with explicit `sysctl-read` and `process-info* (target others)` denies. |
| `(local ip "localhost:*")` bind and inbound rules | Also match `0.0.0.0`. A connection from the host's LAN address was accepted. Filtering inbound by remote address instead blocks `listen` entirely. |
| `(remote tcp "localhost:P")` | Covers `127.0.0.1` and `::1`. Unlisted ports, external IPs and UDP are denied. |
| Hard link of a protected file into a writable dir | Denied. |
| `/usr/bin/mktemp` with no template, or with `-t` (2026-12-28) | Creates in `confstr(_CS_DARWIN_USER_TEMP_DIR)` (`/private/var/folders/…/T`) **even with `TMPDIR` set**, outside any sandbox too; only `-p <dir>` or an explicit template path uses another dir. Foundation's `NSTemporaryDirectory()` also ignores `TMPDIR`. GNU `mktemp` (Homebrew coreutils) honors it. |
| Redirecting the per-user temp dir for a child (2026-12-28) | Not possible. libSystem's `_set_user_dir_suffix` changes `confstr` for the calling process only and is lost at `exec`; there is no environment override, and SIP strips `DYLD_INSERT_LIBRARIES` from `/usr/bin` binaries. |
| `getifaddrs(3)` (2026-12-28) | Reads `sysctl` `net.routetable.0.<af>.3.<ifindex>` (`NET_RT_IFLIST`); Go's `Interface.MulticastAddrs` reads `net.routetable.0.0.6.<ifindex>` (`NET_RT_IFLIST2`). Allowing exactly those names fixes `getifaddrs`, Python `socket.if_nameindex`, Go `net.Interfaces`/`InterfaceAddrs`/`MulticastAddrs`, `ifconfig` and Gradle, while `netstat -rn` (`NET_RT_DUMP`) stays denied. |
| `setpriority`/`nice` (2026-12-28) | Seatbelt operation `system-sched`. `(allow system-sched (target self))` lets `nice` and zsh's background-job `nice(5)` work; `renice` of any other process, even a child, stays `EPERM`. |
| `caffeinate` (2026-12-28) | Needs `mach-lookup` `com.apple.PowerManagement.control`. Denied: `caffeinate <cmd>` still runs the command and passes its exit status; `caffeinate -t`/`-w`/bare print `Failed to create PreventUserIdleSystemSleep assertion` and exit 1. |
| `launchctl submit` | No job created and no side effect. |
| `defaults write` to another domain | Denied. |
| Signalling a process in a separately applied, identical profile | Denied: separate sessions are separate sandboxes. |
| `getaddrinfo("localhost")` / an external name | Resolves / fails, as intended. |
| xcrun shims (`/usr/bin/python3`, `git`, `cc`) | Fail until the Command Line Tools paths are granted. |

## Session Slots and the Compiled-Profile Cache

Compiling costs about 5 ms and profiles can't be layered. The budget can only be met if the **whole profile is identical across sessions**, so it can be compiled once and cached. Every value that would otherwise change per session is therefore tied to a **slot**:

- **16 slots per user.** Slot `k` has:
  - a lock file `<state dir>/slots/<k>.lock`, held with `flock` for the session's lifetime;
  - a **stable proxy port**, chosen randomly in 49152–65535 when the slot is first used and persisted in `<state dir>/slots/ports.toml`;
  - a **stable temp dir** `<state dir>/slots/<k>/tmp`, emptied without following symlinks at session start (whatever a crashed session left) and again when the session ends, while the slot is still held. Emptying makes each directory owner-writable before clearing it: Go marks its module cache read-only, and before this a session that ran `go mod download` left a temp dir no later session could empty, so every session start on that slot aborted with `cannot claim a session slot: Permission denied` (found 2026-12-21). A slot whose temp dir still can't be emptied is skipped. Emptying at the end keeps what the agent left there out of the next session's pre-spawn setup: start-up then reads an already-empty dir;
  - a **slot marker file** `<state>/slots/<k>/marker-<install-nonce>`, created when the slot is claimed. Its read rule lets `sandbox_check` identify processes in this slot's sandbox (PROC). It must exist: `sandbox_check` reports every path that doesn't exist as denied, whatever the profile says. A sibling `<state>/slots/control` file, which no profile grants, guards against sandboxes that allow reading everything.
- **Claiming a slot.** A session takes the lowest-numbered slot whose lock it can acquire **and** whose proxy port it can bind. If no slot qualifies, the session falls back to an ephemeral port, a per-session temp dir and an uncached compile (about 5 ms). It records a warning in `sandbox.applied` and prints nothing: past 16 sessions every start would print it, and costing 5 ms needs no action from the developer (user decision 2026-12-22).
- **The cache.** `<state dir>/sbcache/<profile_sha256>-<k>-<os_build>.sb.bin` holds the bytecode, alongside a SHA-256 of it. The key is the hash of the generated profile text, not the policy hash: the text also depends on muzzle's own generator and on host facts (Homebrew prefix, Xcode, the user temp dir), so a policy-keyed entry would keep applying an old profile after a muzzle upgrade or a host change. Hashing the text costs a few microseconds; it is generated every session anyway. Entries are about 5 KB and are not pruned. The state dir is a protected path (POL-PROT-002) and is integrity-checked (POL-LOC-005).
  - If the hash doesn't match, or the cached bytecode fails to apply, muzzle recompiles and replaces the entry.
  - The key includes the OS build because the bytecode format is private and may change between releases.
- **Pty device.** The session's pty slave path varies per session and can't be in a cached profile. The profile instead grants `/dev/tty` (the controlling-terminal alias) and `file-ioctl` on tty devices. File descriptors 0–2 are already open on the slave before the profile is applied. Seatbelt checks access when a file is opened, not on each read and write, so they keep working.
- **Compile before fork.** Compiling happens in the supervisor, before `fork`. The child only calls `sandbox_apply` with ready bytecode, which is a single kernel call with no allocation. This keeps the post-fork child async-signal-safe (PROC).
- **Private API fallback.** `sandbox_compile_string` and `sandbox_apply` are private, though they have been stable for years and Chromium uses them. They are resolved with `dlsym` at startup. If either is missing, MAC falls back to the public `sandbox_init` in the child: correct, but about 5 ms, and not async-signal-safe. A warning is printed and recorded in `sandbox.applied`.

The slot's proxy port is stable, so **EGR must authenticate every proxy client with a per-session token** (D1). A process left over from a crashed or earlier session in the same slot can reach the port but cannot use the proxy.

## Profile Contents

All paths are POL canonical forms, for example `/private/tmp`, not `/tmp`. Every string is emitted as an escaped SBPL literal.

### Base operations (built-in)

| Operation | Rule | Why |
|---|---|---|
| `process-fork` | allow | |
| `process-exec`, `process-exec-interpreter` | allow on `read`/`write` grants and base read paths | Shebang scripts need `-interpreter`. |
| `process-exec` of setuid/setgid binaries | deny: explicit literals for `/usr/bin/sudo`, `/usr/bin/su`, `/usr/bin/login`, `/usr/bin/newgrp`, `/usr/bin/at*`, `/usr/bin/crontab`, plus `(with-setuid)`-style filtering if the OS supports it | macOS has no `NO_NEW_PRIVS`. Parity with Linux, where setuid doesn't elevate. |
| `signal` | allow `(target same-sandbox)` | Own tree only. Verified to exclude other sessions. |
| `process-info*` | allow `(target self)` and `(target same-sandbox)` | `ps`, `top` and `pgrep` can't see outside processes, which is intended. This does **not** stop `KERN_PROCARGS2` (see Platform Differences). |
| `file-read-metadata` | allow everywhere | Parity with Linux, where `stat` and `readlink` aren't mediated. |
| `file-ioctl` | allow on `/dev/tty`, `/dev/ttys*`, `/dev/ptmx`, `/dev/null` | `tcsetattr`, `TIOCGWINSZ` on already-open fds. By default opening other terminals is still denied, because `ttys*` gets no `file-read-data` or `file-write-data`. |
| `pseudo-tty` | deny, unless the user layer sets `[terminal] new_ptys = true`: then allow `pseudo-tty` and `file-read*`/`file-write*` on `/dev/ptmx` and `/dev/ttys[0-9]+` | New ptys inside the session (pexpect, node-pty, `script`) need to open the slave the agent created. A cached profile can't name it, so the switch grants every `ttys*`, which lets the agent open the developer's other terminals too: keystroke theft and output spoofing. Hence off by default and user-layer only (POL). |
| `file-read-data` on the `/dev` directory itself | allow (`literal`, not `subpath`) | macOS `ttyname` lists `/dev` to map the terminal's `st_rdev` to a name; without it, `ttyname` fails with `EPERM` (Python `os.ttyname`, Node, interactive CLIs). The listing shows only device names, which `file-read-metadata` already exposes; opening the entries stays governed by the rules above. |
| `system-socket` | allow | Required before any `socket()` call. |
| `sysctl-read` | allow listed names only: `hw.ncpu`, `hw.activecpu`, `hw.physicalcpu`, `hw.logicalcpu`, `hw.memsize`, `hw.pagesize`, `hw.cachelinesize`, the `hw.optional.*` prefix, `hw.perflevel*` prefix, `machdep.cpu.*` prefix, `kern.osversion`, `kern.osrelease`, `kern.ostype`, `kern.osproductversion`, `kern.version`, `hw.machine` (both read by `uname(3)`, so by `uname` and Node's `os` module), `kern.argmax`, `kern.hostname`, `kern.boottime`, `kern.maxfilesperproc`, `sysctl.proc_translated`, `vm.footprint_suppressed_changed`, and three names libSystem reads at every process start: `hw.pagesize_compat` (without it the page size reads as 0 and the Rust runtime aborts), `kern.osvariant_status`, `machdep.ptrauth_enabled` (final list validated by REL). Also the interface-list names only: `sysctl-name-regex` `^net\.routetable\.0\.[0-9]+\.(3|6)\.[0-9]+$` (`NET_RT_IFLIST`, `NET_RT_IFLIST2`), never the rest of `net.routetable.*` (routes `NET_RT_DUMP`/`DUMP2`, `NET_RT_FLAGS`, which also lists the ARP/neighbor cache) | CPU and OS detection (Rust, Go, Node). The interface list is what `getifaddrs(3)` reads: without it Gradle can't start (`Could not determine a usable wildcard IP for this machine`), and Python `if_nameindex`, Node `os.networkInterfaces()` and Go `net.Interfaces()` fail. It is read-only and opens no network path. |
| `system-sched` | allow `(target self)` only | `nice`, `nice(3)` and zsh's `nice(5)` on every background job (`BG_NICE`), which printed `nice(5) failed: operation not permitted` each time. Non-root can only lower its own priority. Parity with Linux, where `setpriority` with `who = 0` is allowed and any other target is denied (LNX). |
| `user-preference-read` | allow | Library defaults. |
| `user-preference-write` | **deny** (explicit) | Verified: blocks persistence through foreign preference domains. |
| `ipc-posix-sem*` | allow | Python `multiprocessing` locks. |
| `ipc-posix-shm*` | deny by default; allowed when the resolved policy sets `[ipc] posix_shm = true` | Parity with Linux `/dev/shm`. The project layer can't set it (POL). |
| `mach-lookup` | allowlist (below) | |

### Filesystem

- **Grants by POL mode:**
  - `read` → `file-read*` and `process-exec*`
  - `write` → `file-read*`, `file-write*` and `process-exec*`
- **Paths missing at session start are skipped**, matching LNX. A grant on a path that doesn't exist yet is inert for the whole session on both OSes. Without this rule, Seatbelt would honor it once the path appeared, and Linux would not.
- **Base read grants:**
  - the root directory itself (`(literal "/")`, not the tree): dyld opens it while starting every process
  - `/usr`, `/bin`, `/sbin`, `/System`, `/Library/Apple`, `/Library/Frameworks` (python.org Python, R, Mono: installed bundles, no secrets; exec is checked on the resolved target, so the `/usr/local/bin` symlinks need it)
  - `/Library/Ruby` (read and exec): the system Ruby's gem and site dirs (`Gems/<ver>/{specifications,gems,extensions,…}`, `Site`). RubyGems globs `/Library/Ruby/Gems/2.6.0/specifications/default` at load, so without it `/usr/bin/gem`, `bundle` and any `ruby` that loads RubyGems abort with `Errno::EPERM`. It holds root-installed gem code and specs, no credentials (gem credentials live in `~/.gem/credentials`, which stays sealed). Exec covers native extensions' `.bundle` files.
  - `/private/etc` entries (`hosts`, `passwd`, `group`, `localtime`, `ssl`, `resolv.conf`, `services`, `protocols`, `apache2/mime.types`; Python's `mimetypes` stats that file, then fails if it can't open it)
  - `/private/var/db/timezone`, the dyld shared-cache paths
  - `/opt/homebrew` (`/usr/local` on Intel)
  - **Command Line Tools and Xcode:** `/Library/Developer/CommandLineTools`, `/private/var/db/xcode_select_link`, and the Xcode bundles: `/Applications/Xcode.app` if present, plus the bundle of the **selected** developer dir. Without these, the `/usr/bin/git`, `cc`, `clang` and `python3` shims fail.
    - Xcode is often installed under another name: CI images use `Xcode_16.4.app`, betas are `Xcode-beta.app`, the Xcodes app installs `Xcode-16.2.0.app`. With such a bundle selected, `xcrun` can't load `libxcrun.dylib` unless that bundle is granted, so every compile fails.
    - The selected developer dir is the inherited `DEVELOPER_DIR` (from the CLI's environment snapshot) and the target of `/private/var/db/xcode_select_link`, which `xcode-select -s` sets. Each is resolved to its canonical path, and the grant is the nearest ancestor named `*.app` that contains `Contents/Developer`. A path with no such ancestor (the Command Line Tools, or anything else) adds nothing, so `DEVELOPER_DIR` can't widen the profile beyond an Xcode bundle.
- **Base write grants:** `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, `/dev/tty`, and the slot temp dir (`TMPDIR`). `TMPDIR` (and `-Djava.io.tmpdir` in `JAVA_TOOL_OPTIONS`) point toolchains at the slot temp dir. The per-user Darwin temp dir can't be redirected for a child (see Measured Behavior), so readers that ignore `TMPDIR` get the snapshot rule below.
- **Explicit trailing denies** for protected paths (`file-read*`, `file-write*`) and persistence paths (`file-write*`, `file-link`). These are redundant with POL's nesting rules on purpose, as defense in depth, and they win because they come last. Three grants follow them, because they must override a deny:
  - the slot temp dir;
  - the slot marker read rule;
  - the `new_ptys` grants.

  The slot dir lives inside the state dir, and POL protects the whole state dir. A slot grant placed before that deny would be shadowed, leaving `TMPDIR` unwritable and the marker unreadable.
- **Shared `/tmp`, new entries only.** Agents hard-code `/tmp` (`uvicorn … > /tmp/server.log`, `/tmp/test.sh`) and ignore `TMPDIR`, and Seatbelt can't redirect a path, so a sealed `/tmp` was a recurring false denial (a dev server that never started because its log couldn't be written). The sandbox can't tell who created a file, so it works from a snapshot, as loopback does:
  1. Before the agent starts, muzzle lists the top level of `/private/tmp` (names only, `lstat`-free `readdir`).
  2. The profile allows `file-read*`, `file-write*` and `process-exec*` on `(subpath "/private/tmp")`, then denies them `(with no-log)` on `(literal "/private/tmp")` (no listing, no `chmod` of `/tmp` itself) and on `(subpath …)` of every listed entry, and denies `file-write-create` of anything but `(vnode-type REGULAR-FILE DIRECTORY)` beneath it.
  3. So the agent creates, reads, writes, runs, renames and removes its own files and folders; it can't read, change, remove, rename or plant inside anything that was there, and it can't make a symlink, hard link or fifo (a symlink at a predictable name would redirect a host program's later write; a hard link would give a sealed file a second path). Verified with `sandbox-exec`, every case above.
  - **Residual:** a file a host program creates in `/tmp` during the session is readable by the agent, though not changeable. Most macOS programs use the per-user temp dir under `/private/var/folders`, whose existing entries stay sealed and which can't be listed (below).
  - **Skipped** (`/tmp` stays sealed, as before) when the listing fails or has more than 4096 entries, and when a policy grant already covers `/private/tmp`, whose explicit grant the snapshot denies must not override.
  - Files the agent leaves in `/tmp` outlive the session, as they would outside muzzle.
- **The per-user Darwin temp dir, new entries only** (user decision 2026-12-28). `/usr/bin/mktemp` with no template or with `-t` (common in scripts: `d=$(mktemp -d)`) and Foundation's `NSTemporaryDirectory()` create directly in `<T>` = canonical `confstr(_CS_DARWIN_USER_TEMP_DIR)`, ignoring `TMPDIR`, so inside a session they failed with `mkdtemp failed on /var/folders/…/T/tmp.XXXXXXXXXX: Operation not permitted`. `<T>` is shared by every program of the user (851 entries on the dev Mac), so it isn't granted; it gets the `/tmp` treatment instead (MAC-FS-008), with the same snapshot, cap and skip rules (skipped, `<T>` sealed as before, when `<T>` can't be resolved, the listing fails or has more than 4096 entries, or a policy grant already covers `<T>`):
  1. Before the agent starts, on the snapshot thread with `/tmp`'s, muzzle lists the top level of `<T>` (names only). `<T>` comes from the same cached, `lstat`-revalidated resolution as xcrun's cache below. A recorded entry that isn't directly in the `<T>` the profile uses (re-resolved in between) voids the snapshot: `<T>` stays sealed.
  2. After the `/private/var/folders` deny, the profile allows `file-read*`, `file-write*` and `process-exec*` on `(subpath <T>)`, then denies them `(with no-log)` on `(literal <T>)` (no listing) and on `(subpath …)` of every listed entry, and denies `file-write-create` beneath it of anything but a regular file or directory.
  3. `file-write*` on `(literal <T>/xcrun_db)` is denied whether or not it exists at start (otherwise an agent on a host without one could plant a cache that redirects later `xcrun` lookups). The xcrun read rule below comes after these denies, so it still grants that file read-only.
  - **Residual:** a file a host program creates at the top level of `<T>` during the session is readable by the agent (not changeable) **if the agent can guess its name**: `<T>` itself can't be listed, so randomly named temp files (`mktemp`, `NSTemporaryDirectory` + UUID) are out of reach, while fixed names (`hsperfdata_<user>`-style) created mid-session are not. Anything inside an entry that existed at start stays sealed. This is larger than `/tmp`'s residual, because `<T>` is where most macOS programs put their temp files.
  - Files the agent leaves there outlive the session, as they would outside muzzle.
  - The snapshot is in the profile text, so a changed `<T>` misses the bytecode cache (one ~5 ms compile), as `/tmp` churn already does. Measured on the dev Mac: 989 entries, no top-level change in 90 s of normal use, so most sessions still hit the cache; Python's `listdir` of it costs ~300 µs (off the critical path, on the snapshot thread). The profile grows by roughly one `subpath` clause per entry (~80 KB at 1000 entries), so at 4096 entries the warm path is bounded at 2.5 ms instead of MAC-PERF-001's 500 µs (measured 1.8 ms: building the ~400 KB text and hashing it dominate; ~0.6 ms at the ~1,000 entries a real folder has), and listing 4096 entries at 2 ms (measured 1.35 ms; a bare `readdir` alone is 1.1 ms). Both are medians, release build (MAC-PERF-002; measured bars, user decision 2026-12-28: under the ~5 ms line, simplicity over a cache-key redesign).
- **xcrun's tool-path cache.** `/private/var/folders` stays denied, except `file-read*` on exactly `<canonical Darwin user temp dir>/xcrun_db` (`confstr(_CS_DARWIN_USER_TEMP_DIR)`). The first `confstr` in a process costs 0.6–1.1 ms (libSystem's dirhelper), so the result is cached in `<state dir>/darwin-user-temp` and revalidated each session with one `lstat`: a directory owned by the user, not a symlink, under `/private/var/folders`. An invalid or missing cache is resolved again and rewritten. Without it every `git`/`clang` shim run through xcrun fails to read its cache and tries to rewrite it. Writing stays denied: the cache maps tool names to paths, so a writable cache would let the agent redirect later `xcrun` lookups outside the sandbox.
- **No-log denies.** `(with no-log)` on known-noisy denials (`/private/var/folders` probes, Spotlight metadata, preference probes, and libSystem's startup probes: `/dev/dtracehelper`, `kern.bootargs`, `security.mac.lockdown_mode_state`, `hw.ephemeral_storage`) keeps `sandboxd`/`logd` cost out of hot paths.

### Network

- **Outbound,** in this order (a later Seatbelt rule wins over an earlier one):
  1. allow `(remote tcp "localhost:*")`, so the agent reaches the servers it starts;
  2. deny, `(with no-log)`, `(remote tcp "localhost:<p>")` for every **closed loopback port** (without a modifier Seatbelt drops a deny that matches the profile's default action, and the wildcard allow wins; verified with `sandbox-exec`, IPv4 and IPv6): each port in POL's sensitive-service list (`SENSITIVE_PORTS`: SSH, mail, SMB, databases, caches, message brokers, the Docker and etcd APIs …) and each TCP port anything on the machine was bound to without a peer when the session started;
  3. allow `(remote tcp "localhost:<slot proxy port>")`, `(remote tcp "localhost:<p>")` for each `network.loopback_ports` entry, `(remote unix-socket (path-literal …))` for each `network.unix_sockets` entry, and `(remote unix-socket (subpath <write grant>))` for each write grant.

  TCP only, never `remote ip`, because `remote ip` also matches UDP.
- **Why a snapshot.** The profile is fixed before the agent starts and can't name ports its servers pick later (MAC-SLOT-005), and clients that ignore `HTTP_PROXY` connect directly: Vite's dev-server proxy (verified with Vite 8.4 on Node 25, even with `NODE_USE_ENV_PROXY=1`), Go's `net/http`. Denying all loopback made every frontend that proxies to its backend fail inside a session. So the profile opens loopback and closes what was already there: the snapshot reads the kernel's system-wide TCP table (`net.inet.tcp.pcblist_n`, the source `netstat` uses; it needs no privilege and covers root's sockets too) and takes every local port of a socket with no foreign port. That over-approximates listeners, which only closes more. Nothing of the session exists yet when it's taken, so everything in it belongs to the developer or another session. **Residual:** a service that starts on the machine during the session, on a port outside the sensitive list, is reachable directly. The proxy path keeps the stricter per-connection check below. If the snapshot can't be read, every loopback port except the proxy and `network.loopback_ports` stays closed, as before.
- **Loopback through the proxy:** proxy-aware clients still send loopback HTTP to the proxy (`NO_PROXY` is empty on macOS, EGR). The proxy asks this layer whether a port is session-listened: some process holds a listening socket on it, read fresh with `proc_pidinfo` (tracked processes first, then all, so a server forked a moment ago isn't missed), and `sandbox_check` against the slot marker confirms that process is inside this session's sandbox (MAC-NET-006). Membership is the kernel's answer, not the tracker's. The process must also have started after the session began, because the marker belongs to the slot and a survivor of an earlier, crashed session in it passes `sandbox_check` too.
- **Proxy peer attribution:** for a proxy request that brings no credentials, EGR asks whether the connection's peer is in this session. A process holds a TCP socket whose local port is the connection's peer port and whose foreign port is the proxy's, read fresh with `proc_pidfdinfo` (tracked processes first, then all), and `sandbox_check` against the slot marker confirms that process is inside this slot's sandbox. The process must also have started after the session began: the marker belongs to the slot, so a process that survived an earlier, crashed session in the same slot passes `sandbox_check` too, and it must not get the new session's proxy without the token (EGR D1). The other end of a connection, otherwise the same lookup as for session-listened ports. A client that exits before the lookup leaves no holder, and the answer is no.
- **Bind and inbound:** `(local tcp "localhost:*")` and `(local unix-socket (subpath <write grant>))`. Seatbelt can't stop a wildcard bind (Platform Differences).
- **DNS denies:** no `mach-lookup` for `com.apple.dnssd.service` or `com.apple.SystemConfiguration.DNSConfiguration`, and an explicit deny on the `/private/var/run/mDNSResponder` socket. `localhost` resolves through `/etc/hosts` (verified). External names fail, so the proxy resolves them.

### Mach services

**Allowlist** (exact list in specs; validated by REL):

| Service | Why |
|---|---|
| `com.apple.system.opendirectoryd.libinfo`, `com.apple.system.opendirectoryd.membership` | user and group lookup |
| `com.apple.system.notification_center`, `com.apple.system.logger`, `com.apple.logd` | notifications, logging |
| `com.apple.trustd`, `com.apple.trustd.agent` | certificate evaluation for Security.framework clients |
| `com.apple.cfprefsd.daemon`, `com.apple.cfprefsd.agent` | preference reads (writes are denied separately) |
| `com.apple.FSEvents` | file watchers: chokidar, watchman, `notify` |
| `com.apple.SystemConfiguration.configd` | network reachability and proxy configuration reads |

**Never allowed:**

| Service | Why |
|---|---|
| `com.apple.coreservices.launchservicesd`, `com.apple.coreservices.appleevents`, `com.apple.lsd.*` | `open -a`, Apple Events: code would run outside the sandbox |
| `com.apple.pasteboard.1` | Clipboard |
| `com.apple.SecurityServer` and securityd XPC | Keychain |
| `com.apple.windowserver.*`, `com.apple.tccd` | GUI, TCC |
| `com.apple.dnssd.service`, `com.apple.SystemConfiguration.DNSConfiguration` | Direct DNS |
| `com.apple.PowerManagement.control` | Power assertions: `PreventUserIdleDisplaySleep` and declared user activity keep the display on and the screen from locking while the developer is away; it also exposes power settings. muzzle already holds `PreventUserIdleSystemSleep` for every session (CLI-RUN-009), so `caffeinate <cmd>` loses nothing: it still runs the command and returns its status. Only `caffeinate -t`/`-w`/bare fail (exit 1). |

`launchctl submit` and `bootstrap` were verified ineffective inside the profile. This is kept as a regression test, because launchd's control path doesn't go through `mach-lookup`.

## Platform Differences (macOS weaker than Linux)

| Behavior | macOS | Mitigation |
|---|---|---|
| Wildcard bind and inbound LAN connections | **Allowed.** Seatbelt can't restrict to loopback. | Documented (D3). Linux rewrites wildcard binds to loopback. |
| Reading other same-uid processes' environment (`KERN_PROCARGS2`) | **Allowed.** No Seatbelt control. | Documented (D2). CRED warns when a managed secret appears in an ancestor's environment, and supports non-environment secret sources. The supervisor zeroes its own initial environment strings (PROC). |
| `/proc/<pid>/environ` equivalent closed | n/a | — |
| Per-user temp dir files that appear mid-session at a guessable name | **Readable** (MAC-FS-009). | Linux has no shared per-user temp dir; `TMPDIR` is honored there. |
| Loopback services and `/tmp` files that appear mid-session | **Reachable / readable.** The profile is fixed at start, so both are snapshots (MAC-NET-007, MAC-FS-008). | Documented in README. Linux checks loopback per connect; Linux `/tmp` is still sealed (TODO: per-open mediation or a private tmpfs). |

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|----------|--------|------------------------|-----------|
| Startup | 16 slots, a compiled-bytecode cache keyed by (profile text hash, slot, OS build), compile before fork, apply in the child (D1) | `sandbox_init` per session (~5 ms); layering profiles (fails) | Only a session-invariant profile can be cached, and applying the cache takes ~20 µs. |
| Private APIs | `sandbox_compile_string`/`sandbox_apply` via `dlsym`, with a `sandbox_init` fallback | Public API only | The public API breaks the budget by about 3×. Fallback keeps correctness if the symbols disappear. |
| Base stance | `(deny default)`, an explicit base-operation table, mach allowlist | `(allow default)` with denies | Mach services and IPC are an open-ended escape surface. |
| Network filter type | `remote tcp` | `remote ip` | `ip` also matches UDP. Parity with Linux's "no UDP". |
| Missing-path grants | Skipped (inert), same as Linux | Honored when created | Parity. |
| Setuid | Exec denied for known setuid binaries | Allow | No `NO_NEW_PRIVS` on macOS. |
| Pty | `/dev/tty` + ioctl on ttys; no new ptys | Grant `/dev/ttys*` | A cached profile can't name the session slave. Opening other terminals is denied. |
| Shared memory | `ipc-posix-sem` allowed, `-shm` opt-in | Allow both | Parity with Linux `/dev/shm`. Semaphores carry no data. |
| Per-user Darwin temp dir | Snapshot rule: new entries only, no listing (user decision 2026-12-28) | Grant `<T>` (exposes every app's temp files); keep sealed (bare `mktemp` keeps failing); a `mktemp` shim first on `PATH` (login shells' `path_helper` moves `/usr/bin` ahead of it, and `/usr/bin/mktemp` and Foundation bypass it); redirect `confstr` per child (impossible: `_set_user_dir_suffix` doesn't survive `exec`, SIP strips `DYLD_*`) | Only rule that fixes every `confstr` reader without opening existing files; the residual needs a guessable name, because `<T>` can't be listed. |
| Interface enumeration | Allow the `NET_RT_IFLIST` and `NET_RT_IFLIST2` sysctls only (user decision 2026-12-28) | Whole `net.routetable.` prefix (routes, ARP cache); keep denied (Gradle can't start) | Same information Linux gives through `NETLINK_ROUTE`; read-only, no new network path. `IFLIST2` is kept because Go's `Interface.MulticastAddrs` needs it; it adds 64-bit traffic counters and multicast memberships, nothing routable. |
| Scheduling priority | `system-sched (target self)` (user decision 2026-12-28) | `same-sandbox` too (lets `renice` act on the agent's own children) | Linux parity: only `who = 0`. |
| `caffeinate` | `PowerManagement.control` stays denied (user decision 2026-12-28) | Allow it | Display/lock assertions are a real denial; muzzle already prevents idle system sleep. |
| System Ruby gems | Read and exec on `/Library/Ruby` (user decision 2026-12-28) | Keep sealed (`gem`, `bundle` abort) | Root-installed code and specs only; gem credentials live under `~/.gem`, which stays sealed. |

## Open Questions & Future Decisions

### Resolved
1. ✅ Compile cost: measured; slot cache adopted (D1).
2. ✅ `KERN_PROCARGS2`: not blockable; documented, with mitigations in CRED and PROC (D2).
3. ✅ Loopback ports: `network.loopback_ports` on both OSes (D6).
4. ✅ Hard links, `launchctl`, `defaults`, cross-session signals: verified blocked.
5. ✅ New ptys: the user-layer `[terminal] new_ptys` switch (LNX Open Question 1 option b), off by default (2026-12-12).
6. ✅ Darwin per-user temp dir, xcrun: read-only access to its cache file (2026-12-12).
7. ✅ Darwin per-user temp dir, other readers that ignore `TMPDIR` (`/usr/bin/mktemp`, Foundation): the snapshot rule, new entries only (2026-12-28).

### Open
1. **Darwin per-user cache dir** (`confstr(_CS_DARWIN_USER_CACHE_DIR)`, `…/C`): no listed toolchain needs it so far (REL matrix). If one does, the same snapshot rule as the temp dir applies.
2. **`.pkg` JDKs** under `/Library/Java/JavaVirtualMachines` (Temurin, Oracle installers) and `/usr/libexec/java_home`: unverified (no such JDK on the dev Mac); likely the same class as `/Library/Ruby` (REL matrix).

### Deferred
1. Filesystem-denial auditing via a filtered `log stream` (AUD Deferred 1).

## References

- HLD: macOS containment; Key Design Decisions
- POL: modes, canonicalization, protected/persistence, `network.loopback_ports`
- LNX: parity counterparts
- PROC: slot marker use in cleanup, environment zeroing, spawn contract
- EGR: slot proxy port + per-session token (D1 obligation)
- CRED: ancestor-environment warning and non-env secret sources (D2 obligation)
- Spike sources: session scratchpad `macspike/` (harness `sbx.c`, `cache.c`, `stack.c`, `procenv.c`)
