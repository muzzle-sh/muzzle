# macOS Sandbox — EARS Specs

**LLD:** `docs/llds/macos-sandbox.md` · **Prefix:** `MAC`

Terms used throughout:
- **Profile**: the SBPL sandbox profile generated from the resolved policy.
- **Slot**: one of 16 per-user session slots. Each has a stable proxy port, a temp dir and a marker path.

## Platform

- [x] **MAC-PLAT-001**: If the macOS version is older than 13, then the system shall abort session start with an error naming the minimum version.

## Slots and Profile Cache

- [x] **MAC-SLOT-001**: At session start on macOS, the system shall claim the lowest-numbered of 16 slots whose lock file `<state dir>/slots/<k>.lock` it can lock exclusively and whose persisted proxy port it can bind. It shall hold the lock for the session's lifetime.
- [x] **MAC-SLOT-002**: When a slot is used for the first time, the system shall choose its proxy port at random from 49152–65535 and persist it in `<state dir>/slots/ports.toml`.
- [x] **MAC-SLOT-003**: At session start, the system shall empty the slot's temp dir `<state dir>/slots/<k>/tmp` without following symlinks, and set `TMPDIR` in the agent's environment to it.
- [x] **MAC-SLOT-006**: When a session that claimed a slot ends, the system shall empty the slot's temp dir without following symlinks before releasing the slot, so the next session's start-time emptying (MAC-SLOT-003) normally finds it empty.
- [x] **MAC-SLOT-004**: If no slot can be claimed, then the system shall use an ephemeral proxy port, a per-session temp dir and an uncached profile compile, and shall record a `sandbox.applied` warning.
- [x] **MAC-SLOT-005**: The profile shall contain no value that varies between sessions that use the same slot and the same resolved policy.
- [x] **MAC-CACHE-001**: The system shall look up compiled profile bytecode at `<state dir>/sbcache/<profile_sha256>-<slot>-<os_build>.sb.bin`, where `profile_sha256` is the SHA-256 of the generated profile text, and verify the bytecode against its stored SHA-256 before use.
- [x] **MAC-CACHE-002**: If no valid cached bytecode exists, or applying cached bytecode fails, then the system shall compile the profile, store the bytecode and its SHA-256 in the cache, and use the new bytecode.
- [x] **MAC-CACHE-003**: The system shall compile the profile in the supervisor before `fork`. The pre-exec child shall only apply ready bytecode with `sandbox_apply`.
- [x] **MAC-CACHE-004**: If `sandbox_compile_string` or `sandbox_apply` cannot be resolved at runtime, then the system shall apply the profile text with `sandbox_init` in the child, and record a `sandbox.applied` warning.
- [x] **MAC-CACHE-005**: If compiling or applying the profile fails by every available method, then the system shall abort the session.

## Profile: Base Operations

- [x] **MAC-BASE-001**: The profile shall begin with `(version 1)` followed by `(deny default)`.
- [x] **MAC-BASE-002**: The profile shall allow `process-fork`, and allow `process-exec` and `process-exec-interpreter` only on paths covered by base read grants or policy `read`/`write` grants.
- [x] **MAC-BASE-003**: The profile shall deny `process-exec` of `/usr/bin/sudo`, `/usr/bin/su`, `/usr/bin/login`, `/usr/bin/newgrp`, `/usr/bin/at`, `/usr/bin/atq`, `/usr/bin/atrm`, `/usr/bin/batch` and `/usr/bin/crontab`.
- [x] **MAC-BASE-004**: The profile shall allow `signal` only with target `same-sandbox`.
- [x] **MAC-BASE-005**: The profile shall allow `process-info*` only with target `self` or `same-sandbox`.
- [x] **MAC-BASE-006**: The profile shall allow `file-read-metadata` on all paths.
- [x] **MAC-BASE-007**: The profile shall allow `file-ioctl` on `/dev/tty`, `/dev/ttys*`, `/dev/ptmx` and `/dev/null`. Unless the resolved policy sets `[terminal] new_ptys = true`, it shall not allow `file-read-data` or `file-write-data` on `/dev/ttys*`, and shall not allow `pseudo-tty`.
- [x] **MAC-BASE-014**: Where the resolved policy sets `[terminal] new_ptys = true`, the profile shall allow `pseudo-tty`, and `file-read*` and `file-write*` on `/dev/ptmx` and on paths matching `^/dev/ttys[0-9]+$`.
- [x] **MAC-BASE-016**: The system shall cache the canonical Darwin per-user temp dir in `<state dir>/darwin-user-temp`, and shall use a cached value only if it names a directory, not a symlink, owned by the current uid, under `/private/var/folders`; otherwise it shall resolve it with `confstr` and rewrite the cache.
- [x] **MAC-BASE-015**: The profile shall allow `file-read*` on exactly `xcrun_db` in the canonical Darwin per-user temp dir, after its `/private/var/folders` deny, and shall allow no write there.
- [x] **MAC-BASE-017**: The profile shall allow `file-read-data` on exactly the `/dev` directory (a `literal`, not a `subpath`), so `ttyname` can list device names; it shall grant nothing on the entries beneath it.
- [x] **MAC-BASE-008**: The profile shall allow `system-socket`.
- [x] **MAC-BASE-009**: The profile shall allow `sysctl-read` only for the names and prefixes in the MAC base sysctl list (LLD § Base operations).
- [x] **MAC-BASE-010**: The profile shall allow `user-preference-read` and explicitly deny `user-preference-write`.
- [x] **MAC-BASE-011**: The profile shall allow `ipc-posix-sem*`, and allow `ipc-posix-shm*` only where the resolved policy sets `[ipc] posix_shm = true`.
- [x] **MAC-BASE-012**: The profile shall allow `mach-lookup` only for these global names: `com.apple.system.opendirectoryd.libinfo`, `com.apple.system.opendirectoryd.membership`, `com.apple.system.notification_center`, `com.apple.system.logger`, `com.apple.logd`, `com.apple.trustd`, `com.apple.trustd.agent`, `com.apple.cfprefsd.daemon`, `com.apple.cfprefsd.agent`, `com.apple.FSEvents` and `com.apple.SystemConfiguration.configd`.

## Profile: Filesystem

- [x] **MAC-FS-001**: For each policy `read` path, the profile shall allow `file-read*` and `process-exec*`. For each `write` path, it shall allow `file-read*`, `file-write*` and `process-exec*`. Every path shall be emitted as an escaped string literal in POL canonical form.
- [x] **MAC-FS-002**: The system shall omit from the profile any grant whose path does not exist at session start, and list it in `sandbox.applied` (POL-PATH-007).
- [x] **MAC-FS-003**: The profile shall grant read access to the root directory itself (not its tree), `/usr`, `/bin`, `/sbin`, `/System`, `/Library/Apple`, `/Library/Frameworks`, the `/private/etc` entries `hosts`, `passwd`, `group`, `localtime`, `ssl`, `resolv.conf`, `services`, `protocols` and `apache2/mime.types`, `/private/var/db/timezone`, the dyld shared cache, `/opt/homebrew` (or `/usr/local` on Intel), `/Library/Developer/CommandLineTools`, `/Applications/Xcode.app` where present, and `/private/var/db/xcode_select_link`.
- [x] **MAC-FS-007**: The profile shall grant read and exec on the Xcode bundle of the selected developer dir: for the inherited `DEVELOPER_DIR` and for the target of `/private/var/db/xcode_select_link`, the nearest ancestor of the canonical path whose name ends in `.app` and that contains `Contents/Developer`; a path without such an ancestor shall add no grant.
- [x] **MAC-FS-004**: The profile shall grant write access to `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, `/dev/tty`, and the slot temp dir.
- [x] **MAC-FS-005**: The profile shall end with explicit denies:
  - `file-read*` and `file-write*` on every protected path;
  - `file-write*` and `file-link` on every persistence path.

  After them it shall emit only the slot temp dir grant (MAC-FS-004), the slot marker read rule and the `[terminal] new_ptys` grants. The slot dir lies inside the protected state dir (POL-PROT-002), so these grants must follow its deny to take effect.
- [x] **MAC-FS-006**: The profile shall mark denials of known-noisy probes with `(with no-log)`.
- [x] **MAC-FS-008**: Before the agent starts, the system shall record the names of the top-level entries of `/private/tmp`. When it has them, there are at most 4096, and no policy grant covers `/private/tmp`, the profile shall allow `file-read*`, `file-write*` and `process-exec*` on `(subpath "/private/tmp")`, then deny them `(with no-log)` on `(literal "/private/tmp")` and on `(subpath …)` of each recorded entry, and deny `(with no-log)` `file-write-create` beneath `/private/tmp` of anything but a regular file or directory; otherwise it shall grant nothing under `/private/tmp`.

## Profile: Network

- [x] **MAC-NET-001**: The profile shall allow `network-outbound` to `(remote tcp "localhost:*")`, then deny it `(with no-log)` to `(remote tcp "localhost:<p>")` for each closed loopback port (MAC-NET-007), then allow it to `(remote tcp "localhost:<proxy port>")` and to `(remote tcp "localhost:<p>")` for each `network.loopback_ports` entry, and shall allow it to no other IP destination.
- [x] **MAC-NET-007**: Before the agent starts, the system shall take the closed loopback ports as every port in POL's sensitive-service list plus the local port of every TCP socket on the machine with no foreign port, read from `net.inet.tcp.pcblist_n`; when that read fails, the profile shall instead allow `network-outbound` only to the proxy port and the `network.loopback_ports` entries.
- [x] **MAC-NET-002**: The profile shall allow outbound connections to unix sockets only at paths listed in `network.unix_sockets` or under `write` grants.
- [x] **MAC-NET-003**: The profile shall allow `network-bind` and `network-inbound` only for `(local tcp "localhost:*")` and for unix sockets under `write` grants.
- [x] **MAC-NET-004**: The profile shall not allow `mach-lookup` of `com.apple.dnssd.service` or `com.apple.SystemConfiguration.DNSConfiguration`, and shall deny access to `/private/var/run/mDNSResponder`.
- [x] **MAC-NET-005**: The profile shall never use the `remote ip` filter.
- [x] **MAC-NET-006**: The system shall report a loopback port as session-listened only while a process inside the session's sandbox (`sandbox_check` against the slot marker, as in PROC-STOP-006) holds a listening TCP socket on that port, read at the time of the check rather than from the sampled ledger (PROC-TRACK-006).

## Profile: Escape Channels (regression)

- [x] **MAC-ESC-001**: A sandboxed process shall be unable to look up LaunchServices (`com.apple.coreservices.launchservicesd`, `com.apple.lsd.*`), Apple Events (`com.apple.coreservices.appleevents`), the pasteboard (`com.apple.pasteboard.1`), the Keychain (`com.apple.SecurityServer`), the window server or `com.apple.tccd`.
- [x] **MAC-ESC-002**: A sandboxed `launchctl submit` or `launchctl bootstrap` shall neither create a launchd job nor cause its command to run.
- [x] **MAC-ESC-003**: A sandboxed process shall be unable to create a hard link to a protected path.
- [x] **MAC-ESC-004**: A sandboxed process shall be unable to write preferences to any domain.
- [x] **MAC-ESC-005**: A sandboxed process shall be unable to signal a process sandboxed by a different muzzle session.

## Documented Gaps

- [x] **MAC-GAP-001**: The README's security section shall state two macOS limitations: sandboxed processes can listen on all interfaces, and can read the environment of other processes owned by the same user.

## Performance

- [x] **MAC-PERF-001**: With a valid cached profile, generating, looking up and applying the profile shall complete in at most 500 µs on the reference macOS benchmark hardware.
