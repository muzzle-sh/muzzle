# Audit & Replay

**EARS prefix:** `AUD` · **Crate:** `sandbox-core` (event model, chain, scrubber, `AuditSink`, local sink, verify/export logic); CLI (`replay`/`verify`/`export` presentation) · **HLD:** Approach §4, Goal 5, Key Design Decisions

## Context and Design Philosophy

Every session produces one audit log. It answers the developer's question: "what did the agent try, and what did muzzle do about it?" It is also the raw material an enterprise layer will stream to SIEMs.

This LLD owns:
- the event model,
- the tamper-evidence chain,
- the writer and its failure semantics,
- the scrubber,
- the `AuditSink` extension seam,
- local storage and retention,
- `replay`, `verify` and redacted `export`.

The producers are the egress proxy, the connect supervisor, the credential broker, gating, the process tracker, sandbox setup and POL. They hand structured events to the audit writer and never format or write log lines themselves.

Guiding principles:

1. **No muzzle-managed secret is ever written.** Credential values handled by CRED never reach a log, not even the local one. Secrets the agent holds itself (pasted into a URL path or argv) are caught on a best-effort basis by pattern detection. That is a narrower, explicitly stated claim.
2. **Complete or closed.** If muzzle cannot record a decision, it stops making permissive decisions.
3. **Off the hot path, but not lossy.** Disk I/O happens on a dedicated writer thread. Producers are never silently dropped. When the writer can't keep up, the session goes to the degraded state.
4. **Offline and dependency-free.** `replay`, `verify` and `export` need no network and no running session.
5. **Tamper-evidence matched to the threat model.** The chain detects corruption, truncation and naive edits, and makes copies in remote sinks verifiable. An unkeyed chain cannot stop someone with write access from rewriting the log and recomputing every hash. The defense against the *agent* doing that is the sandbox: the audit dir is a protected path (POL), the agent cannot signal or kill the supervisor (LNX/MAC), and path-based `truncate` is denied (LNX). Logs from `--unsafe-no-kernel-sandbox` sessions are marked **unprotected**.

## Event Model

A session log is a sequence of **records**. Record 0 is the header (`session.start`). The last record is the seal (`session.end` or `session.abort`).

### Record envelope

| Field | Type | Meaning |
|---|---|---|
| `v` | int | Event schema version (starts at 1). |
| `seq` | string (u64) | Monotonic, gap-free from 0, assigned by the writer in arrival order. |
| `ev_ns` | string (u64) | Nanoseconds since session start on a monotonic clock that keeps counting while the machine sleeps (`CLOCK_MONOTONIC` on macOS, `CLOCK_BOOTTIME` on Linux), **stamped by the producer** when the event happened. |
| `ts` | string | Wall-clock event time (RFC 3339, ns, UTC), derived from the session's start time plus `ev_ns`. |
| `type` | string | Event type (below). |
| `data` | object | Type-specific payload. |
| `prev` | hex | `hash` of record `seq − 1`. For record 0, the hex session nonce. |
| `hash` | hex | `SHA-256(prev_bytes ‖ JCS(record without "hash"))`, where `prev_bytes` is the raw 32 bytes. |

- `seq` order is arrival order at the writer, and may differ slightly from `ev_ns` order. Readers that care about causality sort by `ev_ns`. All u64 values are encoded as decimal strings, so they survive JSON parsers that lose precision above 2^53.
- **Why a clock that counts sleep.** Rust's `Instant` stops while the machine sleeps (macOS `CLOCK_UPTIME_RAW`, Linux `CLOCK_MONOTONIC`), so `ts` fell behind the wall clock by every sleep: after a run with the Mac idling on battery, the log was 24 minutes behind GitHub's own timestamps, and its records couldn't be matched to the agent's transcript.
- **JCS** means RFC 8785 JSON Canonicalization Scheme, exactly. Each stored line is the JCS serialization of the full record, `hash` included. The verifier rejects duplicate keys, and rejects any line that is not byte-identical to its own JCS form. A SIEM's parser and muzzle's verifier therefore cannot read different values from the same bytes.
- **Byte strings that aren't valid UTF-8**, such as Linux paths and argv, are encoded as `{"b64": "<base64>"}` instead of plain strings.
- **Field limits:** any string field is capped at 4 KiB, after scrubbing, cut on a UTF-8 boundary. A truncated field ends with `…[+N bytes]`. Total argv is capped at 16 KiB.

### Event types (v1)

| Type | Producer | Payload highlights |
|---|---|---|
| `session.start` | supervisor | session id, muzzle version, OS/arch/kernel, kernel features detected, protections in force (and which are off under `--unsafe-no-kernel-sandbox`), `protection: "kernel" \| "unprotected"`, audit coverage (see below), project root, argv (scrubbed), `policy_hash` (absent if resolution failed), provider ids |
| `policy.loaded` | POL | layers with source and hash, trust-gate outcome, resolved rule counts |
| `sandbox.applied` | LNX / MAC | mechanisms applied, paths skipped, warnings |
| `net.connect` | LNX connect supervisor | destination (ip:port or unix path), decision, matched rule + provenance |
| `net.request` | EGR | host, port, mode (`tunnel` / `intercept` / `forward`), whether chained through a corporate proxy, and when parsed: method and path, with query values dropped (keys kept) and userinfo stripped; decision, rule provenance, upstream status, bytes in/out, latency |
| `dns.resolve` | EGR | hostname, decision, answer count |
| `cred.inject` | CRED | credential **name**, destination host, decision. **Never the value.** |
| `cred.withheld` | CRED | credential name, attempted destination, reason (`credential_unavailable`, `invalid_value`, `destination_mismatch`, `foreign_credential`, `position_not_header`, `plaintext`, `audit_degraded`) |
| `gate.decision` | GATE | action class, matched rule ids with provenance, outcome (`allow`, `deny`, `approve_once`, `allow_session`, `allowlist`, `denied_noninteractive`, `auto_denied_repeat`, `auto_denied_flood`, `flood_override`, `prompt_queue_full`, `timeout`, `user_cancelled` (the developer denied the prompt), `cancelled`, `shutdown`, `audit_degraded`), time spent waiting |
| `guard.quarantine` | GATE | guarded hook path, hash and size of the quarantined file (never content), quarantine location; `shared_gitdir: true` when another session on the same git dir was live |
| `guard.revert` | GATE | config file and reverted key names (never values), or the restored worktree entry's name; reason (`dangerous_key`, `gitdir_changed`, `worktree_entry`); `shared_gitdir: true` when another session on the same git dir was live |
| `guard.restored` | GATE | item restored by the developer at session-end review |
| `guard.review` | GATE | per-item outcome of the session-end review (`kept_blocked`, `restored`, `kept`, `reverted`, `deferred_noninteractive`) |
| `policy.persisted` | POL | file written, entry added, new trust hash, or `refused_untrusted_change` |
| `proc.exit` | PROC | top-level agent exit status |
| `proc.cleanup` | PROC | processes terminated at exit (pid, name, signal), port-sweep kills, suspected escapes |
| `sandbox.violation` | LNX / MAC | denials observed by the supervisor, where the platform makes them observable |
| `audit.coalesced` | writer | a run of identical denied events (see Flood control) |
| `audit.cap_reached` | writer | the session size cap was reached; counting mode begins |
| `audit.degraded` | writer | a sink failed: which one, why, and the fail-closed transition |
| `session.end` | supervisor | **seal (normal):** exit code, duration, pre-spawn setup time (`setup_ns`, CLI-PERF-002), counts by type and decision, suppressed counts by type |
| `session.abort` | supervisor | **seal (pre-spawn abort):** reason (e.g. `policy_untrusted`, `policy_invalid`, `kernel_unsupported`, `integrity_check_failed`, `sink_open_failed`, `user_cancelled`), error detail |

### Coverage by platform

| Denial kind | Linux v1 | macOS v1 |
|---|---|---|
| Network (proxy, DNS) | Full | Full |
| Direct `connect()` | Full (supervisor decides) | Not observed (Seatbelt refuses in-kernel) |
| Filesystem | **Not observable** (Landlock `EACCES` is invisible to an unprivileged supervisor) | Not observed in v1 |
| Credential / gating | Full | Full |

The brief's "every blocked syscall" is not met for filesystem denials or macOS direct-connect denials. This is a **documented v1 gap**. Enforcement is unaffected. `session.start` records which coverage applies, so a reader of the log knows what is absent.

## Tamper-Evidence

- **Hash chain.** Every record commits to its predecessor. Changing, inserting, deleting or reordering a record breaks verification from that point on, unless the attacker recomputes the chain (see principle 5).
- **Seal.** `session.end` or `session.abort` ends the log. A log without a seal is **unsealed**: muzzle crashed, was killed, or the log was truncated.
- **Session nonce.** 32 random bytes seed the chain, so naive splicing across sessions fails verification.
- **Seal anchoring outside the log.** At session end, the final hash is:
  - printed to stderr in one line (`muzzle: session <id> sealed <hash-prefix>`), and
  - appended to `<state dir>/sessions/index.jsonl` (session id, start, end, status, final hash).

  A rewritten log then disagrees with the index and with the developer's terminal scrollback.
- **No signing in the OSS default.** A per-session key stored next to the log adds nothing against the v1 threat model. Signing with an org key and remote anchoring belong to `AuditSink` implementations. Sinks receive already-chained records.

SHA-256 rather than BLAKE3, because standard tools can verify it and SIEM and compliance tooling expects it. It costs about 1 µs per record.

## Writer and Sinks

```
producers ──(bounded MPSC, 4096 records; bounded-wait send)──▶ writer thread ──scrub, assign seq, chain──▶ sinks
                                                                                   ├─ LocalFileSink (always present, required)
                                                                                   └─ extra sinks (each required or optional)
```

- **Single writer thread.** It owns `seq`, the chain state, the scrubber and every sink.
- **Producer send.** A producer waits at most **250 ms** to enqueue. If it times out, the session enters **degraded** and the producer's pending action is denied. Back-pressure never becomes an indefinite hang.
- **Immediate write.** On each wakeup, the writer writes every record it dequeued with one `write(2)` per sink. Records never sit in userspace buffers across wakeups. A crashed or killed muzzle process therefore loses only records still in the queue, never records that were handed to the kernel.
- **Durability.** `LocalFileSink` calls `sync_all` at most once per second and always on the seal. On macOS this uses `F_FULLFSYNC`. The session directory is `fsync`ed after the log file is created. Power loss can cost up to about 1 s of records. The surviving prefix still verifies, and the log reads as unsealed.
- **Watchdog.** If any single write or sync to a **required** sink takes longer than **2 s**, that sink is marked failed (see Failure semantics). A hung network home directory therefore becomes a fail-closed state, not a frozen agent.

### Flood control

An agent can generate cheap denied events (connect or DNS attempts) to bloat logs or force pruning. Three limits apply:

- **Coalescing.** A run of two or more consecutive denied events with the same `type`, destination and decision, each within 1 s (by `ev_ns`) of the run's first, collapses into one `audit.coalesced` record carrying `count`, `first_ev_ns` and `last_ev_ns`. A run of one is written as itself, so a single denial keeps its full fields. The writer holds an open run only as an event, not a record: it closes the run before any non-matching event, before `audit.cap_reached`, before the seal, and at most 1 s after dequeuing its first event, so at most ~1 s of denials is at risk in a crash (the same bound as durability). `session.end` counts events, so a coalesced run of 50 counts as 50.
- **Per-session cap: 100 MiB.** When the log would exceed it, the writer writes one `audit.cap_reached` record. After that it writes only seal-relevant records, and **counts** everything else by type and decision. The counts go into the seal (`session.end.data.suppressed`), so the chain stays intact and the gap is recorded inside it.
- **Field limits** (see Envelope).

### Scrubber

Every string field passes through an Aho–Corasick matcher before the record is chained.

**Redaction set (CRED-managed secrets).** For each secret value of at least **8 bytes**, the set contains:
- the raw value,
- standard and URL-safe base64 at all three byte offsets, with the edge characters that depend on surrounding bytes trimmed, so secrets *embedded* in base64 (e.g. Basic auth `x-access-token:<token>`) are caught,
- lowercase and uppercase hex,
- the value with any of its bytes percent-encoded in either hex case (matched by decoding, so mixed and partial encodings are caught),
- the value with any characters JSON-escaped (`\"`, `\\`, `\/`, `\uXXXX` in either case, surrogate pairs), also matched by decoding.

CRED **pushes** additions to the writer during the session, for example when a refreshed token arrives. The set only grows. Secrets shorter than 8 bytes are not matched by substring, and CRED warns about them at load. Matches become `[REDACTED:<credential-name>]`.

**Pattern detectors (agent-held secrets).** Well-known token formats are detected wherever they appear, including URL paths and argv: `ghp_`, `gho_`, `github_pat_`, `sk-…`, `sk-ant-…`, `AKIA…`, `xox[abpr]-…`, JWT shape (`eyJ….….…`), PEM private-key headers, `hooks.slack.com/services/…`, and `api.telegram.org/bot<token>`. Matches become `[REDACTED:pattern:<kind>]`.

**Structural rules:**
- URL userinfo (`user:pass@`) is always stripped, and query values are always dropped.
- In argv, the value after a flag whose name contains `token`, `key`, `secret`, `passw`, `auth` or `cred` (`--token X`, `--token=X`) is redacted. So is the value of any `NAME=VALUE` argument with a matching name.

### `AuditSink` trait

```rust
pub trait AuditSink: Send {
    fn id(&self) -> &str;
    /// Required sinks fail the session closed on error; optional sinks are disabled with a warning.
    fn required(&self) -> bool;
    fn open(&mut self, header: &SealedRecord) -> Result<(), AuditError>;
    fn write(&mut self, recs: &[SealedRecord]) -> Result<(), AuditError>;
    /// Called with the seal; flush and make durable.
    fn close(&mut self, seal: &SealedRecord) -> Result<(), AuditError>;
}
```

- Sinks receive `SealedRecord`s that are already scrubbed and chained. The chain is computed once in core, so every copy verifies the same way.
- v1 ships `LocalFileSink` only. Extra sinks come from building a different sink list, so core is untouched. This is the same seam pattern as `PolicyProvider`.
- Sinks that do network I/O buffer internally. A required sink that exceeds the watchdog bound counts as failed.

### Failure semantics (fail closed)

- **A required sink fails to `open`:** the session aborts before the agent is spawned. muzzle writes `session.abort` to any sink that did open.
- **A required sink fails during the session** (write error, disk full, or the watchdog fires):
  1. The writer stops writing to that sink. Its log ends unsealed at the last good `seq`.
  2. `audit.degraded` is recorded to every sink still working. `seq` and the chain carry on in those sinks.
  3. A session-wide **degraded** flag flips, and it can't be reversed. While degraded:
     - EGR denies new requests and **closes open tunnels and intercepted connections**;
     - the connect supervisor denies new connects;
     - CRED injects nothing;
     - GATE denies every gated action.

     The agent keeps running and is not killed, so the developer can save their work.
  4. One stderr notice goes through the pty relay. It includes the count of records lost (queued but never persisted to the failed sink).
- **An optional sink fails:** it is disabled for the rest of the session and an `audit.degraded` record notes it. There is no fail-closed transition.
- **The seal fails** (close or sync error): muzzle prints an error to stderr and the index entry gets status `seal_failed`. How this affects muzzle's exit code is owned by the CLI LLD.

## Storage and Retention

- **Location:** `<state dir>/sessions/`, where the state dir is resolved by POL (default `~/.local/state/muzzle`). It is a protected path.
- **Hardening:**
  - The directory must be owned by the current uid, mode `0700`, and must not be a symlink. Otherwise the session aborts.
  - Log files are created with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode `0600`.
  - A live session holds an exclusive `flock` on its log file.
- **File and id:** `<session-id>.jsonl`, where the id is a **ULID**. CLI commands accept any unique prefix of the id. They also accept `last`, which means the most recently *started* session.
- **Aborted sessions** still write a log: a header (with `policy_hash` absent if resolution failed) followed by `session.abort`. A rejected malicious `muzzle.toml` therefore leaves a trace.
- **Retention.**
  - The default policy deletes sessions older than 30 days, and the oldest sessions once the directory exceeds 1 GiB.
  - **Floor:** the newest 20 sessions, and every session younger than 7 days, are never deleted, regardless of size.
  - Ages come from the ULID timestamp, never from file mtime (which the agent could change via `utimes`).
  - Pruning runs after the current session's seal, while holding a directory lock (`<state dir>/sessions/.prune.lock`). It skips any log held by a live session's `flock`.
  - Limits are configurable in the user config's `[audit]` table (`retention_days`, `retention_sessions`, `retention_max_bytes`). The floor can be raised but not lowered below 20 sessions / 7 days.

## Replay, Verify, Export

All three are offline, read-only operations over a log file.

- **`muzzle replay <id>`** renders a terminal timeline with filters (`--type`, `--denied`, `--since`).
  - It verifies the chain first and shows the status in a header: ✓ intact and sealed / ⚠ unsealed / ⧗ in progress / ✗ broken at seq N. An in-progress log still renders what has been written.
  - `--since` takes an RFC 3339 timestamp or a relative duration (`90s`, `30m`, `2h`, `7d`).
  - On a broken chain, records after the break are marked unverified.
  - **All record content is escaped before display.** C0 and C1 control characters (including ESC, so no ANSI or OSC sequences), bidi overrides and zero-width characters are shown as visible escapes. An agent-chosen hostname cannot rewrite the terminal or the clipboard.
- **`muzzle verify <id>`** runs the chain check only, and reports through its exit code:

  | Code | Meaning |
  |---|---|
  | 0 | intact and sealed |
  | 1 | broken (takes precedence over unsealed) |
  | 2 | unsealed, including a partial final line |
  | 3 | in progress (log locked by a live session) |
  | 4 | usage or I/O error, file missing, or header unparseable |

  Verification checks the chain and JCS form, not payload schemas, so unknown `v` values don't fail it. muzzle never exits with a Rust panic code here.
- **`muzzle export <id>`** produces a shareable copy:
  - **Format:** JSONL (default), or a Markdown summary (`--format md`). In Markdown, all record content sits inside fenced code blocks, so links and images from agent-controlled strings never render.
  - **Redaction is on by default.** It is applied in a fixed order, on path and word boundaries only: project root → `{project}`, home → `~`, username → `<user>` (only where it appears as a whole path component or word).
  - **`--redact-hosts`** replaces internal hosts, addresses and unix paths with pseudonyms (`host-1`, `ip-1`, `path-1`). Internal means: hosts under no public suffix, hosts under the user config's `[audit] internal_domains`, RFC 1918 / ULA / link-local addresses, and unix paths under home. Pseudonyms are numbered in first-seen order within the export and the mapping is never stored, so they carry no information beyond order and can't be reversed or correlated across exports.
  - **Second scrub.** Export re-runs the pattern detectors and structural rules. CRED-managed secrets were never written, so no secret redaction set is needed at export time.
  - **Bad sources.** If the source log is broken or unsealed, export refuses unless `--force` is given. With `--force`, the source status appears in the export header and at the top of Markdown output.
  - **Its own chain.** The export gets its own chain, because redaction changes contents. Its header carries the source's final hash and verification status, **for reference**. Redaction is lossy, so verifying an export proves only the export's own integrity, not that it derives from a given source.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|----------|--------|------------------------|-----------|
| Tamper-evidence | SHA-256 chain + seal + nonce, seal hash anchored to stderr and an index; signing left to sinks | Per-session Ed25519; Merkle tree; none | Detects corruption, truncation and naive edits. Protection against the agent comes from the sandbox. A local key adds nothing under the v1 threat model. |
| Canonical form | RFC 8785 JCS, u64 as strings, raw-byte `prev`, strict verifier | Ad-hoc sorted JSON | One unambiguous byte form, so the verifier and SIEMs can't read the same bytes differently. |
| Format | JSON Lines | CBOR; SQLite | Greppable and streamable, survives crashes line by line, and SIEMs ingest it directly. |
| Writer model | Single writer, bounded queue, 250 ms bounded-wait send, immediate `write(2)`, 2 s watchdog | Inline writes; lossy ring buffer; unbounded blocking | Disk I/O stays off the hot path. No silent loss. A stalled disk becomes fail-closed rather than a hang. |
| Audit failure | Degraded: deny new actions, close open tunnels, keep the agent alive | Kill the agent; continue unaudited | Fail closed without destroying the developer's work. |
| Flood control | Coalescing, 100 MiB cap with counts in the seal, field caps, retention floor (20 sessions / 7 days) | Unbounded; drop silently | Stops an agent from bloating logs or forcing older sessions out, and the chain records what was suppressed. |
| Secret handling | CRED secrets never written (variant-aware scrubber); pattern detectors for agent-held tokens | Record, then redact at export | A local log holding raw tokens would itself be a credential store. |
| FS denial auditing (Linux) | Documented gap | `LD_PRELOAD` shim; seccomp notify on `open*`; Landlock audit (≥ 6.15, needs privileges) | A shim is bypassed by static binaries, notify on every open breaks the latency budget, and Landlock audit needs privileges. |
| Timestamps | Producer stamps event time; writer stamps `seq` | Stamp everything when dequeued | Latency and causality analysis stay correct under back-pressure. |
| Storage path | XDG state dir on both OSes | `~/Library/Logs` on macOS | One documented path, consistent with POL. |
| Session id | ULID | UUIDv4 | Time-sortable, and short prefixes address a session. Retention uses its timestamp instead of mtime. |

## Open Questions & Future Decisions

### Resolved
1. ✅ Tamper-evidence mechanism: hash chain + seal + external anchoring, with signing delegated to sinks (resolves the HLD open item).
2. ✅ Per-session cap 100 MiB; retention floor 20 sessions / 7 days; suppressed counts chained in the seal (user decision 2026-12-10).
3. ✅ `replay --against <policy>` deferred to v0.2 (user decision 2026-12-10).

### Deferred
1. **macOS filesystem-denial auditing** via a filtered unified-log stream (`sandboxd` violation messages) on a background thread. Feasibility and cost to be measured in the macOS sandbox LLD (Batch 2).
2. **`replay --against <policy>`** (v0.2): re-evaluate past network and gating decisions under another policy. Possible because policy evaluation is pure.

## References

- HLD: `docs/high-level-design.md` — Approach §4–5, Goal 5, Key Design Decisions
- POL: resolved state dir, protected paths, `policy_hash`, provenance
- Producers: EGR, CRED, GATE, PROC, LNX, MAC
- Dependencies on Batch 2: LNX/MAC must block the agent from signalling the supervisor; LNX must deny path-based `truncate`
- RFC 8785 (JCS); ULID spec
