# Audit & Replay — EARS Specs

**LLD:** `docs/llds/audit-replay.md` · **Prefix:** `AUD`

Terms used throughout:
- **Session log**: the local JSON Lines file for one session.
- **Seal**: the final record, either `session.end` or `session.abort`.
- **Degraded**: the irreversible session state entered when a required sink fails.

## Record Envelope

- [x] **AUD-REC-001**: The system shall write each session log as JSON Lines. Each line shall be the RFC 8785 (JCS) canonical serialization of exactly one record.
- [x] **AUD-REC-002**: Each audit record shall contain the fields `v`, `seq`, `ev_ns`, `ts`, `type`, `data`, `prev` and `hash`.
- [x] **AUD-REC-003**: The audit writer shall assign `seq` values that start at 0 and increase by 1 per record, with no gaps, in the order records arrive at the writer.
- [x] **AUD-REC-004**: Event producers shall stamp `ev_ns` with the nanoseconds since session start at which the event occurred, on a monotonic clock that keeps counting while the machine sleeps (`CLOCK_MONOTONIC` on macOS, `CLOCK_BOOTTIME` on Linux). The system shall derive `ts` (RFC 3339, nanosecond precision, UTC) from the session's start wall-clock time plus `ev_ns`.
- [x] **AUD-REC-005**: The system shall encode every unsigned 64-bit value in an audit record as a decimal string.
- [x] **AUD-REC-006**: The system shall compute each record's `hash` as SHA-256 over the raw 32 bytes of `prev` concatenated with the JCS serialization of the record without its `hash` field. Record 0's `prev` shall be a 32-byte random session nonce.
- [x] **AUD-REC-007**: The system shall encode a byte string that is not valid UTF-8 as an object `{"b64": "<standard base64>"}` in place of a JSON string.
- [x] **AUD-REC-008**: After scrubbing (AUD-SCRUB-001), the system shall truncate any audit string field longer than 4 KiB to at most 4 KiB, cut on a UTF-8 character boundary and followed by the suffix `…[+N bytes]`, where N is the number of bytes removed. It shall cap a record's total argv content at 16 KiB.

## Events

- [x] **AUD-EVT-001**: The first record of every session log shall be `session.start`. It shall contain:
  - the session id, muzzle version, and OS, architecture and kernel;
  - the kernel features detected and the protections in force;
  - the project root, the scrubbed argv, and the provider ids;
  - `policy_hash` when policy resolution succeeded.
- [x] **AUD-EVT-002**: Where `--unsafe-no-kernel-sandbox` is in effect, `session.start` shall record `protection: "unprotected"` and list each protection that is disabled. Otherwise it shall record `protection: "kernel"`.
- [x] **AUD-EVT-003**: `session.start` shall record the audit coverage that applies on the host platform: which denial kinds (network, direct connect, filesystem, credential, gating) are observable.
- [x] **AUD-EVT-004**: When a session's agent has exited and cleanup is complete, the system shall write `session.end` as the final record. It shall carry the exit code, duration, the pre-spawn setup time (`setup_ns`, when the agent was spawned), counts of the events received from producers by type and decision (each event in a coalesced run counted individually; events without a decision counted under `none`), and suppressed counts by type and decision.
- [x] **AUD-EVT-005**: When a session aborts before the agent is spawned, the system shall still write a session log containing `session.start` and a final `session.abort`. `session.start` shall omit `policy_hash` if resolution failed. `session.abort` shall carry a reason code (`policy_untrusted`, `policy_invalid`, `kernel_unsupported`, `integrity_check_failed`, `sink_open_failed`, `guard_unavailable`, or `user_cancelled`) and the error detail.
- [x] **AUD-EVT-006**: In `net.request` records, the system shall omit URL userinfo and record query parameter names without their values.
- [x] **AUD-EVT-007**: `cred.inject` and `cred.withheld` records shall contain the credential name and the destination host, and shall never contain a credential value.
- [x] **AUD-EVT-008**: The audit event schema shall define these record types: `session.start`, `policy.loaded`, `sandbox.applied`, `net.connect`, `net.request`, `dns.resolve`, `cred.inject`, `cred.withheld`, `gate.decision`, `guard.quarantine`, `guard.revert`, `guard.restored`, `guard.review`, `policy.persisted`, `proc.exit`, `proc.cleanup`, `sandbox.violation`, `audit.coalesced`, `audit.cap_reached`, `audit.degraded`, `session.end`, `session.abort`, `dash.connected`, `dash.disconnected`, `dash.refused`, `session.renamed`, `attach.started`, `attach.ended`, `session.stopped`.
- [x] **AUD-EVT-009**: `guard.quarantine`, `guard.revert`, `guard.restored` and `guard.review` records shall identify files by path and hash, and config entries by key name. They shall never contain file content or config values.

## Seal Anchoring

- [x] **AUD-ANCHOR-001**: When a session log is sealed, the system shall print one line to stderr containing the session id and a prefix of the final record's hash.
- [x] **AUD-ANCHOR-002**: When a session log is sealed or its seal fails, the system shall append an entry to `<state dir>/sessions/index.jsonl`. The entry shall contain the session id, start time, end time, status (`sealed`, `aborted`, or `seal_failed`), the final hash, and the session's name and description (DASH-NAME-005). Each entry shall be appended as one complete line in a single `O_APPEND` write, so entries from concurrent sessions never interleave.

## Writer

- [x] **AUD-WR-001**: A single audit writer thread shall assign `seq`, apply the scrubber, compute the chain, and deliver records to every sink.
- [x] **AUD-WR-002**: The system shall deliver events from producers to the audit writer through a bounded queue of 4096 records. A producer shall wait at most 250 ms to enqueue.
- [x] **AUD-WR-003**: If a producer cannot enqueue an audit event within 250 ms, then the system shall enter the degraded state and deny the action that produced the event.
- [x] **AUD-WR-004**: On each wakeup, the audit writer shall hand every record it dequeued to each sink before sleeping again. The local file sink shall write those records with a single `write(2)` per wakeup, and shall not hold records in userspace buffers across wakeups.
- [x] **AUD-WR-005**: While unsynced records exist, the local file sink shall make the session log durable (`sync_all`, using `F_FULLFSYNC` on macOS) at most once per second. It shall always do so when writing the seal.
- [x] **AUD-WR-006**: When the local file sink creates a session log file, it shall `fsync` the sessions directory.
- [x] **AUD-WR-007**: If a single write or durability call to a required sink takes longer than 2 s, then the system shall treat that sink as failed.

## Flood Control

- [x] **AUD-FLOOD-001**: The audit writer shall collapse a run of two or more consecutive denied events with the same `type`, destination and decision, each within 1 s (by `ev_ns`) of the run's first event, into one `audit.coalesced` record carrying the `type`, destination, decision, `count`, `first_ev_ns` and `last_ev_ns`. A run of one event shall be written as that event's own record.
- [x] **AUD-FLOOD-004**: The audit writer shall close an open run, writing it per AUD-FLOOD-001, before handling any non-matching event, before `audit.cap_reached`, before the seal, and at the latest 1 s after dequeuing the run's first event.
- [x] **AUD-FLOOD-002**: When writing a record would make a session log exceed 100 MiB, the audit writer shall write one `audit.cap_reached` record. From then on it shall write only seal and `audit.degraded` records, and shall count every other event by type and decision.
- [x] **AUD-FLOOD-003**: The system shall include the suppressed-event counts accumulated under AUD-FLOOD-002 in the seal record's data, chained like every other record.

## Scrubber

- [x] **AUD-SCRUB-001**: The audit writer shall pass every string field of every record through the scrubber before computing that record's hash.
- [x] **AUD-SCRUB-002**: For each credential value of at least 8 bytes registered by the credential broker (CRED), the scrubber shall match all of these forms:
  - the raw value;
  - standard and URL-safe base64 at all three byte alignments, with alignment-dependent edge characters trimmed;
  - lowercase and uppercase hex;
  - the value's UTF-8 bytes with any of them percent-encoded, in lowercase or uppercase hex (so `%C3%A4` for `ä`, and RFC 3986 unreserved characters either encoded or not);
  - the value with any of its characters written as a JSON escape: `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, or `\uXXXX` in either hex case, including surrogate pairs for characters outside the BMP.
- [x] **AUD-SCRUB-003**: When the credential broker registers an additional credential value during a session, the scrubber shall apply it to every record processed afterward. The redaction set shall never shrink during a session.
- [x] **AUD-SCRUB-004**: The scrubber shall replace each match of a registered credential value form with `[REDACTED:<credential-name>]`.
- [x] **AUD-SCRUB-005**: The scrubber shall detect these token formats in any string field, including URL paths and argv, and replace each match with `[REDACTED:pattern:<kind>]`:
  - GitHub tokens (`ghp_`, `gho_`, `github_pat_`);
  - `sk-` and `sk-ant-` API keys;
  - AWS access key ids (`AKIA…`);
  - Slack tokens (`xox[abpr]-`);
  - JWTs;
  - PEM private-key blocks;
  - Slack webhook paths;
  - Telegram bot-token paths.
- [x] **AUD-SCRUB-006**: In recorded argv, the scrubber shall redact the value following any flag whose name contains `token`, `key`, `secret`, `passw`, `auth` or `cred` (as a separate argument or after `=`), and the value of any `NAME=VALUE` argument whose `NAME` contains one of those substrings.

## Sinks

- [x] **AUD-SINK-001**: The system shall deliver audit records to sinks implementing the `AuditSink` trait (`id`, `required`, `open`, `write`, `close`). Sinks receive records that are already scrubbed and chained.
- [x] **AUD-SINK-002**: Every session shall include the local file sink, and the local file sink shall be required.
- [x] **AUD-SINK-003**: The system shall accept additional `AuditSink` implementations supplied in the sink list at construction. Each shall receive the same `SealedRecord` bytes as the local file sink, without changes to `sandbox-core` code.

## Failure Semantics

- [x] **AUD-FAIL-001**: If a required sink fails to open, then the system shall abort the session before spawning the agent, and shall write `session.abort` with reason `sink_open_failed` to every sink that opened.
- [x] **AUD-FAIL-002**: If a required sink fails after the session has started, then the system shall do all of the following:
  - stop writing to that sink;
  - write an `audit.degraded` record to every remaining working sink;
  - enter the degraded state, which shall not be exited for the rest of the session.
- [x] **AUD-FAIL-003**: While the session is degraded, no enforcement component shall make a new permissive decision: no new egress, no new `connect()`, no credential injection, and no gated action allowed. Each enforcement component specifies its concrete degraded-state behavior in its own specs, citing AUD-FAIL-003. Those components are the egress proxy (EGR), the Linux connect supervisor (LNX), the credential broker (CRED), and action gating (GATE).
- [x] **AUD-FAIL-004**: While the session is degraded, the system shall not terminate the agent process tree because of the audit failure.
- [x] **AUD-FAIL-005**: When the session enters the degraded state, the system shall print one notice to the developer's terminal. The notice shall name the failed sink and give the count of records that were queued but not persisted to it.
- [x] **AUD-FAIL-006**: If an optional sink fails, then the system shall stop writing to that sink for the rest of the session, write an `audit.degraded` record to the remaining sinks, and not enter the degraded state.
- [x] **AUD-FAIL-007**: If writing or making durable the seal fails on the local file sink, then the system shall print an error to stderr and record the session's index status as `seal_failed`.

## Storage and Retention

- [x] **AUD-STORE-001**: The local file sink shall store each session log at `<state dir>/sessions/<session-id>.jsonl`, where `<session-id>` is a ULID.
- [x] **AUD-STORE-002**: If the sessions directory is not owned by the current uid, has a mode other than `0700`, or is a symlink, then the system shall abort session start with reason `integrity_check_failed`.
- [x] **AUD-STORE-003**: The local file sink shall create each session log with exclusive creation, without following symlinks, and with mode `0600`.
- [x] **AUD-STORE-004**: While a session is running, the system shall hold an exclusive advisory lock on that session's log file.
- [x] **AUD-STORE-005**: Commands that take a session id shall accept any prefix that matches exactly one session. They shall also accept the alias `last`, meaning the session with the most recent start time.
- [x] **AUD-STORE-006**: When pruning, the system shall delete sessions older than 30 days, and then the oldest sessions while the sessions directory exceeds 1 GiB. It shall never delete any of the 20 most recent sessions or any session younger than 7 days.
- [x] **AUD-STORE-007**: The system shall determine a session's age for pruning from its ULID timestamp, not from file metadata.
- [x] **AUD-STORE-008**: The system shall prune only after the current session's seal is written, while holding the sessions-directory prune lock, and shall skip any session log locked by a running session.
- [x] **AUD-STORE-009**: Where the user config's `[audit]` table sets retention limits (`retention_days`, `retention_sessions`, `retention_max_bytes`), the system shall apply them. It shall never lower the floor below 20 sessions and 7 days.

## Replay

- [x] **AUD-REPLAY-001**: When `muzzle replay` is given a session, the system shall verify the log's chain before rendering. It shall display one status in a header: intact and sealed, unsealed, in progress (the log is locked by a running session; the records written so far are still rendered), or broken at a given `seq`.
- [x] **AUD-REPLAY-002**: If `muzzle replay` finds a broken chain, then the system shall still render all records and mark every record after the break as unverified.
- [x] **AUD-REPLAY-003**: `muzzle replay` shall support filtering records by type (`--type`), by denied decisions (`--denied`), and by start time (`--since`). `--since` shall accept an RFC 3339 timestamp or a relative duration (`<n>s`, `<n>m`, `<n>h`, `<n>d`, counted back from now), and shall reject any other value with a usage error.
- [x] **AUD-REPLAY-004**: When rendering audit content to a terminal, the system shall display C0 and C1 control characters, bidi-override characters and zero-width characters as visible escapes.

## Verify

- [x] **AUD-VERIFY-001**: `muzzle verify` shall exit with one of these codes:
  - 0 when the log is intact and sealed;
  - 1 when the chain is broken;
  - 2 when the log is unsealed;
  - 3 when the log is locked by a running session;
  - 4 on a usage error, an I/O error, a missing file, or an unparseable header.
- [x] **AUD-VERIFY-002**: When a log is both broken and unsealed, `muzzle verify` shall report it as broken. It shall treat a partial final line as unsealed.
- [x] **AUD-VERIFY-003**: The audit verifier shall treat as broken any line that contains duplicate JSON keys or is not byte-identical to its own JCS serialization.
- [x] **AUD-VERIFY-004**: The audit verifier shall check chain integrity without validating record payloads against any event schema version.

## Export

- [x] **AUD-EXPORT-001**: `muzzle export` shall produce JSONL by default, or Markdown with `--format md`. In Markdown output, all record content shall appear inside fenced code blocks.
- [x] **AUD-EXPORT-002**: By default, `muzzle export` shall apply these replacements in order, matching only on path-component or word boundaries:
  1. the project root becomes `{project}`;
  2. the home directory becomes `~`;
  3. the username becomes `<user>`.
- [x] **AUD-EXPORT-003**: Where `--redact-hosts` is given, `muzzle export` shall replace these with pseudonyms (`host-N` for hostnames, `ip-N` for addresses, `path-N` for unix paths):
  - hostnames under no public suffix;
  - hostnames under the user config's `[audit] internal_domains`;
  - RFC 1918, ULA and link-local addresses;
  - unix paths under home.

  Pseudonyms shall be numbered from 1 in first-seen order within one export, separately for each kind. The same value shall get the same pseudonym throughout one export. The mapping shall never be stored or written.
- [x] **AUD-EXPORT-004**: `muzzle export` shall re-apply the scrubber's pattern detectors and structural rules (AUD-SCRUB-005, AUD-SCRUB-006, AUD-EVT-006) to every exported record.
- [x] **AUD-EXPORT-005**: If the source log is broken or unsealed, then `muzzle export` shall refuse unless `--force` is given. With `--force`, it shall state the source's verification status in the export header and, for Markdown, at the top of the output.
- [x] **AUD-EXPORT-006**: `muzzle export` shall chain the exported records with a new nonce. The export header shall carry the source log's final hash and verification status.

## Performance

- [x] **AUD-PERF-001**: Enqueuing an audit event shall add at most 5 µs at p99 to the producer's critical path on the reference benchmark hardware, while the writer is keeping up.
