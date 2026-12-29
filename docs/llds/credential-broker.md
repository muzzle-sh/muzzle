# Credential Broker

**EARS prefix:** `CRED` · **Crate:** `sandbox-core` (model, substitution, scrubbing), platform crates (OS secret stores) · **HLD:** Approach §2; Goal 3; System Design → Components (credential broker)

## Context and Design Philosophy

The agent must be able to *use* the developer's API keys and tokens without ever *holding* them. This LLD owns:

- where real secrets come from (sources);
- which environment variables are stripped, and what placeholders replace them;
- the binding of each secret to its permitted destinations;
- denying requests that carry credentials muzzle didn't issue, on hosts where that matters;
- substituting or injecting the real value into outgoing requests;
- scrubbing real values and freshly minted tokens out of responses;
- registering secrets with the audit scrubber;
- warnings about secrets exposed outside muzzle's control (D2, agent credential files).

Guiding principles:

1. **The agent never holds a real value.** It never appears in the agent's environment or memory, in any file the agent can read, or in any response the agent receives.
2. **Destination-bound, headers only, verified TLS upstream only.** A real value is written only into **request headers** of requests that muzzle sends over **verified TLS** to a host matching the credential's **destinations**. Never into URLs, query strings or bodies. Never to a plaintext upstream. Never to any other host.
3. **Only muzzle's credentials reach guarded hosts.** On hosts where a credential is bound, and on the code-and-package hosts (EGR), a request authenticating with anything other than a muzzle placeholder is refused. An agent can't push or publish with an attacker's token.
4. **Fail closed.** A secret that can't be resolved is never silently skipped: the request it was needed for is denied.
5. **Off the critical path.** Secrets from slow sources (OS stores) are resolved on first use, on a worker thread, not at startup.

CRED depends on EGR's strict parsing and re-serialization: substitution is safe only because every request boundary is muzzle's own.

## Credential Model

`[[credentials]]` entries are allowed in the built-in, managed and user layers only (POL-PROJ-001):

```toml
[[credentials]]
name            = "github"
source          = "env:GITHUB_TOKEN"
placeholder_env = ["GITHUB_TOKEN", "GH_TOKEN"]
prefix          = ""                                    # optional, see Placeholders
destinations    = [
  { host = "github.com",     git_inject = { basic_user = "x-access-token" } },
  { host = "api.github.com", inject = { header = "Authorization", scheme = "bearer" } },
  "codeload.github.com",                                # uses the credential-level inject below
]
inject          = { header = "Authorization", scheme = "bearer" }   # default for string destinations
```

| Field | Rule |
|---|---|
| `name` | Required, unique across the resolved policy (POL-MERGE-003). LDH characters only. |
| `source` | Required. One of `env:<NAME>`, `file:<path>`, `os-store:<service>/<account>`. |
| `placeholder_env` | Optional list of environment variable names set in the agent's environment to this credential's placeholder. |
| `prefix` | Optional. Up to 16 characters from `[A-Za-z0-9_-]`, prepended to the placeholder for SDKs that check key prefixes. |
| `destinations` | Required, non-empty. Each element is a host pattern string, or a table `{ host, inject?, git_inject? }`. Hosts use the POL domain grammar. Wildcards are allowed in trusted layers. A wildcard on any public suffix, including a private-section one such as `*.githubusercontent.com`, is **rejected in every layer**: a credential must never go to shared hosting. |
| `inject` | Optional, at credential level or per destination. Either `{ header = "<Name>", scheme = "bearer" \| "token" \| "raw" }`, or `{ basic_user = "<user>" }` for HTTP Basic with the secret as the password. |
| `git_inject` | Optional, per destination. Same shapes as `inject`. Used instead of `inject` for git smart-HTTP requests: paths ending in `/info/refs` with a `service=git-upload-pack` or `service=git-receive-pack` query, `/git-upload-pack`, or `/git-receive-pack`. |

- **Implicit allows.** Every credential destination is added to `network.allow`. These implicit allows are listed with their credential in `policy.loaded`, in `muzzle policy explain`, and in muzzle's startup line: `muzzle: credentials: github → github.com, api.github.com, codeload.github.com`.
- **One injector per host.** At most one active credential may define `inject` or `git_inject` for a given host. A second one is a resolution error naming both credentials.
- **Request-signing schemes** (AWS SigV4, HMAC-signed webhooks, OAuth 1.0a) **can't be supported by substitution**, because the client signs with the secret itself. They are documented as unsupported in v1. The enterprise tier's short-lived credentials are the path for them.

### Built-in credential catalog

The built-in base layer ships entries for well-known variables, so common tools work with no configuration. **The built-in provider emits a catalog entry only when its source variable is present** in the launching environment. Absent variables produce no entry at all, so POL's merge needs no notion of conditional entries.

| Catalog `name` | `source` | `placeholder_env` | Destinations and injection | `prefix` |
|---|---|---|---|---|
| `anthropic` | `env:ANTHROPIC_API_KEY` | same | `api.anthropic.com` (no inject; clients send `x-api-key`) | `sk-ant-` |
| `anthropic-auth` | `env:ANTHROPIC_AUTH_TOKEN` | same | `api.anthropic.com` (no inject) | — |
| `claude-oauth` | `env:CLAUDE_CODE_OAUTH_TOKEN` | same | `api.anthropic.com` (no inject) | `sk-ant-oat01-` |
| `openai` | `env:OPENAI_API_KEY` | same | `api.openai.com` (no inject) | `sk-` |
| `github` | `env:GITHUB_TOKEN`, else `env:GH_TOKEN` | `GITHUB_TOKEN`, `GH_TOKEN` | `github.com` (git: Basic `x-access-token`); `api.github.com`, `uploads.github.com`, `codeload.github.com`, `raw.githubusercontent.com` (Bearer) | — |
| `gitlab` | `env:GITLAB_TOKEN` | same | `gitlab.com` (git: Basic `oauth2`; otherwise `PRIVATE-TOKEN` raw) | — |
| `npm` | `env:NPM_TOKEN` | same | `registry.npmjs.org` (Bearer) | — |
| `huggingface` | `env:HF_TOKEN` | same | `huggingface.co` (Bearer) | — |

- **Signed-URL asset hosts are never destinations.** `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, S3 and other CDN hosts serve pre-signed URLs. An added `Authorization` header breaks them, and they don't need it.
- **Agent subscription auth (B3-8).** Claude Code on macOS keeps its subscription OAuth token in the Keychain, which the sandbox blocks. The supported path is `claude setup-token`, then `muzzle secret set claude-oauth` (an `os-store:` source the user layer binds under the same name), or exporting `CLAUDE_CODE_OAUTH_TOKEN`. `muzzle init` walks subscription users through this (CLI LLD).
- The user layer may replace any catalog entry by `name`, for example to move the source to `os-store:` or to add a GitHub Enterprise host. Presets still contain no credentials (POL-FILE-007).

### Sources

| Source | Resolution | Notes |
|---|---|---|
| `env:<NAME>` | Read from muzzle's launching environment **at startup**, because stripping needs it. | See *Exposure warnings*. |
| `file:<path>` | Read on first use. | The path must be absolute and outside every `read`/`write` grant, or the agent could read it directly. It must be owned by the uid, not group- or world-readable, and not a symlink. A violation aborts session start. One trailing newline (LF or CRLF) is stripped. |
| `os-store:<service>/<account>` | Read on first use, on the resolver thread. macOS: a Keychain generic-password item (`SecItemCopyMatching`). Linux: Secret Service over D-Bus (`org.freedesktop.secrets`), by `service` and `account` attributes. | `muzzle secret set <name>` (CLI LLD) writes items in this format. On Linux without a Secret Service provider, the credential fails at first use with a clear error. |

- **Value validation.** A resolved value must be at least 8 bytes (shorter values can't be scrubbed reliably, AUD-SCRUB-002) and contain no control bytes (`0x00`–`0x1F`, `0x7F`). Control bytes could inject header lines. A value failing either check makes the credential unavailable, with reason `invalid_value`.
- **Resolver thread.** `file:` and `os-store:` sources are read on a dedicated thread, never on a proxy worker.
  - One resolution per credential is in flight at a time. Requests needing it wait for it, up to **30 s**.
  - If the wait expires, those requests are denied with `credential_unavailable`, while the resolution continues and serves later requests.
- **Keychain items that will show a dialog (macOS).** At session start, muzzle checks each active `os-store:` credential without any dialog, as `doctor` does (CLI-DOC-004). An item that exists but that this build can't read silently (an airlock-era `os-store:airlock/<name>` source, or a reinstall) will make macOS ask for the password on first use, which may come minutes later, while nobody is watching, and an agent tool call rarely waits 30 s.
  - The session start notice names it and the fix: `muzzle: <name>: macOS will ask for your password to read it (stored by another program); run muzzle secret set <name> to stop the prompts`.
  - In an interactive session, muzzle resolves those items **before the agent starts**, so the dialog appears while the developer is at the terminal launching the session. The agent waits for the answer, with no time limit. A refusal makes the credential unavailable as below.
  - In a non-interactive session, they resolve on first use as usual.
- **Resolution failure.** If a source is missing, empty, unreadable or invalid, or the OS store refuses (e.g. the user dismisses a Keychain prompt), the credential is **unavailable for the session**. Requests that need it get `403` (`credential_unavailable`, EGR), and `cred.withheld` is recorded once per credential. The 403 body reads `muzzle: credential <name> is unavailable for <host> (<reason>); run muzzle doctor at a terminal to see why`, so the agent's report points the developer at the one command that says which secret to re-store.
- **GitHub reads without the token.** When the credential bound to a GitHub host is unavailable, read requests to that host (`GET`/`HEAD`, a fetch or clone's `git-upload-pack`, a GraphQL query) are forwarded **without** any `Authorization` header instead of being denied, so public repositories and the public API keep working (at GitHub's anonymous rate limit). Writes are still denied with `credential_unavailable`. The agent's placeholder is never forwarded, and a foreign token is still refused (CRED-CHK-002).
- **Memory hygiene.** Real values are held in zeroize-on-drop buffers, locked with `mlock` where `RLIMIT_MEMLOCK` allows, and never logged. The supervisor is non-dumpable on Linux (LNX-SELF-001). On macOS it sets `RLIMIT_CORE` to 0.

## Environment Stripping and Placeholders

### Agent environment

At startup, CRED computes the agent's credential-related environment (PROC-SPAWN-009):

1. **Strip by source.** Remove every variable named by an active credential's `env:` source.
2. **Strip by value.** Remove every variable whose value contains the value of any active `env:` credential, whatever its name.
3. **Strip by heuristic.** Remove every variable that looks secret, by name or by value (*Secret heuristic*), unless its name is in `[env] pass` (user and managed layers only). `[env] pass` never exempts steps 1 and 2.
4. **Set placeholders.** Set each `placeholder_env` name to its credential's placeholder.
5. **Notice.** Print one stderr line listing stripped variables that have no binding: `muzzle: withheld 2 env vars with no credential binding: STRIPE_SECRET_KEY, DATABASE_URL (see muzzle.toml [env] pass)`.

### Secret heuristic

A variable is treated as secret when **any** of these holds:

- **Name words.** Its name, uppercased and split on `_`, contains a word from `TOKEN`, `TOKENS`, `SECRET`, `SECRETS`, `PASSWORD`, `PASSWD`, `PASSPHRASE`, `CREDENTIAL`, `CREDENTIALS`, `APIKEY` or `AUTH`, or its last word is `KEY`, `PAT` or `DSN`.
- **Known names:** `PGPASSWORD`, `MYSQL_PWD`, `REDISCLI_AUTH`, `DATABASE_URL`, `GOOGLE_APPLICATION_CREDENTIALS`.
- **Value shapes:**
  - a URL with a password in its userinfo;
  - a match of an audit token pattern (AUD-SCRUB-005);
  - a PEM `PRIVATE KEY` header.

Built-in exceptions, which are not secrets: `SSH_AUTH_SOCK`, `XAUTHORITY`, `GPG_AGENT_INFO`, `AUTH_SOCK`. Variables that are a catalog entry's `placeholder_env` aren't stripped by the heuristic: they are replaced with placeholders.

### Scrubbing muzzle's own environment

The real values of stripped variables also sit in **muzzle's own** initial environment block. On macOS any same-uid process, including a sandboxed one, can read that block via `KERN_PROCARGS2`. On Linux it is what `/proc/<pid>/environ` serves.

So after capturing the values, and before spawning anything, CRED overwrites each stripped secret value **in place** in that original block with zero bytes. It goes through the `environ` pointers, not the standard library's environment setters, which would allocate a copy and leave the original bytes behind. This runs while muzzle is still single-threaded. The macOS probe confirmed that overwritten bytes no longer appear in `KERN_PROCARGS2`.

### Placeholders

- **Format:** `<prefix>muzzle_<name>_<22 base62 chars>`.
- **Stable per (user, credential) (B3-7).** The 22 characters are the first 128 bits of `HMAC-SHA256(placeholder_key, name)`, base62-encoded. `placeholder_key` is a per-user 256-bit random key at `<state dir>/cred/placeholder.key` (mode `0600`, protected), created on first use. The same credential therefore gets the same placeholder in every session:
  - tools that remember an approved key (e.g. a custom-key approval in Claude Code) keep working;
  - SDKs that check key prefixes accept `prefix`.
- A placeholder grants nothing by itself: it becomes the real value only inside muzzle, for that credential's destinations, during a session. Leaking it is harmless.
- `muzzle secret reset-placeholders` replaces the key, which changes every placeholder from the next session on.
- Properties:
  - recognizably fake in logs;
  - long enough never to appear by accident;
  - no characters that need escaping in headers, URLs or JSON.

### Credential-bearing config files

Some tools keep secrets in the same file as ordinary settings: `gh`'s `hosts.yml` beside `config.yml`, Cargo's `config.toml` (a `token` key), Docker's `config.json` (`auths`, `credsStore`, `credHelpers`). The real file stays sealed at the kernel boundary (POL-PROT-001), and CRED never brokers it as a whole. When the sealed file makes the tool warn, crash or lose its settings, the CLI stages a session-private copy that carries none of the secret-bearing parts, and points the tool at it with the tool's own variable (`GH_CONFIG_DIR`, `CARGO_HOME`, `DOCKER_CONFIG`; CLI § Base layer). The rules:

- **Allowlist over denylist** where the format allows it: a staged copy keeps only keys known to be non-secret, so a key the tool adds later is dropped until reviewed. Docker's copy is rebuilt from an allowlist; Cargo's is copied only when no `token` or `credential-provider` key appears; `gh`'s secret file is never opened.
- **Read once by the supervisor**, without following symlinks and size-capped; the agent never gets a read grant on the original.
- **Key material stays behind**: files that are themselves secrets (Docker's `contexts/tls`, `hosts.yml`, `credentials.toml`) are never copied.
- **Discarded with `{tmp}`**: anything the agent writes there, a `docker login` included, never reaches the real file.

The secrets themselves are brokered only where muzzle sees the requests: `gh` and Cargo talk HTTPS through the proxy, so the github and registry credentials work through placeholders. Docker registry credentials are not brokered: the daemon pulls and pushes, over a socket muzzle doesn't proxy (Deferred 5).

## Request Handling (intercepted and TLS-originated requests)

EGR calls CRED twice per request: `check` before GATE evaluates it, and `substitute` after GATE allows it.

### Auth-carrying fields

These are:
- the headers `Authorization`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `Private-Token`, `Job-Token`, `X-GitHub-Token`, and every `inject.header` name in the resolved policy;
- the query parameters `access_token`, `private_token`, `token` and `api_key`.

### `check`: foreign-credential denial (B3-5)

A host is **auth-guarded** when it matches an active credential's destination, or is on the code-and-package host list (EGR).

On an auth-guarded host, each auth-carrying field must carry a placeholder of a credential bound to that host. Any field without one, including a placeholder of a credential bound elsewhere, is **foreign**. A request with a foreign field is denied with `403` (`foreign_credential`), recorded as `cred.withheld` with reason `foreign_credential`, and GATE is told so it can surface the event. A request with no auth-carrying fields passes `check`.

**Explaining the denial.** The agent may hide a `403` body, so the explanation goes two places:
- **The `403` body** names the bound credential, its source, and what to do.
- **The session-end summary** (CLI) lists every host that had foreign-credential denials, with the same hint.

The common case gets specific text. When `api.anthropic.com` is bound by the `anthropic` catalog entry (`ANTHROPIC_API_KEY`), the hint reads: `ANTHROPIC_API_KEY is bound in your environment, so subscription OAuth auth was blocked. Unset ANTHROPIC_API_KEY to use your Claude subscription, or run: claude setup-token && muzzle secret set claude-oauth`.

On other hosts, a placeholder in any field, header, URL or buffered body is left as is. It is forwarded unchanged, which is harmless, and recorded as `cred.withheld` with reason `destination_mismatch`, the signature of a prompt-injected exfiltration attempt. GATE is told.

`Cookie` headers are not treated as auth-carrying (documented residual).

### `substitute`

Runs only when the upstream connection is verified TLS (an intercepted `CONNECT`, or a TLS-originated `https://` forward request), the session isn't degraded, and the host matches a credential's destinations.

- **Placeholder substitution.** In each auth-carrying **header**, replace every occurrence of a bound credential's placeholder with its real value. For `Authorization: Basic <b64>`, decode, replace inside `user:password`, and re-encode.
- **Injection fallback.** If no auth-carrying header carried a placeholder, and the destination has an applicable injector (`git_inject` for git smart-HTTP requests, otherwise `inject`), add the header:
  - `bearer` → `Bearer <secret>`;
  - `token` → `token <secret>`;
  - `raw` → `<secret>`;
  - `basic_user` → `Basic b64(user:secret)`.

  Injection is skipped when the URL carries a pre-signature: query parameters `X-Amz-Signature`, `X-Goog-Signature`, `Signature` with `Expires`, or `sig` with `se`.
- **Query parameters are never substituted**, even on bound hosts. Neither are bodies. Recorded as `cred.withheld` with reason `position_not_header`.
- **Encoding.** On hosts with a bound credential, `Accept-Encoding` is rewritten to `identity`, and on WebSocket handshakes `Sec-WebSocket-Extensions` is removed, so responses can be scrubbed.
- **Record** `cred.inject` with the credential name, host and whether it was substituted or injected. Never the value.

**Plain HTTP** (absolute-form `http://` requests) never receives a real value. A bound credential's placeholder there is recorded as `cred.withheld` with reason `plaintext`.

**Degraded** (AUD-FAIL-003): no substitution and no injection. EGR already denies new requests. Any request that still reaches CRED is denied, with reason `audit_degraded`.

## Response Scrubbing (hosts with a bound credential)

An upstream could reflect a real credential back (echo endpoints, error pages quoting `Authorization`, introspection APIs), or hand the agent a **new** credential (`POST /user/…/tokens`, installation tokens). Responses from hosts matching an active credential's destinations are therefore scrubbed.

- **What is matched:**
  - each real value bound to that host, in the AUD-SCRUB-002 variant set (raw, base64 in all three alignments, hex, percent-encoded). Each match is replaced with the credential's placeholder, so a reflected value round-trips as the placeholder;
  - the audit token patterns (AUD-SCRUB-005) for newly minted tokens. Each match is replaced with `muzzle_redacted_<kind>`, which is JSON- and header-safe.
- **Where:** every response header value, the body, HTTP/1.1 trailers and HTTP/2 trailing headers, and on WebSocket connections every server-to-client data message. Client-to-server frames are copied unchanged.
- **Streaming.** A streaming matcher (Aho–Corasick over literal values and pattern prefixes, then bounded character-class runs) keeps state across chunk boundaries. It **holds back only the bytes of a partial match in progress**, at most the longest pattern's length. When no match is in progress, every byte is flushed at once, so streamed LLM responses (SSE) aren't delayed.
- **Length.** Whenever scrubbing is active on a response with a body, `Content-Length` is removed. HTTP/1.1 responses switch to chunked encoding (close-delimited for HTTP/1.0 clients). HTTP/2 responses carry no length. Responses to `HEAD` and `204`/`304` are untouched.
- **Compression.** If the upstream compresses despite `identity` being requested, `gzip`, `deflate` and `br` are decompressed in a stream before scrubbing. Brotli is limited to the standard 16 MiB window; large-window streams are refused. The body is forwarded uncompressed, without `Content-Encoding`. Any other content encoding gets `502` (`unscrubbable_encoding`).
- **WebSocket framing.** Data messages are scrubbed per message, across fragments, and re-framed with the new lengths. Without the extensions header, the server can't use per-message compression.
- **Limits (documented):** partial-content (`206`) responses are scrubbed independently, so a value split across two range requests isn't caught. Encodings outside the variant set aren't caught.

## Audit Integration

- **Redaction set (AUD-SCRUB-003).** When a real value is resolved (at startup for `env:`, at first use for the others), CRED registers it with the audit writer **before** forwarding the first request that uses it. The same applies to the EGR proxy token (via EGR), and to any refreshed value.
- **Events.** `cred.inject` and `cred.withheld` carry the credential name, destination host and reason, never values (AUD-EVT-007). Reasons: `credential_unavailable`, `invalid_value`, `destination_mismatch`, `foreign_credential`, `position_not_header`, `plaintext`, `audit_degraded`.

## Exposure Warnings

These are emitted as notices to the CLI after the agent is spawned, off the startup critical path, once per session each. The CLI prints them immediately in non-interactive sessions, and in the session-end summary in interactive ones (CLI):

- **`env:` sources on macOS (D2).** For every active `env:` credential, emit a warning. The value came from the developer's environment, so it is still in the launching shell's environment block, which any same-uid process can read via `KERN_PROCARGS2`, sandboxed or not. Example: `muzzle: GITHUB_TOKEN came from your shell environment; on macOS sandboxed processes can read it there. Store it with: muzzle secret set github`. Not printed on Linux, where the sandbox can't read other processes' environments (LNX-FS-006).
- **Ancestor environments (macOS, D2).** For `file:` and `os-store:` credentials, after first resolution, CRED walks muzzle's ancestors up to launchd, reads each environment, and warns if any contains the real value. This catches a token moved to the Keychain but still exported in `.zshrc`.
- **Agent credential files (B3-8).** If the resolved policy grants read access to a known agent credential file that exists (`~/.claude/.credentials.json`, `~/.codex/auth.json`), emit one warning. The agent's own login token is readable by the agent and is outside muzzle's protection in v1.
- Every warning is also recorded in `sandbox.applied` with credential names and file paths only. Each kind can be silenced in user config: `[warnings]` `env_credential`, `ancestor_env`, `agent_credential_files` (POL).

## Implementation Notes

- **Libraries:**
  - `aho-corasick` for the multi-pattern stream scrubber;
  - `flate2` and `brotli` for response decompression;
  - `zeroize` for real-value buffers.
- **Request order.** `gate::pipeline::evaluate` runs the foreign-credential check, GATE, then substitution, in that order (CRED-CHK-001, GATE-RULE-005). EGR reaches it through its request hook.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|----------|--------|------------------------|-----------|
| Where secrets go | Request headers only, verified-TLS upstream only, bound hosts only | Also URL, query or body | Headers are the standard auth carrier. URLs and bodies get logged, cached and reflected far more often. |
| Foreign credentials on guarded hosts | Denied | Allowed and audited | With a real token bound, an attacker's own token is the cleanest way to push project code to the attacker's repo. Denial is cheap where only muzzle's credentials should appear. |
| Injection per destination | `inject` / `git_inject` per host | One injector per credential | GitHub's git endpoint needs Basic, its API Bearer, and GitLab serves both from one host. |
| Placeholders | Stable per (user, credential), keyed HMAC, optional prefix | Random per session | Tools that remember an approved key keep working, and SDK prefix checks pass. A placeholder grants nothing outside muzzle. |
| Response scrubbing | Real values + token patterns; streaming with minimal holdback | Real values only; fixed holdback | Freshly minted tokens would otherwise reach the agent. A fixed holdback stalls streaming LLM responses. |
| Built-in catalog | Built-in base, emitted only when the variable exists | In presets; no catalog | Works with no configuration for common tools. Presets stay credential-free. POL needs no conditional-entry concept. |
| Unbound secret-like env vars | Stripped by name, value and shape; `[env] pass` to keep | Pass through | Fail closed: an unbound token in the agent's environment is exactly what muzzle exists to prevent. |
| muzzle's own environment | Overwrite secret bytes in place before spawning | Leave it | On macOS it is readable by the sandboxed agent. |
| Resolution timing | `env:` at startup; others on first use, on a resolver thread | All at startup | OS-store reads can take tens of ms or show a dialog. |
| Tool config files that mix settings and secrets | Original sealed; the CLI stages a sanitized session copy (allowlisted keys) | Read exception on the file; leave the tool broken; parse and broker each secret | A read exception hands the agent the secret; staging fixes the false denial while the real file stays sealed. |
| Signing schemes | Unsupported in v1 | Proxy-side re-signing | Needs per-API request semantics (SigV4 canonical requests, payload hashing). Enterprise-grade work. |

## Open Questions & Future Decisions

### Resolved
1. ✅ Foreign-credential denial (B3-5), stable placeholders with prefixes (B3-7), subscription OAuth via `CLAUDE_CODE_OAUTH_TOKEN` and agent credential files out of scope with a warning (B3-8). All decided 2026-12-10.

### Gated checks
Results (2026-12-10, macOS 15 (Darwin 24.6, arm64), against a local TLS fixture signed by a test CA; Claude Code 2.1.341):
- **Keychain under Seatbelt: confirmed.** Claude Code keeps its subscription login in the login-keychain item `Claude Code-credentials` (no `~/.claude/.credentials.json`). With securityd lookups denied, as MAC denies them, the item can't be read. The `init` walkthrough (`claude setup-token` → `muzzle secret set claude-oauth`) is required.
- **Placeholder prefixes: accepted.** `ANTHROPIC_API_KEY=sk-ant-muzzle_…` is sent unchanged as `x-api-key`, and `CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-muzzle_…` as `Authorization: Bearer`. Neither is validated locally.

Still open (before Phase 5 CRED tests):
- github.com git smart-HTTP accepting Bearer versus Basic (needs a real token).
- Claude Code's custom-key approval keyed on the key value (interactive only; the `customApiKeyResponses` field exists in 2.1.341).

### Cascade obligations
- CLI (Batch 4): `muzzle secret set|reset-placeholders`; the `init` subscription-auth walkthrough.

### Deferred
1. Query-parameter injection (`?key=`) for APIs that require it.
2. Command sources (`cmd:op read …`) for 1Password and similar CLIs.
3. Short-lived token vending (enterprise).
4. Mediating agents' own credential files.
5. Docker registry credentials (the daemon authenticates with what the client sends in `X-Registry-Auth` over the Docker socket, which EGR doesn't see).

## References

- HLD: Approach §2; Goal 3; macOS gap mitigations
- POL: `[[credentials]]` shape, `[env]`, `[warnings]`, POL-PROJ-001, POL-MERGE-003, POL-FILE-007
- EGR: interception, strict parsing, code-and-package hosts, `credential_unavailable` responses
- GATE: `destination_mismatch` and `foreign_credential` notifications
- AUD: AUD-SCRUB-002/003/005, AUD-EVT-007, AUD-FAIL-003
- MAC: Platform Differences (environment exposure); LNX-FS-006
- PROC: PROC-SPAWN-009
