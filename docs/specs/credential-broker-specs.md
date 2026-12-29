# Credential Broker — EARS Specs

**LLD:** `docs/llds/credential-broker.md` · **Prefix:** `CRED`

Terms used throughout:
- **Active credential**: a `[[credentials]]` entry in the resolved policy.
- **Real value**: a credential's secret, as resolved from its source.
- **Bound host**: a host matching an active credential's `destinations`.
- **Auth-guarded host**: a bound host, or a code-and-package host (EGR).
- **Auth-carrying fields**: the request headers `Authorization`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `Private-Token`, `Job-Token`, `X-GitHub-Token` and every `inject.header` name in the resolved policy, plus the query parameters `access_token`, `private_token`, `token` and `api_key`.
- **Git smart-HTTP request**: a request whose path ends in `/info/refs` with query `service=git-upload-pack` or `service=git-receive-pack`, or ends in `/git-upload-pack` or `/git-receive-pack`.

## Credential Model

- [x] **CRED-MOD-001**: The system shall accept `[[credentials]]` entries with `name`, `source`, `placeholder_env`, `prefix`, `destinations` and `inject`, where each `destinations` element is a host pattern string or a table with `host` and optional `inject` and `git_inject`.
- [x] **CRED-MOD-002**: The system shall add every active credential's destination hosts to `network.allow`, and list them with their credential name in `policy.loaded`, in `muzzle policy explain`, and in the startup line.
- [x] **CRED-MOD-003**: If more than one active credential defines `inject` or `git_inject` applicable to the same host, then the system shall abort session start with an error naming both credentials.
- [x] **CRED-MOD-004**: The system shall reject a `prefix` longer than 16 characters or containing characters outside `[A-Za-z0-9_-]`.

## Built-in Catalog

- [x] **CRED-CAT-001**: The built-in catalog shall define these entries, each emitted only when its source variable is present (POL-PROV-007):

  | name | source | placeholder_env | destinations and injection | prefix |
  |---|---|---|---|---|
  | `anthropic` | `env:ANTHROPIC_API_KEY` | `ANTHROPIC_API_KEY` | `api.anthropic.com`, no inject | `sk-ant-` |
  | `anthropic-auth` | `env:ANTHROPIC_AUTH_TOKEN` | `ANTHROPIC_AUTH_TOKEN` | `api.anthropic.com`, no inject | none |
  | `claude-oauth` | `env:CLAUDE_CODE_OAUTH_TOKEN` | `CLAUDE_CODE_OAUTH_TOKEN` | `api.anthropic.com`, no inject | `sk-ant-oat01-` |
  | `openai` | `env:OPENAI_API_KEY` | `OPENAI_API_KEY` | `api.openai.com`, no inject | `sk-` |
  | `github` | `env:GITHUB_TOKEN`, else `env:GH_TOKEN` | `GITHUB_TOKEN`, `GH_TOKEN` | `github.com` with `git_inject` Basic user `x-access-token`; `api.github.com`, `uploads.github.com`, `codeload.github.com`, `raw.githubusercontent.com` with Bearer `inject` | none |
  | `gitlab` | `env:GITLAB_TOKEN` | `GITLAB_TOKEN` | `gitlab.com` with `git_inject` Basic user `oauth2` and `inject` header `PRIVATE-TOKEN` raw | none |
  | `npm` | `env:NPM_TOKEN` | `NPM_TOKEN` | `registry.npmjs.org`, Bearer `inject` | none |
  | `huggingface` | `env:HF_TOKEN` | `HF_TOKEN` | `huggingface.co`, Bearer `inject` | none |

## Sources

- [x] **CRED-SRC-001**: The system shall read `env:` sources from muzzle's launching environment at session start.
- [x] **CRED-SRC-002**: If a `file:` source path is relative, lies inside a `read` or `write` grant, is not owned by the current uid, is group- or world-readable, or is a symlink, then the system shall abort session start with an error naming the path and the failed check.
- [x] **CRED-SRC-003**: Except as CRED-SRC-012 requires, the system shall read `file:` and `os-store:` sources on first use, on a dedicated resolver thread, and never on a proxy worker thread.
- [x] **CRED-SRC-004**: While a credential's resolution is in progress, the system shall make requests that need it wait for at most 30 s. If the wait expires, then the system shall deny those requests with `credential_unavailable`, and let the resolution continue for later requests.
- [x] **CRED-SRC-005**: The system shall resolve `os-store:<service>/<account>` from a Keychain generic-password item on macOS, and from the Secret Service (`org.freedesktop.secrets`) by `service` and `account` attributes on Linux.
- [x] **CRED-SRC-006**: When reading a `file:` source, the system shall strip one trailing LF or CRLF.
- [x] **CRED-SRC-007**: If a resolved value is shorter than 8 bytes or contains a byte in `0x00`–`0x1F` or `0x7F`, then the system shall treat the credential as unavailable with reason `invalid_value`.
- [x] **CRED-SRC-008**: If a credential's source is missing, empty, unreadable or invalid, or the OS store refuses access, then the system shall treat the credential as unavailable for the rest of the session, deny every request needing it with `403` reason `credential_unavailable` and a body ending `run muzzle doctor at a terminal to see why`, and record `cred.withheld` once for that credential.
- [x] **CRED-SRC-010**: If the credential bound to a GitHub host is unavailable (CRED-SRC-008), then for a read request to that host (`GET` or `HEAD`, `git-upload-pack`, or a GraphQL operation classified as a query) the system shall remove every `Authorization` header and forward the request, instead of denying it.
- [x] **CRED-SRC-011**: On macOS, at session start, the system shall check each active `os-store:` credential without showing any OS dialog, and for each item that exists but this build can't read silently, emit the notice `muzzle: <name>: macOS will ask for your password to read it (stored by another program); run muzzle secret set <name> to stop the prompts`.
- [x] **CRED-SRC-012**: On macOS, in an interactive session, the system shall resolve each credential found by CRED-SRC-011 before the agent starts, waiting for the developer's answer to the dialog without a time limit.
- [x] **CRED-SRC-009**: The system shall hold real values in buffers zeroed on drop, lock them in memory where `RLIMIT_MEMLOCK` allows, and on macOS set `RLIMIT_CORE` to 0.

## Agent Environment

- [x] **CRED-ENV-001**: The system shall remove from the agent's environment every variable named by an active credential's `env:` source.
- [x] **CRED-ENV-002**: The system shall remove from the agent's environment every variable whose value contains the real value of an active `env:` credential.
- [x] **CRED-ENV-003**: The system shall remove from the agent's environment every variable that matches the secret heuristic (CRED-ENV-004), unless its name is listed in `[env] pass` or is a `placeholder_env` name of an active credential.
- [x] **CRED-ENV-004**: The secret heuristic shall match a variable when any of these holds:
  - its name, uppercased and split on `_`, contains a word from `TOKEN`, `TOKENS`, `SECRET`, `SECRETS`, `PASSWORD`, `PASSWD`, `PASSPHRASE`, `CREDENTIAL`, `CREDENTIALS`, `APIKEY` or `AUTH`, or its last word is `KEY`, `PAT` or `DSN`;
  - its name is `PGPASSWORD`, `MYSQL_PWD`, `REDISCLI_AUTH`, `DATABASE_URL` or `GOOGLE_APPLICATION_CREDENTIALS`;
  - its value is a URL with a password in its userinfo, matches an audit token pattern (AUD-SCRUB-005), or contains a PEM `PRIVATE KEY` header.

  It shall not match `SSH_AUTH_SOCK`, `XAUTHORITY`, `GPG_AGENT_INFO` or `AUTH_SOCK`.
- [x] **CRED-ENV-005**: The system shall set each `placeholder_env` variable of each active credential to that credential's placeholder in the agent's environment.
- [x] **CRED-ENV-006**: When variables were removed by CRED-ENV-003 without a credential binding, the system shall print one stderr line naming them and `[env] pass`.
- [x] **CRED-ENV-007**: Before spawning any process, and while muzzle is single-threaded, the system shall overwrite with zero bytes, in place in muzzle's original environment block, the value of every variable removed by CRED-ENV-001 to CRED-ENV-003. It shall not use environment setters that copy the block.

## Credential-Bearing Config Files

- [x] **CRED-CFG-001**: Where the system stages a session copy of a tool's config from a directory that holds a protected path (`GH_CONFIG_DIR`, `CARGO_HOME`, `DOCKER_CONFIG`; CLI-BASE-002, CLI-BASE-008, CLI-BASE-013 to CLI-BASE-019), it shall read the source in the supervisor before the agent starts, shall not grant the agent read on any protected path to do so, and shall write the copy only under `{tmp}`.
- [x] **CRED-CFG-002**: No staged session config shall contain Docker's `auths`, `credsStore`, `credHelpers`, `HttpHeaders` or `proxies`, any file from Docker's `contexts/tls`, `gh`'s `hosts.yml`, or Cargo's `credentials.toml` or `credentials`.

## Placeholders

- [x] **CRED-PH-001**: The system shall form each credential's placeholder as `<prefix>muzzle_<name>_<s>`, where `<s>` is the first 128 bits of HMAC-SHA256 over the credential name, keyed with the user's placeholder key, encoded as 22 base62 characters.
- [x] **CRED-PH-002**: When no placeholder key exists, the system shall create a 256-bit random key at `<state dir>/cred/placeholder.key` with mode `0600`.
- [x] **CRED-PH-003**: When `muzzle secret reset-placeholders` runs, the system shall replace the placeholder key with a new random key.

## Foreign-Credential Check

- [x] **CRED-CHK-001**: The system shall run the foreign-credential check on each intercepted request before GATE evaluates it.
- [x] **CRED-CHK-002**: If a request to an auth-guarded host has an auth-carrying field whose value does not contain the placeholder of a credential bound to that host, then the system shall deny it with `403` reason `foreign_credential`, record `cred.withheld` with that reason, and notify GATE.
- [x] **CRED-CHK-003**: When a request to a host that is not auth-guarded contains an active credential's placeholder in a header, the URL, or a buffered body, the system shall forward it without substitution, record `cred.withheld` with reason `destination_mismatch`, and notify GATE.
- [x] **CRED-CHK-004**: The `403` body of a `foreign_credential` denial shall name the credential bound to the host and its source, and state how to use a different credential. When the host is `api.anthropic.com` and the bound credential is the `anthropic` catalog entry, the body shall state that `ANTHROPIC_API_KEY` is bound so subscription OAuth was blocked, and that unsetting `ANTHROPIC_API_KEY`, or running `claude setup-token` then `muzzle secret set claude-oauth`, restores subscription use.
- [x] **CRED-CHK-005**: The system shall report every host with `foreign_credential` denials, and the hint from CRED-CHK-004, to the CLI's session-end summary.

## Substitution and Injection

- [x] **CRED-SUB-001**: The system shall substitute or inject a real value only into a request sent over verified TLS (EGR-TLS-004) to a host bound to that credential, and only while the session is not degraded.
- [x] **CRED-SUB-002**: In each auth-carrying header of such a request, the system shall replace every occurrence of a bound credential's placeholder with its real value. For `Authorization: Basic`, it shall decode the credentials, replace within them, and re-encode.
- [x] **CRED-SUB-003**: When no auth-carrying header of such a request carried a placeholder, and the destination has an injector, the system shall add the injected header, using `git_inject` for git smart-HTTP requests and `inject` otherwise: `Bearer <secret>`, `token <secret>`, `<secret>`, or `Basic` of `<user>:<secret>`.
- [x] **CRED-SUB-004**: The system shall not inject when the request URL carries `X-Amz-Signature`, `X-Goog-Signature`, `Signature` together with `Expires`, or `sig` together with `se` query parameters.
- [x] **CRED-SUB-005**: The system shall never substitute placeholders in URLs, query parameters or bodies. When a bound credential's placeholder appears there, it shall record `cred.withheld` with reason `position_not_header`.
- [x] **CRED-SUB-006**: The system shall never place a real value in a plaintext request. When a bound credential's placeholder appears in an absolute-form `http://` request, it shall record `cred.withheld` with reason `plaintext`.
- [x] **CRED-SUB-007**: On requests to a host with a bound credential, the system shall rewrite `Accept-Encoding` to `identity` and remove `Sec-WebSocket-Extensions`.
- [x] **CRED-SUB-008**: When the system substitutes or injects a credential, it shall record `cred.inject` with the credential name, host, and whether it substituted or injected, and without the value.
- [x] **CRED-SUB-009**: While the session is degraded, the system shall deny any request that reaches the credential broker with reason `audit_degraded`, without substituting or injecting (AUD-FAIL-003).

## Response Scrubbing

- [x] **CRED-SCR-001**: In responses from a host with a bound credential, the system shall replace each occurrence of that host's real values, in every AUD-SCRUB-002 form, with the credential's placeholder.
- [x] **CRED-SCR-002**: In responses from a host with a bound credential, the system shall replace each match of an audit token pattern (AUD-SCRUB-005) with `muzzle_redacted_<kind>`.
- [x] **CRED-SCR-003**: The system shall apply CRED-SCR-001 and CRED-SCR-002 to response header values, bodies, trailers, and server-to-client WebSocket data messages, and shall copy client-to-server WebSocket frames unchanged.
- [x] **CRED-SCR-004**: While scrubbing a stream, the system shall hold back only the bytes of a partial match in progress, never more than the longest pattern's length, and shall forward all other bytes without delay.
- [x] **CRED-SCR-005**: When scrubbing a response with a body, the system shall remove `Content-Length`, use chunked encoding for HTTP/1.1 clients and close-delimited bodies for HTTP/1.0 clients, and send no length on HTTP/2. It shall leave responses to `HEAD` and `204`/`304` responses unchanged.
- [x] **CRED-SCR-006**: When a scrubbed response is encoded with `gzip`, `deflate` or `br`, the system shall decompress it in a stream before scrubbing, limit Brotli to a 16 MiB window, and forward it without `Content-Encoding`. If it is encoded otherwise, or uses a larger Brotli window, then the system shall respond `502` with reason `unscrubbable_encoding`.
- [x] **CRED-SCR-007**: The system shall scrub WebSocket data messages as whole messages across fragments, and re-frame them with corrected lengths.

## Audit Integration

- [x] **CRED-AUD-001**: The system shall register each real value with the audit scrubber (AUD-SCRUB-003) before forwarding the first request that uses it.

## Exposure Warnings

- [x] **CRED-WARN-001**: On macOS, for each active `env:` credential, the system shall emit a warning notice to the CLI (CLI-OUT-002) naming the variable, stating that sandboxed processes can read the launching shell's environment, and naming `muzzle secret set <name>`.
- [x] **CRED-WARN-002**: On macOS, after resolving a `file:` or `os-store:` credential, the system shall check the environment of each of muzzle's ancestor processes up to launchd for the real value, and emit a warning notice to the CLI naming the process if found.
- [x] **CRED-WARN-003**: When the resolved policy grants read access to an existing `~/.claude/.credentials.json` or `~/.codex/auth.json`, the system shall emit a warning notice to the CLI that the agent can read its own login token and that muzzle does not protect it in v1.
- [x] **CRED-WARN-004**: The system shall emit each exposure warning at most once per session, after spawning the agent, and record it in `sandbox.applied` with credential names and file paths only. It shall not emit a warning whose `[warnings]` flag (`env_credential`, `ancestor_env`, `agent_credential_files`) is `false`.
