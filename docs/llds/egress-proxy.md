# Egress Proxy & DNS

**EARS prefix:** `EGR` · **Crate:** `egress` · **HLD:** Approach §1–2; System Design → Egress and trust model; Key Design Decisions (explicit proxy, selective interception, macOS trust, git SSH rewrite)

## Context and Design Philosophy

The kernel layer (LNX/MAC) makes the supervisor's loopback proxy the agent's **only** route to the outside world. This LLD owns that proxy:

- listening and client authentication;
- HTTP/1.1 parsing and re-serialization, and the `CONNECT` and forward-proxy protocol;
- enforcing the domain allowlist;
- DNS resolution and checks on resolved destination addresses;
- deciding between an opaque tunnel and TLS interception;
- upstream connections, including chaining through an inherited corporate proxy;
- the muzzle CA, the agent-facing trust files and runtime trust variables;
- `muzzle trust install/uninstall/refresh/rotate`;
- the git SSH→HTTPS rewrite;
- the proxy-related environment variables given to the agent.

It does **not** own:
- **credential substitution, foreign-credential denial and response scrubbing** (CRED), which run inside intercepted requests;
- **action classification and prompts** (GATE). EGR calls GATE with a descriptor and acts on its verdict.

Guiding principles:

1. **Fail closed.** Any error in parsing, resolution, policy lookup, TLS or upstream verification ends in a denial with a reason. Traffic is never forwarded unchecked.
2. **One interpretation of every byte.** On intercepted and forward-proxied traffic, muzzle parses each request strictly, rejects anything ambiguous, and sends upstream only what it re-serialized from its own parse. The upstream never sees a request boundary muzzle didn't see. This closes request smuggling, which would otherwise let one request carry another's substituted credential past GATE.
3. **Tunnel by default; intercept only where needed.** A host is intercepted only when it has a credential binding or a gate rule that inspects requests, or is on the built-in code-and-package host list. Everything else is an opaque byte tunnel. That keeps TLS breakage and latency confined to those destinations.
4. **Never weaken upstream TLS.** On intercepted connections, muzzle verifies the upstream certificate at least as strictly as the client would.
5. **Work on corporate networks.** An inherited mandatory proxy and inherited CA roots keep working, both for muzzle's own upstream connections and for the agent's trust bundle.
6. **Budgets:**
   - startup share **≤ 150 µs on Linux** and **≤ 250 µs on macOS**, where the file-system calls that check the CA and trust files, and the listener thread spawn, cost two to three times as much;
   - added latency per request **≤ 1 ms at p99**, excluding upstream network time and TLS handshakes;
   - the whole muzzle process **< 15 MB** RSS at idle.

## Listener and Client Authentication

| Platform | Listener |
|---|---|
| Linux | A fresh socket bound to `127.0.0.1:0`, so the port is ephemeral. |
| macOS | The **slot's pre-bound socket**, handed over by MAC (MAC-SLOT-001). Rebinding would let another process grab the port in between, so the socket is never re-bound. |

The listener stops accepting at shutdown (PROC-STOP-002).

### Per-session token (both OSes)

- A 256-bit random value, generated at startup and registered with the audit scrubber (AUD-SCRUB-003) before any record could contain it. It changes every session. A process from an earlier or crashed session can reach a reused slot port but can't use the proxy (D1).
- The agent receives it as the userinfo of every proxy URL: `http://muzzle:<token>@127.0.0.1:<port>` (*Agent Environment Contributions*). Clients send it as `Proxy-Authorization: Basic base64("muzzle:<token>")`.
- **Clients that send no credentials.** Some clients never send the token. A plain JVM ignores the userinfo in its proxy settings; its `HttpURLConnection` answers a `407` only through a JVM-wide `Authenticator` installed by code, and its `HttpClient` (Java 11+) not even through that, only through one set on each client. Measured 2026-12-22 with OpenJDK 21.0.11 on macOS 15.6: both got `407` from an allowed host, and an `Authenticator` loaded as a Java agent fixed only `HttpURLConnection`. So a `CONNECT` or forward request with no credentials (none in `Proxy-Authorization`, none that the Maven rule below accepts) is served when the connection's peer is a process inside this session's sandbox (*Peer attribution*). The answer is decided once per connection and holds for every later request on it. The request records carry `"client":"peer"`. Credentials that are present but wrong are a failure as below, never retried this way.
- **Challenge first.** A `CONNECT` or forward request with no credentials whose peer isn't attributed to the session gets `407 Proxy Authentication Required` with `Proxy-Authenticate: Basic realm="muzzle"`, and the connection is **kept open** so the client can retry on it. git's default `http.proxyAuthMethod=anyauth` sends no credentials until it sees this challenge. Each challenge is recorded as `net.request` with decision `challenge`, reason `proxy_auth_required`, and the request's destination (`dest`, `host`, `port`, `path` and `query_keys`, as other records have them) when its target parses: one record per challenged connection (git and Maven are challenged once per connection, then retry on it). It isn't a denial, isn't counted as one, and isn't merged by AUD's flood control, which merges only denials. Without this record a client that gives up after the challenge left no trace in the audit log (Maven, below).
- **Credentials in the wrong header (Maven 3.9.11).** On parallel downloads Maven 3.9.11's HTTP client sends the proxy credentials on `CONNECT` as `Authorization`, not `Proxy-Authorization`, then gives up on the `407`; the build fails on the jars those connections fetch. Seen 2026-12-22 with Maven 3.9.11 (wrapper 3.3.2) and OpenJDK 21.0.11 on macOS 15.6: every failing `CONNECT` carried `Authorization: Basic` for user `muzzle`. Maven 3.9.16 and single-threaded 3.9.11 send `Proxy-Authorization` and work. So on a `CONNECT` with no `Proxy-Authorization`, Basic credentials for user `muzzle` in `Authorization` are taken as the proxy credentials, with everything that implies: a wrong token is a failure, answered, recorded and counted toward the 20-per-second limit like any other, so the second header is no way around it. Any other `Authorization` value is answered as if no credentials had come (the challenge above); it can't match the token anyway. Only `CONNECT`: its headers never reach the origin. On a forward request, `Authorization` belongs to the origin and is never read as proxy credentials. Checked against the real thing 2026-12-22 (macOS 15.6, OpenJDK 21.0.11): `./mvnw package` with Maven 3.9.11 under the `registries` preset downloaded 208 files from Maven Central with no `407`, where it had failed on 8 jars before.
- A wrong token, a non-Basic scheme or a malformed header gets `407`, and the connection is closed. After 20 failures within one second across the listener, further failing connections are closed without a response for the rest of that second. Every failure is recorded as `net.request` with reason `client_unauthenticated` (coalesced per AUD flood control). The comparison is constant-time.
- `Proxy-Authorization` is **never forwarded** upstream (*Header hygiene*).

### Peer attribution

Whether a connection's peer is a process inside this session's sandbox, asked only for a request that brings no credentials:

- **Linux:** yes for every connection that passed the published-peer-port check below, because only the session's sandboxed processes can get a port published.
- **macOS:** the platform layer finds a process holding the client end of the connection (a TCP socket whose local port is the peer port and whose foreign port is the proxy's), asks `sandbox_check` whether that process is in this slot's sandbox, and requires that it started after this session began (MAC). Membership is the kernel's answer, as for session-listened ports.
- **No answer is no:** a process that exited, a socket nobody holds any more, a lookup error. The request gets the challenge, and the client can still send the token.
- **Bounded cost:** a lookup that answers no counts as one authentication failure toward the 20-per-second limit (a later request on that connection reuses the answer and isn't counted again), and once the limit is reached, credential-less connections are closed without a lookup. A process outside the sandbox can't make the proxy scan processes faster than that.

### Published peer port (Linux only)

The connection's peer port must be one the connect supervisor published for an allowed proxy connect (LNX-NET-001). A process outside the session, whether another user or an unsandboxed process of the same user, can't get past this even if the token leaks.

The supervisor publishes the port before completing the agent's `connect()`, but the accept path and the publishing thread are different threads. An accepted connection whose peer port isn't yet published waits for up to **100 ms**. If it is still unpublished, the connection is closed and recorded with reason `client_unauthenticated`.

macOS has no equivalent: Seatbelt offers no peer attribution at connect time. There a client is authenticated by the token, or by the after-the-fact lookup in *Peer attribution*.

## HTTP Parsing and Re-serialization

Applies to every request muzzle parses: `CONNECT` requests, forward-proxy requests, and every request inside an intercepted TLS session.

### Strict parsing (RFC 9112)

muzzle rejects the request with `400` (reason `malformed_request`) and closes the connection when any of these holds:

- The request line isn't exactly `METHOD SP target SP HTTP/1.1` (or `HTTP/1.0`) followed by CRLF. A bare LF, extra whitespace, or a method outside the token grammar is an error.
- A header name has characters outside the token grammar, or whitespace before the colon.
- A header value contains NUL, CR or LF, or the request uses obsolete line folding.
- Both `Content-Length` and `Transfer-Encoding` are present.
- `Content-Length` appears more than once, or isn't a plain decimal number up to 2^63−1.
- `Transfer-Encoding` is anything other than exactly `chunked`.
- A chunk size isn't hex digits (with optional extensions), or a chunk or trailer section isn't properly terminated.
- The header section exceeds 64 KiB or 100 fields.
- `Host` is missing (HTTP/1.1), duplicated, or disagrees with the target (*Host consistency*).
- The bytes on a plaintext proxy connection start with the HTTP/2 connection preface (h2c to the proxy is unsupported).

### Re-serialization

- The upstream request is **built from the parsed fields**:
  - method and target;
  - version `HTTP/1.1`;
  - header fields in their received order, after hygiene and CRED edits;
  - a body re-framed by muzzle. A body with `Content-Length` is sent with the same length. A chunked body is re-chunked, and chunk extensions are dropped. Trailers are forwarded after GATE and CRED have seen them.
- Raw client bytes are never copied upstream. Upstream framing quirks can't be reached through muzzle.
- **One request at a time.** muzzle reads the next request from a client connection only after the previous response is complete. Pipelined bytes wait in the socket buffer.
- **One upstream connection per client connection.** Upstream connections are never shared between client connections, so one client's request can't be prefixed onto another's.
- If an upstream response's framing is invalid or ambiguous by the same rules, muzzle returns `502` (`upstream_malformed`) and closes both connections.

### Header hygiene

Before forwarding, muzzle removes:
- `Proxy-Authorization`, `Proxy-Connection` and `Proxy-Authenticate`;
- the hop-by-hop fields `Connection`, `Keep-Alive`, `TE` (except `TE: trailers` on HTTP/2), `Trailer` and `Upgrade` (except in an upgrade handshake), and every field named in `Connection`.

### Host consistency

- **Intercepted `CONNECT` sessions:** every request's `Host` (HTTP/1.1) or `:authority` (HTTP/2) must equal the `CONNECT` host. The port may be omitted when it equals the `CONNECT` port. A mismatch gets `421 Misdirected Request` (reason `host_mismatch`), and the request is never forwarded to the other host.
- **Absolute-form forward requests:** `Host` must equal the target URI's authority, otherwise `400`.

## Request Handling

### Supported forms

| Form | Handling |
|---|---|
| `CONNECT host:port` | Tunnel or intercept, see *Mode*. |
| Absolute-form `http://`, e.g. `GET http://host/path HTTP/1.1` | Forwarded in plaintext after the same checks. Port 80 must be allowed explicitly (POL-NET-002). GATE evaluates it like an intercepted request. CRED never substitutes into it. |
| Absolute-form `https://`, e.g. `GET https://host/path HTTP/1.1` (sent by axios and some other clients) | The loopback hop is plaintext. muzzle originates TLS to the upstream itself, with full upstream verification, and runs the same pipeline as an intercepted request (GATE, CRED). Treated as intercepted whatever the host's mode would otherwise be. |
| Origin-form requests, or any other scheme | `400`, recorded. |

The proxy speaks HTTP/1.1 to clients on the plaintext listener.

### Decision pipeline

```
authenticate client (token, or no credentials and the peer attributed to the session; Linux: published peer port)
  ─▶ strict parse ─▶ parse target (host, port) ─▶ normalize host (POL-NET-003 rules)
  ─▶ degraded? ─yes─▶ 503 audit_degraded (AUD-FAIL-003)
  ─▶ target in a form POL bans in every layer? ─yes─▶ 403, no prompt
  ─▶ allowlist match (network.allow) or session overlay?
        no  ─▶ GATE.network_access(descriptor; no DNS lookup yet) ─▶ approve_once | allow_session | allowlist | deny
              deny ─▶ 403; the name was never resolved
        yes ─▶ continue
  ─▶ resolve (best effort when chaining) ─▶ classify addresses ─▶ nothing usable? ─▶ 403
  ─▶ choose mode (tunnel | intercept)
  ─▶ tunnel: client TLS peek + SNI check ─▶ connect upstream ─▶ splice bytes
  ─▶ intercept: TLS-terminate with a muzzle leaf cert ─▶ per request:
        host check ─▶ CRED.check (foreign credentials) ─▶ GATE.evaluate ─▶ CRED.substitute ─▶ forward
        ─▶ CRED.scrub(response) ─▶ client
  ─▶ record net.request
```

**No lookup before the decision.** A hostname is resolved only after it matched `network.allow` or the session overlay, or GATE allowed it. A refused name never reaches a resolver: otherwise `https://<data>.attacker.example` would deliver `<data>` to the attacker's nameserver even though the request is refused. The cost is that a prompt for an unlisted name can't say where it resolves. A hostname that resolves only to private addresses is therefore reachable only through an exact `network.allow` entry (*Address classification*), and a prompt approval of such a name ends in a `403` that says so. IP-literal targets need no lookup, so their address class is checked before GATE as before. An allow entry does permit lookups: `*.example.com` lets the agent look up any name under it, which `example.com`'s nameservers see.

### Host and port rules

- A `CONNECT` or forward-request host is normalized like policy patterns: lowercase, IDNA → punycode, trailing dot stripped. A host that fails normalization gets `400`.
- An IP-literal target must match an IP-literal allow entry exactly. A hostname allow entry never covers an IP-literal request.
- A target in a form POL bans in every layer, i.e. a link-local, metadata or unspecified IP literal, is denied with `403` (`destination_address_blocked`) without consulting GATE.
- A loopback target (the name `localhost`, or a loopback IP literal) is the agent's own dev server, not the outside world. It skips the allowlist and GATE's network-access decision, and is allowed only when the port is in `network.loopback_ports` or the platform reports a session process listening on it (LNX-NET-009, MAC-NET-006). The session-listened check runs again after the connect, so a listener that a host process swapped in during the connect is never reached. Anything else on loopback: `403` (`loopback_not_session_listener`), naming the port and `network.loopback_ports`. This is how macOS clients reach the agent's own servers: Seatbelt can't decide per connection, so loopback HTTP is routed through the proxy instead (`NO_PROXY` below).
- No allow entry and no GATE approval: `403` with header `X-Muzzle-Denied: <reason>`, and a one-line body naming the host and how to allow it (`muzzle.toml` `network.allow`).
- **The shape of a denial body.** Every refusal that carries a body (`403`, `421`, `503`) carries the same one line in one of two shapes. When the request's `Accept` lists a media range whose subtype is `json` or ends in `+json` (case-insensitive, parameters and `q` ignored), or its host is a GitHub API host (`api.github.com`, `uploads.github.com`), the body is `Content-Type: application/json; charset=utf-8` `{"message":"<line>","error":"<line>"}`; otherwise `text/plain; charset=utf-8` and the line. API clients only show a message from the error shape they parse: `gh` reads `message` and only from a JSON body (it showed `HTTP 403: 403 Forbidden (<url>)` and dropped muzzle's text), npm appends `error` (it showed only `403 Forbidden - GET <url>`); observed with gh 2.92.0 and npm 11.11.0. `gh api` sends `Accept: */*`, hence the host rule. The status and `X-Muzzle-Denied` header don't change with the shape. A refused `CONNECT` has no `Accept` and keeps the text body; most clients don't show it anyway. HTTP/2 streams get the same shape (EGR-H2-007). GATE writes the line (GATE § What the agent reads).

## DNS Resolution and Destination Checks

### Resolver

- Resolution goes through the platform resolver (`getaddrinfo`), so `/etc/hosts`, VPN split DNS and corporate resolvers behave exactly as they do outside the sandbox.
- It runs on a **bounded pool of 4 threads** with a queue of at most 64 lookups.
  - `getaddrinfo` can't be cancelled. A lookup that takes over **5 s** is abandoned: its waiters get `502` (`dns_timeout`), and the thread finishes in the background, outside the pool count, up to 4 abandoned threads.
  - A full queue answers `503` (`dns_busy`).
- Concurrent lookups for the same host share one resolution.
- Positive results are cached for 30 s, failures for 5 s.
- Every resolution is recorded as `dns.resolve`.

### Address classification

Each resolved address is classified before use. Embedded IPv4 addresses are first extracted and classified as IPv4. The embedded forms are IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) and 6to4 (`2002::/16`).

| Class | Ranges | Allowed when |
|---|---|---|
| **Blocked** | loopback (`127.0.0.0/8`, `::1`); unspecified and "this network" (`0.0.0.0/8`, `::`); link-local (`169.254.0.0/16`, `fe80::/10`); cloud metadata (`169.254.169.254`, `fd00:ec2::254`, Alibaba `100.100.100.200`, Oracle `192.0.0.192`); multicast (`224.0.0.0/4`, `ff00::/8`); reserved and broadcast (`240.0.0.0/4`) | never. Loopback access goes only through `network.loopback_ports`, which the kernel enforces. |
| **Private** | RFC 1918 (`10/8`, `172.16/12`, `192.168/16`); unique-local `fc00::/7`; shared address space `100.64.0.0/10` (CGNAT, Tailscale), except the metadata address above | the host matched an **exact-host** `network.allow` entry (including one added by an `a` allowlisting this session) or an IP-literal target that matched an entry or an approval (the prompt showed that address). Never through a wildcard entry, so `*.nip.io`-style names can't reach the intranet, and never through an approve-once or session approval, because the developer approved the name without seeing its address. |
| **Public** | everything else | the host is allowed by any entry or approval |

Addresses that fail are dropped. If none remain, the request gets `403` (`destination_address_blocked`). When private addresses were dropped only for lack of an exact allow entry, the reason is `private_address_needs_allow` and the body names the address and the `network.allow` entry that would reach it. This blocks DNS rebinding through an allowed name to local services and metadata endpoints.

### Upstream connect

- muzzle connects to the addresses that passed, in resolver order. If an attempt hasn't succeeded within **250 ms**, it starts the next one (RFC 8305 connection-attempt delay, without the asynchronous DNS part). The overall connect timeout is 10 s.
- muzzle connects to exactly the addresses it checked. Nothing re-resolves the name between check and connect.

### Dead upstreams and held requests

A Mac that sleeps mid-request (or a network that drops) leaves muzzle's upstream connection open on its side while the server has long forgotten it. The client's own keepalive only reaches muzzle over loopback, which stays healthy, so the client waited forever: in the Shortlink run (2026-12-21) a `git push` started before a sleep was still waiting an hour later.

- **TCP keepalive on every upstream socket** muzzle opens (direct, through a corporate proxy, and the `nodes` lookup's): the first probe after 30 s idle, then every 10 s, and the OS drops the connection after 3 unanswered probes (about 60 s; after a wake the server usually answers the first probe with a reset).
- **A dead upstream reaches the client.** When the upstream connection fails, every request bridged to it that has no response yet gets `502` (`upstream_closed`), and a response already under way is cut (HTTP/1.1: the client connection is closed; HTTP/2: the stream is reset with `INTERNAL_ERROR`). The client sees an error and can retry, instead of waiting.
- **Requests held for a prompt.** Servers close idle connections (GitHub after about 60 s), so a request approved after a long prompt found its upstream gone and failed with `upstream_closed` (Shortlink run: a `gh pr merge` approved after 29 s). When the upstream connection has closed and no byte of the held request has been sent on it, muzzle connects again once (same checks, § Upstream connect) and sends the request there. If any of it was sent, or the second connection fails, the client gets `502` as before.

## Corporate Upstream Proxy

Many corporate networks reach the internet only through a mandatory proxy, and some re-sign TLS with a corporate root.

- **Capture.** EGR reads the inherited proxy settings from the CLI's inherited-environment snapshot, taken before anything is stripped or zeroed (CLI-RUN-005):
  - `https_proxy`/`HTTPS_PROXY`, `http_proxy`/`HTTP_PROXY`, `all_proxy`/`ALL_PROXY` (lowercase preferred, as curl does);
  - `no_proxy`/`NO_PROXY`.

  Upstream proxy schemes `http://` and `https://` are supported. A `socks*://` value is ignored, with one startup warning (no SOCKS upstream in v1).
- **Use.** For a destination not excluded by the inherited `NO_PROXY` (curl's matching rules), muzzle connects to the corporate proxy. It issues `CONNECT host:port` for TLS and tunnels, or an absolute-form request for plain `http`.
  - Credentials in the inherited proxy URL's userinfo are sent as `Proxy-Authorization: Basic` to that proxy only. They stay in the supervisor and never reach the agent's environment.
  - Other proxy auth schemes (NTLM, Negotiate) are unsupported in v1 and fail with `502` (`upstream_proxy_auth`).
- **Address checks while chaining.** For a host that is allowed (*No lookup before the decision*), muzzle still resolves the name locally and applies the address classification when resolution succeeds. A name that resolves locally to a blocked address is refused, chaining or not. When local resolution fails, which is common where only the proxy resolves external names, the request proceeds by hostname through the corporate proxy. The corporate proxy is then the network boundary.
- **Upstream TLS trust.** The upstream verifier trusts the platform roots **plus** every certificate from the inherited CA variables (*Bundle contents*). A TLS-inspecting corporate proxy's root is accepted when the developer's environment already trusts it.
- Every `net.request` records whether it was chained.

## Mode: Tunnel vs Intercept

A `CONNECT` is **intercepted** when any of these holds:
- a credential destination matches the host (CRED);
- a gate rule that needs request inspection (method, path or body) matches the host (GATE);
- the host is on the built-in **code-and-package host list**: `github.com`, `gitlab.com`, `bitbucket.org`, `registry.npmjs.org`, `upload.pypi.org`, `crates.io`. These are where an agent could push or publish project code with an attacker's credentials. Interception lets CRED deny foreign credentials there even when no credential is bound.

Otherwise it is **tunneled**: muzzle connects upstream and copies bytes both ways without parsing HTTP.

### Client TLS peek

For every `CONNECT`, muzzle first reads the client's opening bytes, with a **10 s** timeout (`tls_peek_timeout` on expiry):

| Client's first bytes | Tunnel | Intercept |
|---|---|---|
| A TLS ClientHello whose SNI equals the `CONNECT` host, or has no SNI for an IP-literal target | splice | intercept |
| A ClientHello with a different SNI, or none for a hostname target | close, `sni_mismatch` | close, `sni_mismatch` |
| Not TLS | splice (non-TLS protocols on explicitly allowed ports) | deny, `intercept_requires_tls`. Credentials are never sent in plaintext. |

The SNI check on tunnels stops one allowed name from fronting for another at the TLS layer.
- A client using Encrypted Client Hello presents an outer SNI for the provider's public name, so ECH to tunneled hosts is refused with `sni_mismatch`. Clients fall back to plain TLS when ECH fails.
- **Residual:** domain fronting by `Host` header *inside* a tunneled TLS session is invisible to muzzle. This is documented. A host where it matters can be intercepted by adding a gate rule for it. It can't carry a real credential: a tunnel only ever sees the agent's placeholders, so fronting reaches only what the front serves anonymously. That is why a host is allowed by default only when anonymous requests to it, and to the sites behind the same front, can't store data (CLI LLD § The `registries` preset, *What may be allowed by default*).

## TLS Interception

- **Client side.** muzzle presents a leaf certificate for the `CONNECT` host, signed by the muzzle CA (*CA*):
  - an ECDSA P-256 key, one per session, reused for all leaves;
  - SAN set to the host: a DNS name, or an IP address for IP literals;
  - `basicConstraints CA:FALSE`, `keyUsage digitalSignature`, `extendedKeyUsage serverAuth`, and subject and authority key identifiers (Apple's verifier rejects server certificates without the serverAuth EKU);
  - validity from 1 h before minting to 24 h after. A cached leaf with less than 1 h left is re-minted.

  Leaves are cached in memory per host, at most 1024, least recently used evicted.
- **ALPN.** muzzle reads the ALPN list from the client's ClientHello and offers the same list upstream. It completes the upstream handshake first, then completes the client handshake, selecting the protocol the upstream chose. The client and upstream therefore always speak the same HTTP version through muzzle. There's no extra round trip compared with a direct connection: the client's handshake simply finishes after the upstream's.
- **Upstream verification** uses the **platform verifier** (`rustls-platform-verifier`):
  - **macOS:** Security.framework trust evaluation. It honors user and admin trust settings, enterprise-installed roots, and the platform's revocation checking.
  - **Linux:** webpki path validation against the system bundle, the first that exists of `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem` and `/etc/ssl/cert.pem`. No revocation checking (documented).
  - **Both:** the certificates from the inherited CA variables are trusted too, with standard hostname verification.

  A verification failure is answered to the client as `502` (`upstream_tls_invalid`). **No option disables upstream verification.**
- **HTTP/1.1 inside the session.** Requests are handled one at a time with the strict parser above.
- **HTTP/2 inside the session.** When the upstream selects `h2` (so the client gets `h2` too, per ALPN above), muzzle speaks HTTP/2 on both sides and bridges stream to stream. Everything else about the session is unchanged; only the framing differs.
  - **Runtime.** The connection's own thread, after both TLS handshakes, starts a tokio *current-thread* runtime for that connection alone and runs the bridge on it. Nothing async exists before `h2` is negotiated, so session start-up and HTTP/1.1 interception are unaffected. The already-handshaken rustls connections are driven by a small adapter over tokio's `TcpStream` (no `tokio-rustls`).
  - **One upstream connection per client connection.** Each client stream gets one upstream stream on it. Flow control is end to end: muzzle reads a client stream's body only as fast as the upstream stream accepts it, and the reverse for responses, so no body is buffered beyond GATE's prefix and the scrubber's hold-back.
  - **Per stream, in order:** (1) validate the request head (below); (2) run the pipeline (`ProxyHooks::request`: CRED check → GATE → substitution) on tokio's blocking pool, so a GATE prompt waiting for the developer blocks only that stream; (3) on allow, open the upstream stream and copy the body, applying GATE's body-prefix rule exactly as for HTTP/1.1; (4) send the response head back, and the body and trailers through a per-stream CRED scrubber. Each stream records its own `net.request`, as an HTTP/1.1 request would.
  - **Request validation** (EGR-TLS-006), before the pipeline: no connection-specific fields (`Connection`, `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding`, `Upgrade`, and `TE` other than `trailers`); lowercase field names only; exactly the four request pseudo-headers `:method`, `:scheme` (`https`), `:path` (starting with `/`, or `*` for `OPTIONS`) and `:authority`, each once and before every regular field, else `400` (`malformed_request`); a `Host` field, if present, equal to `:authority`, else `400` (RFC 9113 §8.3.1; otherwise policy could see one host while the upstream routes on the other); `:authority` valid by EGR-HTTP-006 and equal to the `CONNECT` host (port optional when it equals the `CONNECT` port), else `421` (`host_mismatch`); `:method` `CONNECT` refused with `405` (no extended CONNECT, so `SETTINGS_ENABLE_CONNECT_PROTOCOL` is never sent and WebSocket clients fall back to HTTP/1.1). A failed check answers that stream only, with the same status and `X-Muzzle-Denied` reason as HTTP/1.1; other streams continue.
  - **ALPN order makes translation unnecessary.** The upstream handshake finishes first and the client is offered only the protocol the upstream selected, so a client stream is never on `h2` while its upstream is on HTTP/1.1, or the reverse.
  - **Settings.** Upstream: `SETTINGS_ENABLE_PUSH = 0`; any `PUSH_PROMISE` is a connection error. Client side: muzzle never pushes, advertises at most 100 concurrent streams, and the same 64 KiB header-list limit as an HTTP/1.1 request head.
  - **Denials and failures.** A pipeline denial answers its stream (`403`, reason as for HTTP/1.1). An upstream `RST_STREAM` is passed to the client stream; an upstream connection failure fails every open stream with `502` if its response head hasn't been sent, else with `RST_STREAM`.
  - **Degraded and shutdown** reach HTTP/2 connections the same way as HTTP/1.1: the connection's sockets are registered with the proxy, and shutting them down ends the runtime's I/O and the thread.
- **Bodies** stream through, except that GATE may require a request-body prefix to be buffered (GATE owns when and how much). Responses stream back through CRED's scrubber.
- **Upgrades.** WebSocket and other `Upgrade` requests are evaluated by GATE and CRED at the handshake. After a successful upgrade, frames are copied opaquely, except on credential-bound hosts, where CRED inspects frames from the server (CRED).
- **Certificate-pinning clients** fail on intercepted hosts. This is documented. The remedy is to not bind credentials or inspection rules to that host. Code-and-package hosts are always intercepted, so pinning clients for those hosts aren't supported.

## Degraded and Shutdown Behavior

- **Degraded** (AUD-FAIL-003): new requests get `503` with reason `audit_degraded`, and every open tunnel and intercepted connection is closed immediately.
- **Shutdown** (PROC-STOP-002): the listener stops accepting connections. Open connections are closed when PROC's forced phase ends.

## Certificate Authority and Runtime Trust

### The muzzle CA

- **One CA per user, persistent.** `muzzle trust install` adds a stable certificate to the macOS Keychain, and a per-session CA can't be trusted that way.
  - It is an ECDSA P-256 root with `CA:TRUE, pathlen:0`, `keyUsage keyCertSign, cRLSign`, a subject key identifier, and 10-year validity. It is generated on first use.
  - Subject: `CN=muzzle local interception CA (<username>@<hostname>)`.
- **One CA, even when sessions start together.** Parallel agents on a fresh machine start at the same moment. Checking for the CA and generating it happen under an exclusive `flock` on `<state dir>/ca/ca.lock`, so the second session loads the first one's CA instead of writing its own over it; otherwise the first session would sign with a CA the trust files no longer hold, and its agent's TLS would fail.
- **Private key.** Stored at `<state dir>/ca/ca.key`, mode `0600`. The state dir is a protected path (POL-PROT-002) and is integrity-checked (POL-LOC-005), so the agent can never read the key.
- **Rotation.** `muzzle trust rotate` generates a new CA and rebuilds the trust files. If the old CA was installed in the Keychain, it is removed and the new one installed. Running sessions keep their in-memory CA, and their agents may fail on intercepted hosts once the bundle changes (documented).
- **Risk.** Once the CA is trusted in the Keychain, anyone holding the key can intercept that user's TLS in *any* application that trusts the login keychain. Protecting the key is therefore critical. `trust install` is opt-in, and its prompt states this risk.

### Trust directory

The agent must be able to read the trust files, so they can't live in the protected state dir. EGR writes **public certificates only** to `<cache dir>/trust/`. `<cache dir>` is resolved like POL's config and state dirs: `$XDG_CACHE_HOME/muzzle` if absolute, otherwise `<home>/.cache/muzzle` (POL-LOC).

| File | Contents | Used by |
|---|---|---|
| `bundle.pem` | inherited CA certificates + platform roots + muzzle CA | replacement-style variables (`SSL_CERT_FILE` …) |
| `extra.pem` | inherited CA certificates + muzzle CA | additive variables (`NODE_EXTRA_CA_CERTS`) |
| `muzzle-ca.pem` | muzzle CA only | `trust install`; documentation |

- **Grants.** The built-in policy grants `<cache dir>/trust` read-only, and puts `<cache dir>` in the persistence (`deny_write`) category (POL). The agent can read the files but never replace them.
- **Stable paths.** File names never change. The agent's environment and the macOS compiled-profile cache key (MAC-SLOT-005) therefore stay constant across sessions.
- **Atomic updates.** Each file is written to a temp name in the same directory (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0644`), `fsync`ed, then renamed into place. A reader never sees a partial file.
- **Integrity.** The cache dir and trust dir must pass the POL-LOC-005 checks: owned by the uid, not group- or world-writable, not symlinks. Otherwise session start aborts.

### Bundle contents

- **Inherited CA certificates.** From the inherited-environment snapshot, EGR takes the values of `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO` and `AWS_CA_BUNDLE`.
  - For each that names a readable file, it reads the PEM certificates. For `SSL_CERT_DIR`, it reads each `*.pem`, `*.crt` and hashed `*.0` file in the directory.
  - Each file is capped at 4 MiB. Non-certificate PEM blocks, such as private keys, are skipped and never written.
  - Unreadable or oversized files produce one warning notice to the CLI each and are skipped.
- **Platform roots:**
  - **Linux:** the system bundle (first of the paths above).
  - **macOS:** the System Roots keychain's anchors, plus certificates from the admin and user trust-settings domains that are trusted as roots for the SSL policy (`SecTrustSettingsCopyCertificates`, `SecTrustSettingsCopyTrustSettings`). Certificates the user or admin marked as distrusted are excluded.
  - **Either OS:** an inherited `SSL_CERT_FILE` or `SSL_CERT_DIR` never replaces the platform roots. Those files are inherited CAs and are *added* to the bundle. Common loaders (`rustls-native-certs`) read only those variables when they are set, so muzzle reads the OS store directly. Otherwise a developer whose `SSL_CERT_FILE` names a single corporate or test root would get a session where every public host fails to verify.
- Duplicates are removed by certificate hash. Output order: inherited, platform, muzzle CA.

### Rebuilding

- **Cache key:** (path, size, mtime, inode) for every inherited CA source and the Linux system bundle, the muzzle CA fingerprint, and on macOS a 24 h age limit. The key is stored next to the files.
- **At startup** EGR only `stat`s the sources and compares the key, which fits the budget. If the key matches, nothing is rebuilt.
- **Stale, with a previous bundle present:** the previous files are used, and a rebuild runs in the background.
- **No bundle at all** (first run), or the muzzle CA changed: built synchronously, a one-time cost.
- `muzzle trust refresh` forces a rebuild.

### Environment for runtimes

| Variable | Value | Covers |
|---|---|---|
| `SSL_CERT_FILE` | `bundle.pem` | OpenSSL- and LibreSSL-based clients (Python `ssl`, Ruby, Apple's `/usr/bin/curl`, which uses LibreSSL, and curl with OpenSSL), Go on Linux, `rustls-native-certs` ≥ 0.7 |
| `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`, `AWS_CA_BUNDLE`, `NIX_SSL_CERT_FILE`, `DENO_CERT`, `HEX_CACERTS_PATH` | `bundle.pem` | requests, curl, pip, git, cargo, AWS SDKs, Nix, Deno, Hex |
| `NODE_EXTRA_CA_CERTS` | `extra.pem` (additive) | Node.js, npm, yarn, pnpm |
| `SSL_CERT_DIR` | removed | Some clients would prefer it over `SSL_CERT_FILE`. Its certificates are already in the bundle. |

Several of these are claims about specific client versions. They are tracked as checks to run before Phase 5 tests (TODO).

**macOS Keychain-only clients** (programs built with Go before 1.27, such as `gh` before 2.101.0; `rustls-platform-verifier`; Security.framework tools) ignore these variables:
- On **tunneled** hosts they work unchanged.
- On **intercepted** hosts, which always include the code-and-package hosts, they fail TLS until `muzzle trust install`. This is documented, and `net.request` records the client-side handshake failure as `client_tls_untrusted`.

### `muzzle trust` commands

- **install (macOS):** `security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db <muzzle-ca.pem>`. This is user-domain trust limited to the SSL policy, and it shows one native authorization dialog.
  - Without a GUI login session (for example over SSH) the dialog can't appear, and the command fails. muzzle detects this case, prints that `trust install` needs a logged-in GUI session, and exits non-zero.
- **uninstall (macOS):** `security delete-certificate -Z <sha1> -t ~/Library/Keychains/login.keychain-db`. The `-t` flag also removes the certificate's trust settings.
- **install / uninstall on Linux:** print that no installation is needed, because the variables cover all supported runtimes, and exit 0.
- **refresh:** rebuild the trust directory now.
- **rotate:** see *The muzzle CA*.

## Agent Environment Contributions

EGR contributes these variables (PROC-SPAWN-009). Inherited values of the same variables are **overwritten**, after being captured for upstream use (*Corporate Upstream Proxy*, *Bundle contents*):

| Variable | Value |
|---|---|
| `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and lowercase `http_proxy`, `https_proxy`, `all_proxy` | `http://muzzle:<token>@127.0.0.1:<port>` |
| `NO_PROXY`, `no_proxy` | Linux: `localhost,127.0.0.1,::1`; loopback goes direct, where the supervisor allows `network.loopback_ports` and session-listened ports. macOS: empty, so proxy-aware clients send loopback HTTP to the proxy, which reaches session-listened ports (Seatbelt's profile is fixed for the session and can't). Clients that never proxy loopback (Go's `net/http`) still need `network.loopback_ports` on macOS. Inherited entries apply to muzzle's upstream side only. |
| `npm_config_proxy`, `npm_config_https_proxy`, `npm_config_noproxy` | the proxy URL; the `NO_PROXY` value. npm reads its own config keys, and a project `.npmrc` would otherwise override the variables. |
| `YARN_HTTP_PROXY`, `YARN_HTTPS_PROXY` | the proxy URL (Yarn Berry ignores the standard variables) |
| `CARGO_HTTP_PROXY` | the proxy URL (overrides `http.proxy` in a project's `.cargo/config.toml`) |
| `PIP_PROXY` | the proxy URL (overrides `proxy` in pip's config files) |
| `NODE_USE_ENV_PROXY` | `1`. With it, Node's built-in `fetch` honors the proxy variables from Node 24.0, and `http`/`https` from 24.5 and 22.21. |
| Trust variables | see *Environment for runtimes* |
| `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<n>`, `GIT_CONFIG_VALUE_<n>` | Appended after any inherited entries, which keep their indices. The count is updated. Entries: `http.proxy` set to the proxy URL, which overrides `http.proxy` in any git config file, plus the *Git over SSH* rewrites. |

Clients that ignore all of these (e.g. Node < 22.21 code using raw `http` without an agent, or JVM tools without `-Dhttps.proxyHost`) can't reach the network. Their direct connections are denied by the kernel. This is documented in the compatibility matrix (REL).

## Refused Git Pushes

git prints nothing of a `403` body: a push muzzle refuses shows only `error: RPC failed; HTTP 403 curl 22`, and neither the agent nor the developer learns why. So when a request that is denied is a git smart-HTTP push (`POST …/git-receive-pack` whose body starts with push commands), EGR answers the way a git host rejects a push, not with `403`:

- `200` with `Content-Type: application/x-git-receive-pack-result` and git's report-status: `unpack ok`, then `ng <ref> muzzle: denied (<reason>)` for every ref in the push. git prints `! [remote rejected] HEAD -> main (muzzle: denied (denied_noninteractive))` and exits non-zero, as for any rejected push.
- When the client asked for a sideband (`side-band-64k` or `side-band`, which every current git does), each line of the denial text goes first on band 2. git prints each as `remote: muzzle: …`, so the rule and the fix appear in the agent's output and in the developer's terminal.
- The rest of the request body is read and discarded before answering (HTTP/1.1), so git doesn't fail with a broken pipe while still sending its pack.

The decision, its audit record (`net.request` deny, `gate.decision`) and the `X-Muzzle-Denied` header are unchanged. Only the response's shape follows git's protocol. Any other denied request, including git's first push request (`info/refs?service=git-receive-pack`), still gets the `403`.

## Response Observers

GATE sometimes needs the host's answer to a request it allowed: a push is recorded only for the refs the host accepted (GATE § Reading the push result). With an allow verdict, `ProxyHooks::request` may return a response observer for that request. EGR then:

- passes it the final response's status and headers once (an interim `1xx` response isn't passed);
- passes it the body in order as received from upstream, before CRED's scrubber, each run before forwarding the corresponding bytes to the client: de-chunked, and decompressed when `Content-Encoding` is `gzip`, `deflate` or `br`. On a host with no bound credential `Accept-Encoding` isn't rewritten, so EGR decodes for the observer alone and still forwards the bytes as the upstream sent them;
- decodes incrementally: at most 64 KiB of decoded bytes per call, nothing more held between calls, so a small compressed body can't expand into memory. Each observer declares a decoded limit; past it, EGR reports `cut_off` and stops decoding for it. When the observer says it's done, EGR stops decoding for it. Decoding for an observer never refuses or alters the response: a corrupt or oversized stream only cuts the observer off;
- tells it once how the response ended: `complete` when the body ended by its framing, or `cut_off` when the body ended early, the upstream connection failed, either side reset the stream, decoding failed, or the client went away. After `cut_off` it passes nothing more.

The observer only reads, on HTTP/1.1 and HTTP/2 alike. It can't change the bytes or refuse the response. A panic in it is caught and counted as `cut_off` for that observer; the response carries on. When a request goes out again on a redialed upstream (EGR-DST-008, EGR-H2-011), only the response to the request as last sent is observed.

## Git over SSH

For every **exact** hostname in `network.allow` (wildcards excluded), EGR appends `GIT_CONFIG_*` entries:

- `url.https://<host>/.insteadOf = git@<host>:`
- `url.https://<host>/.insteadOf = ssh://git@<host>/`
- `url.https://<host>/.pushInsteadOf = git@<host>:`
- `url.https://<host>/.pushInsteadOf = ssh://git@<host>/`

`git` then fetches and pushes over HTTPS through the proxy, where CRED supplies the bound token. The `pushInsteadOf` entries are needed because git applies `pushInsteadOf` rather than `insteadOf` to push URLs.

- Requires git ≥ 2.31 (`GIT_CONFIG_COUNT`). Older git uses SSH, which fails because `~/.ssh` is protected and port 22 isn't reachable. muzzle checks `git --version` lazily, only when first needed, and warns once.
- **Conflicts.** git picks the longest matching `insteadOf` prefix. A user rule such as `url."git@github.com:".pushInsteadOf = "https://github.com/"` turns HTTPS pushes back into SSH. After spawning the agent, EGR reads the user's global git config and `{project}`'s git config with a git-config parser (no execution). It emits one warning notice to the CLI per rule that rewrites an allowed host's HTTPS URL into an SSH form, naming the file and key.

## Implementation Notes

- **Libraries:**
  - No async runtime for the proxy as a whole: one thread per client connection, blocking I/O. The public API is synchronous (`Proxy::start`, `set_degraded`, `close_all`).
  - `tokio` (features `rt`, `net`, `io-util`, `time`) only as a per-connection current-thread runtime for HTTP/2 (*TLS Interception*). About 430 KB with `h2`.
  - `rustls` with the `ring` provider for both TLS sides.
  - `rcgen` for the CA and leaf certificates.
  - `h2` for HTTP/2 inside intercepted sessions, client and server side (framing, HPACK, flow control).
  - `rustls-platform-verifier` for upstream verification (*TLS Interception*).
- **Seams.** The proxy takes:
  - a `Lookup` (the platform resolver in production);
  - a `Dialer` (direct TCP in production);
  - the `CONNECT` peek timeout (`mode::PEEK_TIMEOUT`, 10 s, in production; tests use a short one, and a unit test pins the constant);
  - a `ProxyHooks` implementation through which it reaches GATE, CRED and AUD. The CLI implements `ProxyHooks::request` with `gate::pipeline::evaluate` (CRED check → GATE → substitution).

  Tests use fakes to map documentation addresses to local servers, so no test ever needs a real loopback destination to pass the address checks.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|----------|--------|------------------------|-----------|
| Client auth | Per-session token in the proxy URL with a `407` challenge; a client sending no credentials is served when its peer is attributed to the session; plus published peer port on Linux | Token only; peer port only; unix-socket proxy; a Java agent that answers the `407` | Most clients send proxy-URL userinfo, some only after a challenge, and some (plain JVMs) never. Attribution serves exactly the session's processes, which is what the token stands for. A Java agent would fix only `HttpURLConnection`, not `HttpClient` (measured). Peer-port checks add defense in depth where available. Most clients can't use a unix-socket proxy. |
| HTTP/2 on intercepted sessions | `h2` end to end, stream to stream, on a per-connection current-thread tokio runtime | HTTP/1.1 only (h2-only clients such as gRPC fail); h2 to the client and HTTP/1.1 upstream (breaks trailers and gRPC); a hand-written HTTP/2 stack | Keeps client and upstream on the same protocol (EGR-TLS-003). The `h2` crate is the fuzzed implementation hyper uses; confining tokio to negotiated h2 connections leaves start-up and the HTTP/1.1 path untouched. |
| HTTP handling | Strict parse, re-serialize, one request at a time, no cross-client upstream reuse | Forward raw bytes after inspection | Raw forwarding lets framing disagreements smuggle requests past GATE with substituted credentials attached. |
| macOS listener | Adopt the slot's pre-bound socket | Bind in EGR | No race to rebind the stable slot port. |
| CA lifetime | Per user, persistent, rotatable | Per session | `trust install` needs a stable root. |
| Trust files | Public certs in `<cache dir>/trust/`, read-only to the agent | State dir; per-session temp dir | The state dir is unreadable to the agent. A per-session path would defeat the macOS compiled-profile cache. |
| Trust bundle | Inherited CAs + platform roots + muzzle CA | muzzle CA only; platform + muzzle only | Replacement-style variables would otherwise break every tunneled host and corporate inspection roots. |
| Corporate proxy | Chain through the inherited proxy; inherited `NO_PROXY` applies upstream | Ignore it | Mandatory proxies are common in large companies, and muzzle must not be what breaks egress there. |
| Upstream verification | Platform verifier + inherited CAs, never disableable | webpki roots only; opt-out flag | Matches what the client would accept, including enterprise roots. No foot-gun. |
| Destination checks | Block loopback, metadata, link-local, multicast; private ranges only for exact-host allows | Block private too; allow private for any allow | Stops rebinding into local services and metadata. Wildcards can't reach the intranet, while named corporate hosts still work. |
| Always-intercepted hosts | Code-and-package hosts | Only bound or gated hosts | Lets CRED catch pushes and publishes with an attacker's credentials. Costs Keychain-only clients a `trust install` on macOS. |
| axios-style `https://` forward | Originate TLS upstream; same pipeline | Reject with `400` | Common in MCP servers. Only the loopback hop is plaintext. |
| `NO_PROXY` for the agent | Fixed: loopback on Linux, empty on macOS | Inherit the user's | Inherited exclusions only produce kernel-denied direct connects. Empty on macOS lets the proxy reach the agent's own servers, which the static profile can't. |
| Unknown domains | Delegate to GATE (prompt or deny) before any DNS lookup; private results after a prompt approval are refused | Resolve first, so the prompt can show private addresses; always deny | The brief's break-glass requirement. Resolving a name the policy may refuse is itself an exfiltration channel through DNS labels. |
| Dead upstream connections | TCP keepalive (30 s idle, 10 s × 3) on upstream sockets; errors passed to the client | HTTP/2 PING; per-request timeouts | Keepalive catches a peer lost to sleep or a network change without guessing how long a legitimate response may take (a long build log, a slow upload). |
| HTTP/3 / QUIC | Not supported (UDP denied by the kernel) | — | Clients fall back to TCP. |

## Open Questions & Future Decisions

### Resolved
1. ✅ Corporate proxy chaining and inherited CAs (B3-1); trust files in `<cache dir>/trust/` (B3-2); axios `https://` forward requests (B3-3); private ranges for exact-host allows only (B3-4); code-and-package hosts always intercepted (B3-6). All decided 2026-12-10.

### Gated checks: results (2026-12-10, macOS 15 (Darwin 24.6, arm64), against a local TLS fixture signed by a test CA)
All six confirm the design. No spec changes.

| Check | Result |
|---|---|
| codex 0.175.0 root store | Honors `SSL_CERT_FILE` on both its HTTPS and WebSocket transports (also its own `CODEX_CA_CERTIFICATE`). Sends `Authorization: Bearer <placeholder>`. |
| pip 26.2 (truststore default) | Honors `PIP_CERT` and `REQUESTS_CA_BUNDLE`; ignores `SSL_CERT_FILE`. Both are set (EGR-ENV-004). |
| httpx 0.29 | Honors `SSL_CERT_FILE`. |
| cargo 1.x, macOS | `CARGO_HTTP_CAINFO` honored by both the sparse registry (curl) and libgit2 git dependencies. |
| axios 1.22 | Tunnels HTTPS with `CONNECT`. Absolute-form `https://` support stays for older axios. |
| `rustls-native-certs` 0.8.5 | Honors `SSL_CERT_FILE` on macOS, replacing the system roots, so `bundle.pem` must keep the system roots (it does). |
| Node 25 (extra) | Honors `NODE_EXTRA_CA_CERTS` and `SSL_CERT_FILE`. |
| Go 1.26 (extra) | Ignores `SSL_CERT_FILE` on macOS, as designed (Keychain-only client: `trust install`). |
| Go 1.27 (extra) | Honors `SSL_CERT_FILE` on macOS: `gh` 2.101.0 (Go 1.27.1) and 2.106.1 pass TLS on an intercepted host without `trust install`; 2.100.0 (Go 1.26.8) and 2.92.0 fail (checked 2026-12-20). |

### Deferred
1. SOCKS5, for clients and as an upstream.
2. JVM proxy configuration via `JAVA_TOOL_OPTIONS`.
3. h2c (HTTP/2 to the proxy itself).
4. NTLM/Negotiate authentication to corporate proxies.

## References

- HLD: Egress and trust model; Key Design Decisions
- POL: domain grammar (POL-NET-*), `network.loopback_ports`, resolved locations (POL-LOC-*), persistence category
- LNX: LNX-NET-001 (published peer ports)
- MAC: MAC-SLOT-001 (pre-bound slot socket), MAC-SLOT-005 (cache key)
- PROC: PROC-SPAWN-009 (environment assembly), PROC-STOP-002 (shutdown)
- CRED: substitution, foreign-credential denial, response scrubbing, binding lookup
- GATE: network-access prompts, request evaluation, body buffering
- AUD: `net.request`, `dns.resolve`, AUD-FAIL-003, AUD-SCRUB-003
- RFC 9112 (HTTP/1.1), RFC 9113 (HTTP/2), RFC 8305 (Happy Eyeballs v2), RFC 6052 (NAT64)
