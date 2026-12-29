# Egress Proxy & DNS — EARS Specs

**LLD:** `docs/llds/egress-proxy.md` · **Prefix:** `EGR`

Terms used throughout:
- **Proxy**: the supervisor's loopback HTTP proxy.
- **Intercepted request**: a request inside a TLS session that muzzle terminated, or an absolute-form `https://` forward request for which muzzle originated TLS (EGR-REQ-003).
- **Parsed request**: any `CONNECT` request, forward request, or intercepted request.
- **Code-and-package hosts**: `github.com`, `gitlab.com`, `bitbucket.org`, `registry.npmjs.org`, `upload.pypi.org`, `crates.io`.
- **Inherited**: present in muzzle's launching environment, before muzzle overwrites it for the agent.
- **Trust dir**: `<cache dir>/trust/` (POL-LOC-007).

## Listener

- [x] **EGR-LSN-001**: On Linux, the system shall bind the proxy listener to `127.0.0.1` on an ephemeral port.
- [x] **EGR-LSN-002**: On macOS, the system shall listen on the pre-bound socket of the session's slot (MAC-SLOT-001), and shall not bind another socket for the proxy.
- [x] **EGR-LSN-003**: When shutdown begins, the system shall stop accepting proxy connections (PROC-STOP-002).

## Client Authentication

- [x] **EGR-AUTH-001**: At session start, the system shall generate a 256-bit proxy token from a cryptographically secure source, and register it with the audit scrubber before any audit record could contain it.
- [x] **EGR-AUTH-002**: When a `CONNECT` or forward request arrives without a `Proxy-Authorization` header (and, for `CONNECT`, without credentials EGR-AUTH-006 accepts) on a connection whose peer is not attributed to the session (EGR-AUTH-007), the system shall respond `407` with `Proxy-Authenticate: Basic realm="muzzle"`, keep the connection open for a retry, and record `net.request` with decision `challenge` and reason `proxy_auth_required`, which is not a denial. When the request's target parses, the record shall carry its destination (`dest`, `host`, `port`, `path`, `query_keys`) as an allowed request's record would.
- [x] **EGR-AUTH-003**: If a request's `Proxy-Authorization` is not Basic credentials with user `muzzle` and the session's proxy token, then the system shall respond `407`, close the connection, and record `net.request` with reason `client_unauthenticated`. The token comparison shall be constant-time.
- [x] **EGR-AUTH-004**: If more than 20 authentication failures occur within one second across the listener, then the system shall close further connections that fail authentication without a response for the rest of that second.
- [x] **EGR-AUTH-005**: On Linux, the system shall serve a proxy connection only if its peer port has been published by the connect supervisor (LNX-NET-001). It shall wait up to 100 ms for publication, then close the connection and record `net.request` with reason `client_unauthenticated`.
- [x] **EGR-AUTH-007**: When a `CONNECT` or forward request arrives without credentials (as in EGR-AUTH-002), the system shall ask the platform layer whether the connection's peer is a process inside the session's sandbox (MAC-NET-008; on Linux, yes for every connection served under EGR-AUTH-005), at most once per connection. If the answer is yes, the system shall serve that request and every later credential-less request on the connection as authenticated, and their `net.request` records shall carry `"client": "peer"`. The system shall not ask for a request whose credentials are present, whether or not they are valid.
- [x] **EGR-AUTH-008**: When an EGR-AUTH-007 lookup answers no, the system shall count one authentication failure toward EGR-AUTH-004 before answering per EGR-AUTH-002; a later credential-less request on the same connection reuses that answer and counts nothing. While EGR-AUTH-004's limit is reached, the system shall close a credential-less connection without a response and without a lookup.
- [x] **EGR-AUTH-006**: When a `CONNECT` request carries no `Proxy-Authorization` header and an `Authorization` header holding Basic credentials for user `muzzle`, the system shall treat that header as the request's `Proxy-Authorization` (EGR-AUTH-003, including its failure response, record and count toward EGR-AUTH-004); an `Authorization` header holding anything else shall be answered as EGR-AUTH-002 provides. The system shall never read a forward request's `Authorization` as proxy credentials.

## HTTP Parsing and Re-serialization

- [x] **EGR-HTTP-001**: If a parsed request has any of the following, then the system shall respond `400` with reason `malformed_request` and close the connection:
  - a request line other than `METHOD SP target SP HTTP/1.1` or `HTTP/1.0` terminated by CRLF;
  - a bare LF line ending;
  - a header name outside the token grammar, or whitespace before the colon;
  - a header value containing NUL, CR or LF, or obsolete line folding;
  - both `Content-Length` and `Transfer-Encoding`;
  - more than one `Content-Length`, or one that isn't a plain decimal up to 2^63−1;
  - a `Transfer-Encoding` other than exactly `chunked`;
  - an invalid chunk size line or an unterminated chunk or trailer section;
  - a header section over 64 KiB or over 100 fields;
  - a missing (HTTP/1.1) or duplicated `Host`;
  - the HTTP/2 connection preface on the plaintext listener.
- [x] **EGR-HTTP-002**: The system shall build every upstream request from its parsed fields: method, target, version `HTTP/1.1`, header fields in received order after hygiene and credential edits, and a body re-framed by muzzle. It shall never copy raw client bytes to the upstream on a parsed connection.
- [x] **EGR-HTTP-003**: The system shall read the next request from a client connection only after the response to the previous request is complete.
- [x] **EGR-HTTP-004**: The system shall not send requests from more than one client connection over the same upstream connection.
- [x] **EGR-HTTP-005**: Before forwarding a parsed request, the system shall remove `Proxy-Authorization`, `Proxy-Connection`, `Proxy-Authenticate`, `Connection`, `Keep-Alive`, `TE` (except `TE: trailers` on HTTP/2), `Trailer`, `Upgrade` (except in an upgrade handshake), and every field named in `Connection`.
- [x] **EGR-HTTP-006**: If an intercepted request's `Host` or `:authority` differs from the `CONNECT` host (ignoring a port equal to the `CONNECT` port), then the system shall respond `421` with reason `host_mismatch` and shall not forward the request.
- [x] **EGR-HTTP-007**: If an absolute-form forward request's `Host` differs from the target URI's authority, then the system shall respond `400`.
- [x] **EGR-HTTP-008**: If an upstream response's framing violates the rules of EGR-HTTP-001 that apply to responses, then the system shall respond `502` with reason `upstream_malformed` and close both connections.

## Request Handling

- [x] **EGR-REQ-001**: The system shall accept `CONNECT host:port`, absolute-form `http://` requests and absolute-form `https://` requests, and shall respond `400` to origin-form requests and to any other scheme.
- [x] **EGR-REQ-002**: When an allowed absolute-form `http://` request is received, the system shall pass it to GATE evaluation and forward it in plaintext, without credential substitution.
- [x] **EGR-REQ-003**: When an allowed absolute-form `https://` request is received, the system shall originate TLS to the upstream with full verification (EGR-TLS-004) and process the request as an intercepted request.
- [x] **EGR-REQ-004**: The system shall normalize each target host by lowercasing, IDNA-to-punycode conversion and trailing-dot removal, and shall respond `400` if normalization fails.
- [x] **EGR-REQ-005**: The system shall match an IP-literal target only against IP-literal allow entries.
- [x] **EGR-REQ-006**: If a target is a link-local, cloud-metadata or unspecified IP literal, then the system shall respond `403` with reason `destination_address_blocked` without consulting GATE.
- [x] **EGR-REQ-010**: When a target is the name `localhost` or a loopback IP literal, the system shall connect to the loopback address only if the port is listed in `network.loopback_ports` or the platform reports it session-listened (LNX-NET-009, MAC-NET-006), without consulting GATE's network-access decision. It shall repeat the session-listened check after connecting and, if it then fails, close the connection and refuse the request. Otherwise it shall respond `403` with reason `loopback_not_session_listener` and a body naming the port and `network.loopback_ports`.
- [x] **EGR-REQ-007**: When a target matches no `network.allow` entry and no session approval, the system shall call GATE's network-access decision with the host, port, requesting process where known, whether a credential placeholder was seen, and, for an IP-literal target, whether it is a private address.
- [x] **EGR-REQ-008**: When a request is denied for lack of an allow entry or approval, the system shall respond `403` with header `X-Muzzle-Denied: <reason>` and a one-line body, shaped by EGR-REQ-011, naming the host and the `network.allow` setting that would allow it.
- [x] **EGR-REQ-011**: When the system answers a request other than `CONNECT` with a `403`, `421` or `503` carrying a body line, it shall send `Content-Type: application/json; charset=utf-8` and the body `{"message":<line>,"error":<line>}` (JSON strings, the line without its trailing newline) when the request's `Accept` lists a media range whose subtype is `json` or ends in `+json`, compared case-insensitively and ignoring parameters, or the request's host is `api.github.com` or `uploads.github.com`; otherwise it shall send `Content-Type: text/plain; charset=utf-8` and the line. The status and `X-Muzzle-Denied` shall not depend on the shape.
- [x] **EGR-REQ-009**: The system shall record a `net.request` for every `CONNECT` and forward request, and for every intercepted request, including mode (`tunnel`, `intercept` or `forward`), whether it was chained through a corporate proxy, and the decision.

## DNS

- [x] **EGR-DNS-001**: The system shall resolve hostnames with the platform resolver (`getaddrinfo`) on a pool of 4 threads with a queue of at most 64 lookups. If the queue is full, then it shall respond `503` with reason `dns_busy`.
- [x] **EGR-DNS-002**: If a lookup has not completed within 5 s, then the system shall respond `502` with reason `dns_timeout` to every request waiting on it.
- [x] **EGR-DNS-003**: The system shall share one resolution among concurrent lookups of the same host, cache successful results for 30 s and failures for 5 s.
- [x] **EGR-DNS-004**: The system shall record a `dns.resolve` event for every resolution.
- [x] **EGR-DNS-005**: The system shall resolve a hostname only after it matched a `network.allow` entry or a session approval, or GATE allowed the request; a request GATE denies shall cause no resolution, chaining or not.

## Destination Addresses

- [x] **EGR-DST-001**: Before classifying an IPv6 address, the system shall extract an embedded IPv4 address from the IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) and 6to4 (`2002::/16`) forms, and classify the embedded address as IPv4.
- [x] **EGR-DST-002**: The system shall never connect upstream to an address in `127.0.0.0/8`, `::1`, `0.0.0.0/8`, `::`, `169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`, `192.0.0.192`, `224.0.0.0/4`, `ff00::/8` or `240.0.0.0/4`.
- [x] **EGR-DST-003**: The system shall connect upstream to an address in `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` or `100.64.0.0/10` only when the host matched an exact-host `network.allow` entry (including one added by a permanent allowlisting this session), or when the target is that IP literal and it matched an allow entry or a session or prompt approval.
- [x] **EGR-DST-004**: The system shall discard resolved addresses that EGR-DST-002 or EGR-DST-003 forbid. If none remain, then it shall respond `403` with reason `private_address_needs_allow` when EGR-DST-003 alone discarded a private address, naming that address and the `network.allow` entry that would reach it, and otherwise with reason `destination_address_blocked`.
- [x] **EGR-DST-005**: The system shall connect only to addresses it classified, and shall not re-resolve the host between classification and connect.
- [x] **EGR-DST-006**: When connecting upstream, the system shall try addresses in resolver order, starting the next attempt if the current one has not succeeded within 250 ms, with an overall timeout of 10 s.
- [x] **EGR-DST-007**: The system shall enable TCP keepalive on every upstream socket it opens, with the first probe after 30 s idle, probes every 10 s, and the connection dropped after 3 unanswered probes.
- [x] **EGR-DST-008**: When a request held for a GATE decision is allowed and its upstream connection has closed before any byte of the request was sent on it, the system shall open one new upstream connection under the same destination checks and send the request there; if that connection fails, it shall respond `502` with reason `upstream_closed`.
- [x] **EGR-DST-009**: When an HTTP/1.1 upstream connection fails, the system shall respond `502` with reason `upstream_closed` to a request whose response head has not been sent, and otherwise close the client connection.

## Corporate Upstream Proxy

- [x] **EGR-UP-001**: The system shall read from the inherited-environment snapshot (CLI-RUN-005) the inherited `https_proxy`, `HTTPS_PROXY`, `http_proxy`, `HTTP_PROXY`, `all_proxy`, `ALL_PROXY`, `no_proxy` and `NO_PROXY` values, preferring the lowercase form of each pair.
- [x] **EGR-UP-002**: Where an inherited `http://` or `https://` upstream proxy is set, for each destination not excluded by the inherited no-proxy list (curl's matching rules), the system shall reach that destination through the upstream proxy, using `CONNECT` for TLS and tunnels and an absolute-form request for plain HTTP.
- [x] **EGR-UP-003**: The system shall send userinfo credentials from the inherited proxy URL as Basic `Proxy-Authorization` to that upstream proxy only, and shall not place them in the agent's environment.
- [x] **EGR-UP-004**: If the inherited proxy URL uses a `socks` scheme, then the system shall not use it, and shall print one startup warning.
- [x] **EGR-UP-005**: While chaining through an upstream proxy, when local resolution of the destination succeeds, the system shall apply EGR-DST-002 to EGR-DST-004. When local resolution fails, it shall proceed by hostname through the upstream proxy.
- [x] **EGR-UP-006**: If the upstream proxy demands an authentication scheme other than Basic, then the system shall respond `502` with reason `upstream_proxy_auth`.

## Mode

- [x] **EGR-MODE-001**: The system shall intercept a `CONNECT` when the host matches an active credential destination, a gate inspection rule's host, or a code-and-package host, and shall tunnel it otherwise.
- [x] **EGR-MODE-002**: For every `CONNECT`, the system shall read the client's first bytes with a 10 s timeout, and close the connection with reason `tls_peek_timeout` on expiry.
- [x] **EGR-MODE-003**: If the client's ClientHello carries an SNI different from the `CONNECT` host, or carries no SNI while the `CONNECT` target is a hostname, then the system shall close the connection with reason `sni_mismatch`.
- [x] **EGR-MODE-004**: If a `CONNECT` that would be intercepted does not begin with a TLS ClientHello, then the system shall deny it with reason `intercept_requires_tls`.
- [x] **EGR-MODE-005**: While tunneling, the system shall copy bytes in both directions without parsing them.

## TLS Interception

- [x] **EGR-TLS-001**: The system shall present, for an intercepted host, a leaf certificate signed by the muzzle CA, with an ECDSA P-256 key, a SAN equal to the host (DNS name or IP address), `basicConstraints CA:FALSE`, `keyUsage digitalSignature`, `extendedKeyUsage serverAuth`, subject and authority key identifiers, and validity from 1 h before minting to 24 h after.
- [x] **EGR-TLS-002**: The system shall cache leaf certificates per host, at most 1024 with least-recently-used eviction, and shall mint a new leaf when the cached one has less than 1 h of validity left.
- [x] **EGR-TLS-003**: When intercepting, the system shall offer the client's ALPN list to the upstream, complete the upstream handshake, and then select for the client exactly the protocol the upstream selected, or none if the upstream selected none.
- [x] **EGR-TLS-004**: The system shall verify every upstream certificate with the platform verifier (Security.framework trust evaluation on macOS; webpki against the system bundle on Linux), additionally trusting the inherited CA certificates (EGR-TRUST-003), with hostname verification. No option shall disable this verification.
- [x] **EGR-TLS-005**: If upstream certificate verification fails, then the system shall respond `502` to the client with reason `upstream_tls_invalid`.
- [x] **EGR-TLS-006**: On HTTP/2 upstream connections, the system shall set `SETTINGS_ENABLE_PUSH` to 0, and shall reject client requests that carry connection-specific fields, uppercase field names, or an `:authority` that violates EGR-HTTP-006.
- [x] **EGR-TLS-007**: When a client aborts the TLS handshake with an untrusted-certificate alert, the system shall record `net.request` with reason `client_tls_untrusted`.

## HTTP/2

- [x] **EGR-H2-001**: When `h2` is selected on an intercepted connection, the system shall carry each client stream on exactly one stream of a single upstream HTTP/2 connection dedicated to that client connection.
- [x] **EGR-H2-002**: The system shall not create an asynchronous runtime for a connection before `h2` has been selected on it.
- [x] **EGR-H2-003**: If an HTTP/2 request lacks any of `:method`, `:scheme`, `:path` or `:authority`, repeats one, carries another pseudo-header or a response pseudo-header, has `:scheme` other than `https`, or has a `:path` that is empty or does not start with `/` (other than `*` with `OPTIONS`), then the system shall refuse that stream, with `400` and reason `malformed_request` or, where the HTTP/2 layer rejects it first, with `RST_STREAM` `PROTOCOL_ERROR`, and shall not forward it.
- [x] **EGR-H2-004**: If an HTTP/2 request carries a `Host` field whose value differs from `:authority`, then the system shall respond `400` with reason `malformed_request` on that stream and shall not forward it.
- [x] **EGR-H2-005**: If an HTTP/2 request's `:method` is `CONNECT`, then the system shall respond `405` with reason `h2_connect_unsupported` on that stream, and the system shall never send `SETTINGS_ENABLE_CONNECT_PROTOCOL` to a client.
- [x] **EGR-H2-006**: While one HTTP/2 stream awaits a GATE or CRED decision, the system shall continue to accept, evaluate and forward the connection's other streams.
- [x] **EGR-H2-007**: When an HTTP/2 stream is refused or denied, the system shall answer that stream alone with the status, `X-Muzzle-Denied` reason and body (EGR-REQ-011) an HTTP/1.1 request would get, and shall keep the connection's other streams open.
- [x] **EGR-H2-008**: The system shall advertise to HTTP/2 clients `SETTINGS_MAX_CONCURRENT_STREAMS` 100 and `SETTINGS_MAX_HEADER_LIST_SIZE` 65536, shall never send `PUSH_PROMISE`, and shall refuse streams beyond the limit with `REFUSED_STREAM`.
- [x] **EGR-H2-009**: The system shall release HTTP/2 flow-control capacity to the client for a request body only as the upstream stream accepts the data, and to the upstream for a response body only as the client stream accepts it.
- [x] **EGR-H2-010**: The system shall pass an HTTP/2 response's body through the stream's own CRED scrubber under the same plan as HTTP/1.1 (CRED-SCR-005/006), and forward response trailers after hop-by-hop removal.
- [x] **EGR-H2-011**: When the upstream resets a stream, the system shall reset the matching client stream; when the upstream HTTP/2 connection fails, the system shall respond `502` with reason `upstream_closed` on every open stream it had sent upstream whose response head has not been sent, and reset the others it had sent upstream; a stream still held for a GATE decision follows EGR-DST-008.
- [x] **EGR-H2-012**: The system shall record one `net.request` per HTTP/2 stream, with mode `intercept`, the stream's method and target, and its decision.

## Degraded and Shutdown

- [x] **EGR-FAIL-001**: While the session is degraded, the system shall respond `503` with reason `audit_degraded` to every new `CONNECT`, forward and intercepted request (AUD-FAIL-003).
- [x] **EGR-FAIL-002**: When the session becomes degraded, the system shall close every open tunnel and intercepted connection (AUD-FAIL-003).
- [x] **EGR-FAIL-003**: When PROC's forced shutdown phase ends, the system shall close every open proxy connection.

## Certificate Authority

- [x] **EGR-CA-001**: When no muzzle CA exists for the user, the system shall generate one: ECDSA P-256, `CA:TRUE` with `pathlen:0`, `keyUsage keyCertSign, cRLSign`, a subject key identifier, 10-year validity, and subject `CN=muzzle local interception CA (<username>@<hostname>)`.
- [x] **EGR-CA-002**: The system shall store the CA private key at `<state dir>/ca/ca.key` with mode `0600`, and shall never write it anywhere else.
- [x] **EGR-CA-003**: When `muzzle trust rotate` runs, the system shall generate a new CA and rebuild the trust dir. If the previous CA is installed in the login keychain, it shall remove it and install the new one.
- [x] **EGR-CA-004**: When several sessions start at once and no CA exists, the system shall generate exactly one CA, holding an exclusive `flock` on `<state dir>/ca/ca.lock` while it checks for the CA and generates it, so every session signs with the CA whose certificate is on disk and in the trust files.

## Trust Files

- [x] **EGR-TRUST-001**: The system shall maintain in the trust dir `bundle.pem` (inherited CA certificates, platform roots, muzzle CA), `extra.pem` (inherited CA certificates, muzzle CA) and `muzzle-ca.pem` (muzzle CA), each containing only certificates.
- [x] **EGR-TRUST-002**: The system shall write each trust file to a temp file in the trust dir created exclusively without following symlinks, with mode `0644`, `fsync` it, and rename it into place.
- [x] **EGR-TRUST-003**: The system shall collect inherited CA certificates from files named by the inherited `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO` and `AWS_CA_BUNDLE`, and from `*.pem`, `*.crt` and `*.0` files in the inherited `SSL_CERT_DIR`. It shall read at most 4 MiB per file, skip non-certificate PEM blocks, and emit one warning notice to the CLI (CLI-OUT-002) per unreadable or oversized file.
- [x] **EGR-TRUST-004**: On Linux, the system shall take platform roots from the first existing of `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem` and `/etc/ssl/cert.pem`. On macOS, it shall take the System Roots anchors plus admin- and user-domain certificates whose trust settings make them trusted roots for SSL, and exclude certificates marked distrusted. On both platforms, an inherited `SSL_CERT_FILE` or `SSL_CERT_DIR` shall not change which platform roots are taken.
- [x] **EGR-TRUST-005**: The system shall remove duplicate certificates by hash, and order bundle contents as inherited, platform, muzzle CA.
- [x] **EGR-TRUST-006**: At session start, the system shall compare a cache key (path, size, mtime and inode of every inherited CA source and the Linux system bundle; the muzzle CA fingerprint; on macOS, a 24 h age limit) with the key stored in the trust dir:
  - if it matches, it shall not rebuild;
  - if it differs and trust files exist, it shall use the existing files and rebuild in the background;
  - if no trust files exist, or the muzzle CA fingerprint changed, it shall rebuild before spawning the agent.
- [x] **EGR-TRUST-007**: When `muzzle trust refresh` runs, the system shall rebuild the trust dir.

## Trust Commands

- [x] **EGR-CMD-001**: When `muzzle trust install` runs on macOS, the system shall add `muzzle-ca.pem` to the login keychain as a trusted root for the SSL policy only, in the user trust domain, first creating muzzle's CA and `<cache>/trust/` (mode `0700`) if this machine has never run a session.
- [x] **EGR-CMD-002**: If `muzzle trust install` runs on macOS without a GUI login session, then the system shall print that the command requires a logged-in GUI session and exit non-zero.
- [x] **EGR-CMD-003**: When `muzzle trust uninstall` runs on macOS, the system shall delete the muzzle CA certificate and its trust settings from the login keychain.
- [x] **EGR-CMD-004**: When `muzzle trust install` or `uninstall` runs on Linux, the system shall print that no installation is needed and exit 0.

## Agent Environment

- [x] **EGR-ENV-001**: The system shall set `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `http_proxy`, `https_proxy` and `all_proxy` in the agent's environment to `http://muzzle:<token>@127.0.0.1:<port>`.
- [x] **EGR-ENV-002**: The system shall set `NO_PROXY` and `no_proxy` in the agent's environment to `localhost,127.0.0.1,::1` on Linux, and to the empty string on macOS so that proxy-aware clients send loopback HTTP to the proxy (EGR-REQ-010).
- [x] **EGR-ENV-003**: The system shall set `npm_config_proxy`, `npm_config_https_proxy`, `YARN_HTTP_PROXY`, `YARN_HTTPS_PROXY`, `CARGO_HTTP_PROXY` and `PIP_PROXY` to the proxy URL, `npm_config_noproxy` to the `NO_PROXY` value, and `NODE_USE_ENV_PROXY` to `1`.
- [x] **EGR-ENV-004**: The system shall set `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `PIP_CERT`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`, `AWS_CA_BUNDLE`, `NIX_SSL_CERT_FILE`, `DENO_CERT` and `HEX_CACERTS_PATH` to the trust dir's `bundle.pem`, set `NODE_EXTRA_CA_CERTS` to `extra.pem`, and remove `SSL_CERT_DIR`.
- [x] **EGR-ENV-005**: The system shall append its `GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>` entries after any inherited entries without renumbering them, update `GIT_CONFIG_COUNT`, and include `http.proxy` set to the proxy URL.

## Git over SSH

- [x] **EGR-GIT-001**: For each exact hostname in `network.allow`, the system shall add `GIT_CONFIG` entries mapping `git@<host>:` and `ssh://git@<host>/` to `https://<host>/` through both `url.<base>.insteadOf` and `url.<base>.pushInsteadOf`.
- [x] **EGR-GIT-002**: When git is first needed and its version is below 2.31, the system shall emit one warning notice to the CLI that SSH remotes won't be rewritten.
- [x] **EGR-GIT-003**: After spawning the agent, the system shall parse the user's global git config and the project's git config without executing anything, and emit one warning notice to the CLI per `insteadOf` or `pushInsteadOf` rule that rewrites an allowed host's HTTPS URL into an SSH form, naming the file and key.
- [x] **EGR-GIT-004**: When the system denies a git smart-HTTP push request (`POST` to a path ending `/git-receive-pack` whose body starts with push commands), it shall respond `200` with `Content-Type: application/x-git-receive-pack-result` and a report-status of `unpack ok` and `ng <ref> muzzle: denied (<reason>)` for each pushed ref; when the request's capabilities include `side-band-64k` or `side-band`, the report shall be sent on band 1, preceded by each line of the denial text on band 2; over HTTP/1.1 the rest of the request body shall be read and discarded first.

## Response Observers

- [x] **EGR-RESP-001**: When the system forwards an intercepted request for which GATE supplied a response observer, it shall pass the observer the final response's status and headers once, then the response body in order as received from upstream (before CRED's scrubber), de-chunked and decompressed when `Content-Encoding` is `gzip`, `deflate` or `br`, each run before forwarding the corresponding bytes to the client, over HTTP/1.1 and HTTP/2, and shall forward the response to the client exactly as it would without an observer.
- [x] **EGR-RESP-002**: The system shall tell a response observer once how the response ended: `complete` when the body ended by its framing, or `cut_off` when the body ended early, the upstream connection failed, either side reset the stream, decoding failed, the client went away, or the observer panicked; after `cut_off` it shall pass the observer nothing more, and an observer's panic shall not affect the response.
- [x] **EGR-RESP-003**: The system shall not pass an interim `1xx` response to a response observer, and when a request is sent again on a redialed upstream (EGR-DST-008, EGR-H2-011), shall pass only the response to the request as last sent.
- [x] **EGR-RESP-004**: The system shall decode a response for its observer incrementally, passing at most 64 KiB of decoded bytes per call and holding no more decoded output than that between calls; once the decoded bytes passed would exceed the observer's declared limit, it shall report `cut_off` (EGR-RESP-002) and stop decoding for it; once the observer reports that it is done, it shall stop decoding and pass it nothing more. Decoding for an observer shall never refuse or alter the response.

## Performance

- [ ] **EGR-PERF-001**: With valid trust files present, the proxy's share of session startup shall be at most 150 µs on the reference Linux benchmark hardware and at most 250 µs on the reference macOS benchmark hardware.
- [x] **EGR-PERF-002**: The proxy shall add at most 1 ms at p99 to a request, excluding upstream network time and TLS handshakes, on the reference benchmark hardware.
