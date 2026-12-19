//! The agent's proxy and trust environment (EGR-ENV).

use std::path::Path;

use sandbox_core::policy::EnvSnapshot;

pub const LOOPBACK_NO_PROXY: &str = "localhost,127.0.0.1,::1";

pub fn proxy_url(token: &str, port: u16) -> String {
    format!("http://muzzle:{token}@127.0.0.1:{port}")
}

const PROXY_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "npm_config_proxy",
    "npm_config_https_proxy",
    "YARN_HTTP_PROXY",
    "YARN_HTTPS_PROXY",
    "CARGO_HTTP_PROXY",
    "PIP_PROXY",
];
const BUNDLE_VARS: &[&str] = &[
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "PIP_CERT",
    "GIT_SSL_CAINFO",
    "CARGO_HTTP_CAINFO",
    "AWS_CA_BUNDLE",
    "NIX_SSL_CERT_FILE",
    "DENO_CERT",
    "HEX_CACERTS_PATH",
];

/// Variables to set (`Some`) or remove (`None`). `git_config` are extra `GIT_CONFIG_*`
/// entries (the SSH rewrites), appended after `http.proxy`. `loopback_via_proxy` (macOS) empties
/// `NO_PROXY`, so loopback HTTP reaches the proxy (EGR-REQ-010).
// @spec EGR-ENV-001, EGR-ENV-002, EGR-ENV-003, EGR-ENV-004, EGR-ENV-005
pub fn agent_env(
    token: &str,
    port: u16,
    trust_dir: &Path,
    inherited: &EnvSnapshot,
    git_config: &[(String, String)],
    loopback_via_proxy: bool,
) -> Vec<(String, Option<String>)> {
    let url = proxy_url(token, port);
    let mut out: Vec<(String, Option<String>)> = PROXY_VARS
        .iter()
        .map(|k| (k.to_string(), Some(url.clone())))
        .collect();
    for k in ["NO_PROXY", "no_proxy", "npm_config_noproxy"] {
        let v = if loopback_via_proxy {
            ""
        } else {
            LOOPBACK_NO_PROXY
        };
        out.push((k.into(), Some(v.into())));
    }
    out.push(("NODE_USE_ENV_PROXY".into(), Some("1".into())));
    let bundle = trust_dir.join("bundle.pem").display().to_string();
    out.extend(
        BUNDLE_VARS
            .iter()
            .map(|k| (k.to_string(), Some(bundle.clone()))),
    );
    out.push((
        "NODE_EXTRA_CA_CERTS".into(),
        Some(trust_dir.join("extra.pem").display().to_string()),
    ));
    out.push(("SSL_CERT_DIR".into(), None));
    // Appended after the inherited GIT_CONFIG entries, which keep their numbers.
    let base: usize = inherited
        .get("GIT_CONFIG_COUNT")
        .and_then(|v| v.to_str())
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let mut entries = vec![("http.proxy".to_string(), url.clone())];
    entries.extend(git_config.iter().cloned());
    for (i, (k, v)) in entries.iter().enumerate() {
        out.push((format!("GIT_CONFIG_KEY_{}", base + i), Some(k.clone())));
        out.push((format!("GIT_CONFIG_VALUE_{}", base + i), Some(v.clone())));
    }
    out.push((
        "GIT_CONFIG_COUNT".into(),
        Some((base + entries.len()).to_string()),
    ));
    out
}
