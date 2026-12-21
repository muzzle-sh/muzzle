//! Platform roots ignore an inherited SSL_CERT_FILE / SSL_CERT_DIR. Its own test binary:
//! it changes the process environment, which no other test may observe.

// @spec EGR-TRUST-004
#[test]
fn trust_004_platform_roots_ignore_cert_env() {
    let without = egress::trust::platform_roots();
    assert!(
        without.len() > 10,
        "platform store has roots: {}",
        without.len()
    );
    let dir = tempfile::tempdir().unwrap();
    let one = dir.path().join("one.pem");
    let first = egress::trust::platform_roots().into_iter().next().unwrap();
    std::fs::write(&one, egress::trust::pem_encode(&first)).unwrap();
    // SAFETY: this binary has one test, and nothing else runs alongside it.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", &one);
        std::env::set_var("SSL_CERT_DIR", dir.path());
    }
    let with = egress::trust::platform_roots();
    assert_eq!(
        with.len(),
        without.len(),
        "an inherited SSL_CERT_FILE replaced the platform roots"
    );
}
