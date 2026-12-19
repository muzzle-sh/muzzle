//! Round trip through the login keychain. Ignored by default: it writes a real (temporary)
//! item. Run with `cargo test -p sandbox-macos --test keychain -- --ignored`.

#[cfg(target_os = "macos")]
// @spec CRED-SRC-005, CLI-SEC-002, CLI-SEC-006
#[test]
#[ignore]
fn set_read_replace_remove() {
    use sandbox_macos::keychain;
    let account = format!("selftest-{}", std::process::id());
    keychain::set("muzzle-selftest", &account, b"v1\x00\xff").unwrap();
    assert_eq!(
        keychain::read("muzzle-selftest", &account).unwrap(),
        b"v1\x00\xff"
    );
    keychain::set("muzzle-selftest", &account, b"v2").unwrap();
    assert_eq!(keychain::read("muzzle-selftest", &account).unwrap(), b"v2");
    keychain::remove("muzzle-selftest", &account).unwrap();
    assert!(keychain::read("muzzle-selftest", &account).is_err());
}
