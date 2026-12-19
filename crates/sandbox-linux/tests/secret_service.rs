//! Round trip against a running Secret Service provider (skipped when none is on the bus).
//! CI and the Lima VMs run it under `dbus-run-session` with an unlocked gnome-keyring.

#[cfg(target_os = "linux")]
// @spec CRED-SRC-005, CLI-SEC-003, CLI-SEC-006
#[test]
fn store_read_delete() {
    use sandbox_linux::secret_service::{Client, Error};
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS");
    let mut c = match Client::connect(bus.as_deref()) {
        Ok(c) => c,
        Err(Error::Unavailable(m)) => {
            eprintln!("skipped: {m}");
            return;
        }
        Err(e) => panic!("{e}"),
    };
    let account = format!("selftest-{}", std::process::id());
    // A provider with no unlocked keyring prompts; headless, the prompt is dismissed.
    match c.store("muzzle test", "muzzle-test", &account, b"v1\x00\xff") {
        Ok(()) => {}
        Err(Error::Dismissed) => {
            eprintln!("skipped: the keyring is locked and its prompt can't be shown");
            return;
        }
        Err(e) => panic!("{e}"),
    }
    assert_eq!(c.read("muzzle-test", &account).unwrap(), b"v1\x00\xff");
    c.store("muzzle test", "muzzle-test", &account, b"v2")
        .unwrap();
    assert_eq!(
        c.read("muzzle-test", &account).unwrap(),
        b"v2",
        "replaced, not duplicated"
    );
    c.delete("muzzle-test", &account).unwrap();
    assert_eq!(c.read("muzzle-test", &account), Err(Error::NotFound));
    assert_eq!(c.delete("muzzle-test", &account), Err(Error::NotFound));
}
