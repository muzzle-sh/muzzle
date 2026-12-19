//! muzzle's own writes pass its integrity check under a loose umask (POL-LOC-007). Its own
//! test binary: the umask is per process.

use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use muzzle_cli::secret::{self, SecretEnv, SecretInput, SecretState, SecretStore};
use sandbox_core::policy::locations::{check_integrity, integrity_items};
use sandbox_core::policy::{EnvSnapshot, Locations};

#[derive(Default)]
struct Store(RefCell<Vec<String>>);
impl SecretStore for Store {
    fn available(&self) -> Result<(), String> {
        Ok(())
    }
    fn set(&self, name: &str, _: &[u8]) -> Result<(), String> {
        self.0.borrow_mut().push(name.into());
        Ok(())
    }
    fn rm(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn probe(&self, _: &str) -> SecretState {
        SecretState::Missing
    }
}

struct Given(Vec<u8>);
impl SecretInput for Given {
    fn read_hidden(&mut self, _: &str) -> std::io::Result<Vec<u8>> {
        Ok(self.0.clone())
    }
    fn read_stdin(&mut self) -> std::io::Result<Vec<u8>> {
        Ok(self.0.clone())
    }
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

// @spec POL-LOC-007
#[test]
fn loc_007_own_writes_pass_integrity_under_umask_002() {
    // SAFETY: umask is process-wide; this binary has only this test.
    unsafe { libc::umask(0o002) };
    let d = tempfile::tempdir().unwrap();
    // A fresh home: none of muzzle's directories exist yet, nor ~/.config or ~/.cache.
    let home = d.path().join("home");
    std::fs::create_dir(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
    let loc = Locations::resolve(
        &home,
        &EnvSnapshot::from_pairs(std::iter::empty::<(String, String)>()),
    );

    // Signing in: `secret set` stores the value and binds it in the user config.
    let store = Store::default();
    let env = SecretEnv {
        config_dir: loc.config_dir.clone(),
        state_dir: loc.state_dir.clone(),
        store: &store,
    };
    let o = secret::set(
        "claude-oauth",
        false,
        &mut Given(b"sk-ant-oat01-x".to_vec()),
        &env,
    );
    assert_eq!(o.code, 0, "{}", o.output);
    // The trust dir, built at session start and by `muzzle setup`.
    egress::trust::rebuild(
        &loc.cache_dir.join("trust"),
        &[],
        &[],
        b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
        &egress::trust::CacheKey("k".into()),
    )
    .unwrap();

    for p in [
        &loc.config_dir,
        &loc.cache_dir,
        &loc.cache_dir.join("trust"),
    ] {
        assert_eq!(mode(p), 0o700, "{}", p.display());
    }
    assert_eq!(mode(&loc.config_dir.join("config.toml")) & 0o022, 0);
    // The state dir as `muzzle setup` makes it, then the whole POL-LOC-005 check.
    std::fs::create_dir_all(loc.state_dir.parent().unwrap()).unwrap();
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&loc.state_dir)
            .unwrap();
    }
    check_integrity(&integrity_items(&loc, None)).unwrap_or_else(|e| panic!("{e}"));
}
