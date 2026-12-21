//! `muzzle secret` (CLI-SEC).

use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use sandbox_core::policy::{LayerKind, Source, builtin, parse_layer};

/// The OS secret store holding `os-store:muzzle/<name>` items.
pub trait SecretStore {
    /// `Err` names the missing service when no provider is available.
    fn available(&self) -> Result<(), String>;
    fn set(&self, name: &str, value: &[u8]) -> Result<(), String>;
    fn rm(&self, name: &str) -> Result<(), String>;
    /// Whether `muzzle/<name>` can be read by this build without any OS dialog (CLI-DOC-004).
    fn probe(&self, name: &str) -> SecretState;
    /// The same for an item under any service, such as airlock's (CRED-SRC-011).
    fn probe_item(&self, service: &str, account: &str) -> SecretState {
        if service == SERVICE {
            self.probe(account)
        } else {
            SecretState::Missing
        }
    }
}

/// The `os-store:` credentials whose item exists but this build can't read without an OS
/// dialog: on macOS, each read would ask for the password (CRED-SRC-011).
// @spec CRED-SRC-011
pub fn keychain_prompts<'a>(
    creds: impl IntoIterator<Item = (&'a str, &'a sandbox_core::cred::Source)>,
    store: &dyn SecretStore,
) -> Vec<String> {
    creds
        .into_iter()
        .filter_map(|(name, src)| match src {
            sandbox_core::cred::Source::OsStore { service, account }
                if store.probe_item(service, account) == SecretState::Unreadable =>
            {
                Some(name.to_string())
            }
            _ => None,
        })
        .collect()
}

/// The session-start notice for one of them (CRED-SRC-011).
pub fn keychain_prompt_notice(name: &str) -> String {
    format!(
        "{name}: macOS will ask for your password to read it (stored by another program); run muzzle secret set {name} to stop the prompts"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretState {
    Readable,
    Missing,
    Unreadable,
}

/// Where the value comes from.
pub trait SecretInput {
    /// From the terminal with echo disabled.
    fn read_hidden(&mut self, prompt: &str) -> std::io::Result<Vec<u8>>;
    fn read_stdin(&mut self) -> std::io::Result<Vec<u8>>;
}

pub struct SecretEnv<'a> {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub store: &'a dyn SecretStore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub code: i32,
    pub output: String,
}

fn ok(output: String) -> Outcome {
    Outcome { code: 0, output }
}
fn fail(output: String) -> Outcome {
    Outcome { code: 1, output }
}

/// The OS store service name of muzzle's items.
pub const SERVICE: &str = "muzzle";

/// macOS: the login-keychain generic-password item `secret set` writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeychainItem {
    pub service: String,
    pub account: String,
    /// `login.keychain-db` in the user's keychain directory.
    pub keychain: String,
    /// The access list trusts this binary's code-signing designated requirement.
    pub trusted_application: PathBuf,
    /// An existing item is replaced, so its access list is rebuilt.
    pub replace_existing: bool,
}

// @spec CLI-SEC-002
pub fn keychain_item(name: &str, binary: &Path) -> KeychainItem {
    KeychainItem {
        service: SERVICE.into(),
        account: name.into(),
        keychain: "login.keychain-db".into(),
        trusted_application: binary.to_path_buf(),
        replace_existing: true,
    }
}

/// Linux: the Secret Service attributes of the item.
// @spec CLI-SEC-003
pub fn secret_service_attributes(name: &str) -> Vec<(String, String)> {
    vec![
        ("service".into(), SERVICE.into()),
        ("account".into(), name.into()),
    ]
}

/// The message when no Secret Service provider is available.
// @spec CLI-SEC-003
pub fn no_secret_service() -> String {
    "no Secret Service provider is running (org.freedesktop.secrets on the session D-Bus); install and start gnome-keyring or KeePassXC's Secret Service integration".into()
}

fn source_for(name: &str) -> String {
    format!("os-store:{SERVICE}/{name}")
}

fn user_config(env: &SecretEnv) -> PathBuf {
    env.config_dir.join("config.toml")
}

/// User-layer credential entries: (name, source).
fn user_credentials(env: &SecretEnv) -> Result<Vec<(String, String)>, String> {
    let path = user_config(env);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let src = Source {
        provider: "user-file".into(),
        location: path.to_string_lossy().into_owned(),
    };
    let l = parse_layer(&bytes, LayerKind::User, src).map_err(|e| e.to_string())?;
    Ok(l.credentials
        .into_iter()
        .map(|r| (r.value.name, r.value.source))
        .collect())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn strip_newline(mut v: Vec<u8>) -> Vec<u8> {
    if v.last() == Some(&b'\n') {
        v.pop();
        if v.last() == Some(&b'\r') {
            v.pop();
        }
    }
    v
}

// @spec CLI-SEC-001, CLI-SEC-004, CLI-SEC-005
pub fn set(name: &str, stdin: bool, input: &mut dyn SecretInput, env: &SecretEnv) -> Outcome {
    if !valid_name(name) {
        return fail(format!(
            "muzzle: invalid credential name {name:?}: use letters, digits, '-', '_' and '.'\n"
        ));
    }
    let catalog = builtin::catalog_entry(name);
    if catalog.is_none() {
        let bound = match user_credentials(env) {
            Ok(c) => c.iter().any(|(_, s)| *s == source_for(name)),
            Err(e) => return fail(format!("muzzle: {e}\n")),
        };
        if !bound {
            return fail(format!(
                "muzzle: {name:?} is not a catalog credential; add an entry for it to {} first, then run this again:\n\n\
                 [[credentials]]\nname = \"{name}\"\nsource = \"{}\"\ndestinations = [\"api.example.com\"]\ninject = {{ header = \"Authorization\", scheme = \"bearer\" }}\n",
                user_config(env).display(),
                source_for(name)
            ));
        }
    }
    if let Err(e) = env.store.available() {
        return fail(format!("muzzle: {e}\n"));
    }
    let value = if stdin {
        input.read_stdin()
    } else {
        input.read_hidden(&format!("Value for {name}: "))
    };
    let value = match value {
        Ok(v) => strip_newline(v),
        Err(e) => return fail(format!("muzzle: cannot read the value: {e}\n")),
    };
    // @spec CLI-SEC-009
    if value.iter().all(u8::is_ascii_whitespace) {
        return fail(format!(
            "muzzle: the value for {name} is empty; nothing was stored\n"
        ));
    }
    if sandbox_core::cred::source::validate(&value).is_err() {
        return fail(
            "muzzle: invalid value: it must be at least 8 bytes with no control characters\n"
                .into(),
        );
    }
    if let Err(e) = env.store.set(name, &value) {
        return fail(format!("muzzle: cannot store the value: {e}\n"));
    }
    let mut out = format!("Stored {name} as {}.\n", source_for(name));
    if let Some(body) = catalog {
        match bind(env, name, body) {
            Ok(()) => out.push_str(&format!("Bound it in {}.\n", user_config(env).display())),
            Err(e) => {
                return fail(format!(
                    "{out}muzzle: cannot update {}: {e}\n",
                    user_config(env).display()
                ));
            }
        }
    }
    ok(out)
}

/// Write or update the user-layer `[[credentials]]` entry for catalog credential `name`,
/// preserving formatting, through an exclusive temp file renamed into place.
fn bind(env: &SecretEnv, name: &str, body: &str) -> Result<(), String> {
    let path = user_config(env);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "version = 1\n".into(),
        Err(e) => return Err(e.to_string()),
    };
    let mut doc: toml_edit::DocumentMut = text.parse().map_err(|e| format!("{e}"))?;
    let entry: toml_edit::DocumentMut = body.parse().map_err(|e| format!("{e}"))?;
    let mut table = entry.as_table().clone();
    table.insert("source", toml_edit::value(source_for(name)));
    table.set_implicit(false);
    let item = doc
        .entry("credentials")
        .or_insert(toml_edit::Item::ArrayOfTables(
            toml_edit::ArrayOfTables::new(),
        ));
    let arr = item
        .as_array_of_tables_mut()
        .ok_or("credentials is not an array of tables")?;
    let pos = arr
        .iter()
        .position(|t| t.get("name").and_then(|v| v.as_str()) == Some(name));
    match pos.and_then(|i| arr.get_mut(i)) {
        Some(t) => {
            t.clear();
            for (k, v) in table.iter() {
                t.insert(k, v.clone());
            }
        }
        None => arr.push(table),
    }
    write_atomic(&env.config_dir, "config.toml", doc.to_string().as_bytes())
}

fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    // @spec POL-LOC-007
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(|_| "bad path")?;
    // SAFETY: NUL-terminated path.
    let dfd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dfd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    // SAFETY: owned descriptor from open.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(dfd) };
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| e.to_string())?;
    let tmp = format!(
        ".{name}.{}.tmp",
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let ctmp = std::ffi::CString::new(tmp.clone()).unwrap();
    let cname = std::ffi::CString::new(name).unwrap();
    // SAFETY: valid descriptor and names.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            ctmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    // SAFETY: owned descriptor from openat.
    let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let r = f.write_all(bytes).and_then(|_| f.sync_all());
    let r = r.and_then(|_| {
        // SAFETY: valid descriptor and names.
        if unsafe {
            libc::renameat(
                dir_fd.as_raw_fd(),
                ctmp.as_ptr(),
                dir_fd.as_raw_fd(),
                cname.as_ptr(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: valid descriptor.
        unsafe { libc::fsync(dir_fd.as_raw_fd()) };
        Ok(())
    });
    if let Err(e) = r {
        // SAFETY: valid descriptor and name.
        unsafe { libc::unlinkat(dir_fd.as_raw_fd(), ctmp.as_ptr(), 0) };
        return Err(e.to_string());
    }
    Ok(())
}

// @spec CLI-SEC-006
pub fn rm(name: &str, env: &SecretEnv) -> Outcome {
    match env.store.rm(name) {
        Ok(()) => ok(format!(
            "Deleted the stored value of {name}. Its entry in {} stays; the credential is unavailable until you set it again.\n",
            user_config(env).display()
        )),
        Err(e) => fail(format!("muzzle: {e}\n")),
    }
}

// @spec CLI-SEC-007
pub fn list(env: &SecretEnv) -> Outcome {
    match user_credentials(env) {
        Ok(c) if c.is_empty() => ok(format!(
            "No credentials in {}.\n",
            user_config(env).display()
        )),
        Ok(c) => ok(c.iter().map(|(n, s)| format!("{n}\t{s}\n")).collect()),
        Err(e) => fail(format!("muzzle: {e}\n")),
    }
}

// @spec CLI-SEC-008
pub fn reset_placeholders(env: &SecretEnv) -> Outcome {
    match sandbox_core::cred::placeholder::PlaceholderKey::reset(&env.state_dir) {
        Ok(_) => ok(
            "Placeholder key reset. Tools that remembered a key (a placeholder) will ask again.\n"
                .into(),
        ),
        Err(e) => fail(format!("muzzle: cannot reset the placeholder key: {e}\n")),
    }
}
