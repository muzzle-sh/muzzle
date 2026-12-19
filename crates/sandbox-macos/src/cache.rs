//! Compiling and caching profiles (MAC-CACHE).

use std::ffi::{CStr, CString, c_char, c_void};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use sandbox_core::spec::SandboxError;
use sha2::{Digest, Sha256};

/// How profiles are compiled and applied. [`Backend::System`] resolves the private
/// `sandbox_compile_string`/`sandbox_apply` with `dlsym`; tests substitute others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// The private compile/apply API, when present; otherwise [`Backend::PublicOnly`].
    System,
    /// Behave as if the private API were missing: `sandbox_init` with text in the child.
    PublicOnly,
    /// Every method fails (tests MAC-CACHE-005).
    Broken,
}

/// libsandbox's compiled-profile header: `type` 0 is bytecode.
#[repr(C)]
pub(crate) struct SbProfile {
    pub ty: u32,
    pub reserved: u32,
    pub bytecode: *const c_void,
    pub len: usize,
}

type CompileFn =
    unsafe extern "C" fn(*const c_char, *mut c_void, *mut *mut c_char) -> *mut SbProfile;
type ApplyFn = unsafe extern "C" fn(*const SbProfile) -> i32;
type FreeFn = unsafe extern "C" fn(*mut SbProfile);

#[derive(Clone, Copy)]
pub(crate) struct PrivateApi {
    compile: CompileFn,
    pub apply: ApplyFn,
    free: Option<FreeFn>,
}

fn sym(lib: *mut c_void, name: &CStr) -> *mut c_void {
    unsafe { libc::dlsym(lib, name.as_ptr()) }
}

/// The private API, resolved once.
pub(crate) fn private_api() -> Option<PrivateApi> {
    static API: OnceLock<Option<PrivateApi>> = OnceLock::new();
    *API.get_or_init(|| {
        // The compiler lives in libsandbox, which libSystem doesn't load.
        let lib = unsafe {
            libc::dlopen(
                c"/usr/lib/libsandbox.1.dylib".as_ptr(),
                libc::RTLD_LAZY | libc::RTLD_LOCAL,
            )
        };
        if lib.is_null() {
            return None;
        }
        let c = sym(lib, c"sandbox_compile_string");
        let a = sym(lib, c"sandbox_apply");
        let f = sym(lib, c"sandbox_free_profile");
        if c.is_null() || a.is_null() {
            return None;
        }
        unsafe {
            Some(PrivateApi {
                compile: std::mem::transmute::<*mut c_void, CompileFn>(c),
                apply: std::mem::transmute::<*mut c_void, ApplyFn>(a),
                free: (!f.is_null()).then(|| std::mem::transmute::<*mut c_void, FreeFn>(f)),
            })
        }
    })
}

impl Backend {
    /// Whether the private compile/apply API resolved.
    pub fn has_private_api(self) -> bool {
        self == Backend::System && private_api().is_some()
    }
}

/// What the child applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prepared {
    /// Compiled bytecode for `sandbox_apply`.
    Bytecode { bytes: Vec<u8>, from_cache: bool },
    /// Profile text for `sandbox_init` (no private API).
    Text(std::ffi::CString),
}

/// The cache entry path for a profile (MAC-CACHE-001).
/// Keyed by the profile text's own hash: the text depends on muzzle's generator and on host
/// facts as well as the policy, so nothing else identifies the bytecode it compiles to.
pub fn cache_path(state_dir: &Path, profile: &str, slot: u32, os_build: &str) -> PathBuf {
    state_dir.join("sbcache").join(format!(
        "{}-{slot}-{os_build}.sb.bin",
        hex::encode(Sha256::digest(profile.as_bytes()))
    ))
}

fn sha_path(entry: &Path) -> PathBuf {
    PathBuf::from(format!("{}.sha256", entry.display()))
}

fn fatal(message: String) -> SandboxError {
    SandboxError {
        spec: "MAC-CACHE-005",
        message,
    }
}

/// Read a cache entry whose bytes match its recorded SHA-256.
fn lookup(entry: &Path) -> Option<Vec<u8>> {
    let bytes = std::fs::read(entry).ok()?;
    let want = std::fs::read_to_string(sha_path(entry)).ok()?;
    (hex::encode(Sha256::digest(&bytes)) == want.trim()).then_some(bytes)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp{}", path.display(), std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

/// Store an entry: bytecode first, then its hash (a reader that sees the new hash sees the new
/// bytes; a torn pair fails verification and recompiles).
fn store(entry: &Path, bytes: &[u8]) {
    if let Some(dir) = entry.parent() {
        // @spec POL-LOC-007
        let _ = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir);
    }
    let _ = std::fs::remove_file(sha_path(entry));
    if write_atomic(entry, bytes).is_ok() {
        let _ = write_atomic(
            &sha_path(entry),
            hex::encode(Sha256::digest(bytes)).as_bytes(),
        );
    }
}

/// Look up or compile `profile`. `slot` is `None` for the uncached fallback (MAC-SLOT-004).
/// Returns the prepared artifact and any warnings.
// @spec MAC-CACHE-001, MAC-CACHE-002, MAC-CACHE-004, MAC-CACHE-005
pub fn prepare(
    backend: Backend,
    state_dir: &Path,
    slot: Option<u32>,
    os_build: &str,
    profile: &str,
) -> Result<(Prepared, Vec<String>), SandboxError> {
    match backend {
        Backend::Broken => {
            return Err(fatal(
                "no method to apply a Seatbelt profile is available".into(),
            ));
        }
        _ if !backend.has_private_api() => {
            let text =
                CString::new(profile).map_err(|_| fatal("profile contains a NUL byte".into()))?;
            let w = "the private Seatbelt compile API is unavailable: applying the profile with sandbox_init in the child (slower, uncached)";
            return Ok((Prepared::Text(text), vec![w.into()]));
        }
        _ => {}
    }
    let Some(k) = slot else {
        return Ok((
            Prepared::Bytecode {
                bytes: compile(backend, profile)?,
                from_cache: false,
            },
            vec![],
        ));
    };
    let entry = cache_path(state_dir, profile, k, os_build);
    if let Some(bytes) = lookup(&entry) {
        return Ok((
            Prepared::Bytecode {
                bytes,
                from_cache: true,
            },
            vec![],
        ));
    }
    let bytes = compile(backend, profile)?;
    store(&entry, &bytes);
    Ok((
        Prepared::Bytecode {
            bytes,
            from_cache: false,
        },
        vec![],
    ))
}

/// Compile `profile` with the private API (no cache).
pub fn compile(backend: Backend, profile: &str) -> Result<Vec<u8>, SandboxError> {
    let api = match backend {
        Backend::System => private_api(),
        _ => None,
    }
    .ok_or_else(|| fatal("the private Seatbelt compile API is unavailable".into()))?;
    let text = CString::new(profile).map_err(|_| fatal("profile contains a NUL byte".into()))?;
    let mut err: *mut c_char = std::ptr::null_mut();
    let p = unsafe { (api.compile)(text.as_ptr(), std::ptr::null_mut(), &mut err) };
    if p.is_null() {
        let msg = if err.is_null() {
            "unknown error".to_string()
        } else {
            let m = unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned();
            unsafe { libc::free(err.cast()) };
            m
        };
        return Err(fatal(format!(
            "the generated Seatbelt profile failed to compile: {msg}"
        )));
    }
    let bytes =
        unsafe { std::slice::from_raw_parts((*p).bytecode.cast::<u8>(), (*p).len) }.to_vec();
    if let Some(free) = api.free {
        unsafe { free(p) };
    }
    Ok(bytes)
}

/// Drop a cache entry whose bytecode failed to apply, recompile, store and return the new
/// bytecode (MAC-CACHE-002).
// @spec MAC-CACHE-002
pub fn recompile_after_apply_failure(
    backend: Backend,
    state_dir: &Path,
    slot: u32,
    os_build: &str,
    profile: &str,
) -> Result<Prepared, SandboxError> {
    let entry = cache_path(state_dir, profile, slot, os_build);
    let _ = std::fs::remove_file(sha_path(&entry));
    let _ = std::fs::remove_file(&entry);
    let bytes = compile(backend, profile)?;
    store(&entry, &bytes);
    Ok(Prepared::Bytecode {
        bytes,
        from_cache: false,
    })
}
