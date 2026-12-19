//! Login-keychain generic-password items (CRED-SRC-005, CLI-SEC-002).
//!
//! An item is created by the muzzle binary itself, so the keychain's default access list
//! trusts exactly that binary's code-signing designated requirement. Replacing an item deletes
//! and re-creates it, which rebuilds that access list for the current binary.

use std::ffi::{CString, c_char, c_void};
use std::path::PathBuf;

type OSStatus = i32;
type Ref = *mut c_void;

const ERR_ITEM_NOT_FOUND: OSStatus = -25300;
const ERR_NO_SUCH_KEYCHAIN: OSStatus = -25294;
const ERR_INTERACTION_NOT_ALLOWED: OSStatus = -25308;
const ERR_AUTH_FAILED: OSStatus = -25293;
const ERR_USER_CANCELED: OSStatus = -128;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeychainOpen(path: *const c_char, keychain: *mut Ref) -> OSStatus;
    fn SecKeychainFindGenericPassword(
        keychain_or_array: Ref,
        service_len: u32,
        service: *const c_char,
        account_len: u32,
        account: *const c_char,
        password_len: *mut u32,
        password: *mut *mut c_void,
        item: *mut Ref,
    ) -> OSStatus;
    fn SecKeychainItemFreeContent(attrs: *mut c_void, data: *mut c_void) -> OSStatus;
    fn SecKeychainAddGenericPassword(
        keychain: Ref,
        service_len: u32,
        service: *const c_char,
        account_len: u32,
        account: *const c_char,
        password_len: u32,
        password: *const c_void,
        item: *mut Ref,
    ) -> OSStatus;
    fn SecKeychainItemDelete(item: Ref) -> OSStatus;
    fn SecKeychainSetUserInteractionAllowed(state: u8) -> OSStatus;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: Ref);
}

/// An owned CoreFoundation reference.
struct Cf(Ref);
impl Drop for Cf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: we own one reference.
            unsafe { CFRelease(self.0) };
        }
    }
}

fn describe(status: OSStatus) -> String {
    match status {
        ERR_ITEM_NOT_FOUND => "no such Keychain item".into(),
        ERR_NO_SUCH_KEYCHAIN => "the login keychain was not found".into(),
        ERR_INTERACTION_NOT_ALLOWED => "the Keychain is locked and can't ask here".into(),
        ERR_AUTH_FAILED | ERR_USER_CANCELED => "Keychain access was refused".into(),
        s => format!("Keychain error {s}"),
    }
}

fn lens(service: &str, account: &str) -> Result<(u32, u32), String> {
    let s = u32::try_from(service.len()).map_err(|_| "service name too long".to_string())?;
    let a = u32::try_from(account.len()).map_err(|_| "account name too long".to_string())?;
    Ok((s, a))
}

/// Find an item in the default search list; `Ok(None)` when absent.
fn find(service: &str, account: &str, want_data: bool) -> Result<Option<(Cf, Vec<u8>)>, String> {
    let (sl, al) = lens(service, account)?;
    let mut len = 0u32;
    let mut data: *mut c_void = std::ptr::null_mut();
    let mut item: Ref = std::ptr::null_mut();
    // SAFETY: lengths match the buffers; out-pointers are valid locals.
    let st = unsafe {
        SecKeychainFindGenericPassword(
            std::ptr::null_mut(),
            sl,
            service.as_ptr().cast(),
            al,
            account.as_ptr().cast(),
            if want_data {
                &mut len
            } else {
                std::ptr::null_mut()
            },
            if want_data {
                &mut data
            } else {
                std::ptr::null_mut()
            },
            &mut item,
        )
    };
    if st == ERR_ITEM_NOT_FOUND {
        return Ok(None);
    }
    if st != 0 {
        return Err(describe(st));
    }
    let mut bytes = Vec::new();
    if want_data && !data.is_null() {
        // SAFETY: `data` holds `len` bytes owned by the Security framework until freed.
        bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len as usize) }.to_vec();
        unsafe { SecKeychainItemFreeContent(std::ptr::null_mut(), data) };
    }
    Ok(Some((Cf(item), bytes)))
}

/// Read the password of the generic-password item `service`/`account`.
// @spec CRED-SRC-005
pub fn read(service: &str, account: &str) -> Result<Vec<u8>, String> {
    match find(service, account, true)? {
        Some((_item, bytes)) => Ok(bytes),
        None => Err(describe(ERR_ITEM_NOT_FOUND)),
    }
}

fn login_keychain() -> Result<Cf, String> {
    // SAFETY: getpwuid returns static storage or null; copied immediately.
    let home = unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if pw.is_null() {
            return Err("no password database entry for this user".into());
        }
        PathBuf::from(
            std::ffi::CStr::from_ptr((*pw).pw_dir)
                .to_string_lossy()
                .into_owned(),
        )
    };
    let path = home.join("Library/Keychains/login.keychain-db");
    let c = CString::new(path.to_string_lossy().into_owned()).map_err(|_| "bad keychain path")?;
    let mut kc: Ref = std::ptr::null_mut();
    // SAFETY: valid C string and out-pointer.
    let st = unsafe { SecKeychainOpen(c.as_ptr(), &mut kc) };
    if st != 0 {
        return Err(describe(st));
    }
    Ok(Cf(kc))
}

/// Store `value` as the login-keychain item `service`/`account`, replacing an existing one.
// @spec CLI-SEC-002
pub fn set(service: &str, account: &str, value: &[u8]) -> Result<(), String> {
    remove(service, account)?;
    let kc = login_keychain()?;
    let (sl, al) = lens(service, account)?;
    let vl = u32::try_from(value.len()).map_err(|_| "value too long".to_string())?;
    // SAFETY: lengths match the buffers; the item out-pointer is not needed.
    let st = unsafe {
        SecKeychainAddGenericPassword(
            kc.0,
            sl,
            service.as_ptr().cast(),
            al,
            account.as_ptr().cast(),
            vl,
            value.as_ptr().cast(),
            std::ptr::null_mut(),
        )
    };
    if st != 0 {
        return Err(describe(st));
    }
    Ok(())
}

/// Delete the item if it exists.
// @spec CLI-SEC-006
pub fn remove(service: &str, account: &str) -> Result<(), String> {
    if let Some((item, _)) = find(service, account, false)? {
        // SAFETY: a valid item reference we own.
        let st = unsafe { SecKeychainItemDelete(item.0) };
        if st != 0 && st != ERR_ITEM_NOT_FOUND {
            return Err(describe(st));
        }
    }
    Ok(())
}

/// What a read of `service`/`account` would find, asked with Keychain dialogs turned off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    Readable,
    Missing,
    /// Present, but this binary isn't on its access list (or the keychain is locked).
    Unreadable,
}

/// Check whether this binary can read the item without any dialog (CLI-DOC-004).
// @spec CLI-DOC-004
pub fn probe(service: &str, account: &str) -> Probe {
    // SAFETY: a process-wide flag; restored before returning.
    unsafe { SecKeychainSetUserInteractionAllowed(0) };
    let r = find(service, account, true);
    unsafe { SecKeychainSetUserInteractionAllowed(1) };
    match r {
        Ok(Some(_)) => Probe::Readable,
        Ok(None) => Probe::Missing,
        Err(_) => Probe::Unreadable,
    }
}

/// Whether the login keychain can be opened.
pub fn available() -> Result<(), String> {
    login_keychain().map(|_| ())
}
