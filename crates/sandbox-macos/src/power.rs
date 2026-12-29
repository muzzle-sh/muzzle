//! Keeping the Mac awake while a session's agent runs (CLI-RUN-009): idle sleep froze unattended
//! sessions and cut their upstream connections.

use std::ffi::{CString, c_char, c_void};

type CfRef = *mut c_void;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(alloc: CfRef, s: *const c_char, encoding: u32) -> CfRef;
    fn CFRelease(cf: CfRef);
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOPMAssertionCreateWithName(kind: CfRef, level: u32, name: CfRef, id: *mut u32) -> i32;
    fn IOPMAssertionRelease(id: u32) -> i32;
}

const UTF8: u32 = 0x0800_0100;
const LEVEL_ON: u32 = 255;

fn cfstr(s: &str) -> Option<CfRef> {
    let c = CString::new(s).ok()?;
    // SAFETY: `c` is a valid C string for the call.
    let r = unsafe { CFStringCreateWithCString(std::ptr::null_mut(), c.as_ptr(), UTF8) };
    (!r.is_null()).then_some(r)
}

/// A held `PreventUserIdleSystemSleep` assertion, released on drop. The display may still
/// sleep, and so may the machine when the lid closes or the user asks.
pub struct Awake(u32);

impl Awake {
    /// Take the assertion, named `name` in `pmset -g assertions`; `None` if IOKit refuses.
    pub fn hold(name: &str) -> Option<Awake> {
        let kind = cfstr("PreventUserIdleSystemSleep")?;
        let Some(n) = cfstr(name) else {
            // SAFETY: we own `kind`.
            unsafe { CFRelease(kind) };
            return None;
        };
        let mut id = 0u32;
        // SAFETY: both strings are live CF strings; `id` is a valid out pointer.
        let r = unsafe { IOPMAssertionCreateWithName(kind, LEVEL_ON, n, &mut id) };
        // SAFETY: we own one reference to each.
        unsafe {
            CFRelease(kind);
            CFRelease(n);
        }
        (r == 0).then_some(Awake(id))
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        // SAFETY: we own the assertion.
        unsafe { IOPMAssertionRelease(self.0) };
    }
}
