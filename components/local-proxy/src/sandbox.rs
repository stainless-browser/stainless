//! Takes away what a helper does not need, so that a mistake in it cannot be used for more.

/// For the whole process, and for good. A TCP listener has to be there already. `profile` is in the
/// language of `sandbox-exec`.
#[cfg(target_os = "macos")]
pub fn enter(profile: &std::ffi::CStr) -> std::io::Result<()> {
    use std::ffi::{CStr, c_char, c_int};
    unsafe extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
        fn sandbox_free_error(error: *mut c_char);
    }
    let mut error = std::ptr::null_mut();
    // SAFETY: the profile ends with a zero byte, and `error` is freed by the function meant for it.
    unsafe {
        if sandbox_init(profile.as_ptr(), 0, &raw mut error) == 0 {
            return Ok(());
        }
        let text = if error.is_null() {
            "unknown reason".to_owned()
        } else {
            let text = CStr::from_ptr(error).to_string_lossy().into_owned();
            sandbox_free_error(error);
            text
        };
        Err(std::io::Error::other(text))
    }
}

#[cfg(not(target_os = "macos"))]
pub fn enter(_profile: &std::ffi::CStr) -> std::io::Result<()> {
    Err(std::io::Error::other("there is none for this system yet"))
}

/// Memory with keys must not end up in a file when the helper crashes.
pub fn no_core_dumps() -> std::io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `none` is valid for the call.
    match unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const none) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}
