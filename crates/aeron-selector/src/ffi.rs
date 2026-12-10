use std::cell::{RefCell, UnsafeCell};
use std::ffi::{CStr, CString};
use std::net::SocketAddr;
use std::os::raw::{c_char, c_int, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::thread::ThreadId;
use std::time::Duration;

use aeron_client::{Aeron, Subscription};

use crate::client::SelectorClient;
use crate::error::SelectorError;
use crate::protocol::{
    SELECTOR_VERSION_MAJOR, SELECTOR_VERSION_MINOR, SELECTOR_VERSION_PATCH, SELECTOR_VERSION_TEXT,
};

#[allow(non_camel_case_types)]
pub struct aeron_selector_t {
    owner_thread: ThreadId,
    inner: UnsafeCell<SelectorClient>,
}

#[inline]
unsafe fn is_owner_ptr(selector: *const aeron_selector_t) -> bool {
    *std::ptr::addr_of!((*selector).owner_thread) == std::thread::current().id()
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::new("").unwrap());
}

static TLS_FALLBACK_ERR: &[u8] = b"TLS error unavailable\0";

fn set_errmsg(msg: &str) {
    let clean = msg.replace('\0', " ");
    let cstr = CString::new(clean).unwrap_or_else(|_| CString::new("error").unwrap());
    let _ = LAST_ERROR.try_with(|slot| *slot.borrow_mut() = cstr);
}

#[inline]
fn guard_c_int(f: impl FnOnce() -> c_int) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(rc) => rc,
        Err(_) => {
            set_errmsg("panic across selector FFI boundary");
            -1
        }
    }
}

#[inline]
fn guard_i64(f: impl FnOnce() -> i64) -> i64 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(rc) => rc,
        Err(_) => {
            set_errmsg("panic across selector FFI boundary");
            -1
        }
    }
}

const fn make_version_cstr() -> [u8; SELECTOR_VERSION_TEXT.len() + 1] {
    let bytes = SELECTOR_VERSION_TEXT.as_bytes();
    let mut out = [0u8; SELECTOR_VERSION_TEXT.len() + 1];
    let mut i = 0;
    while i < bytes.len() {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

static VERSION_CSTR: [u8; SELECTOR_VERSION_TEXT.len() + 1] = make_version_cstr();

#[no_mangle]
pub extern "C" fn aeron_selector_version_text() -> *const c_char {
    VERSION_CSTR.as_ptr().cast()
}

#[no_mangle]
pub extern "C" fn aeron_selector_version_major() -> u8 {
    SELECTOR_VERSION_MAJOR
}

#[no_mangle]
pub extern "C" fn aeron_selector_version_minor() -> u8 {
    SELECTOR_VERSION_MINOR
}

#[no_mangle]
pub extern "C" fn aeron_selector_version_patch() -> u8 {
    SELECTOR_VERSION_PATCH
}

#[no_mangle]
pub extern "C" fn aeron_selector_errmsg() -> *const c_char {
    catch_unwind(AssertUnwindSafe(|| {
        LAST_ERROR
            .try_with(|slot| slot.borrow().as_ptr())
            .unwrap_or_else(|_| TLS_FALLBACK_ERR.as_ptr().cast())
    }))
    .unwrap_or_else(|_| TLS_FALLBACK_ERR.as_ptr().cast())
}

/// # Safety
/// `out_selector`, `aeron_handle`, and `daemon_addr` must be valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn aeron_selector_connect_raw(
    out_selector: *mut *mut aeron_selector_t,
    aeron_handle: *const c_void,
    daemon_addr: *const c_char,
) -> c_int {
    guard_c_int(|| {
        if out_selector.is_null() || aeron_handle.is_null() || daemon_addr.is_null() {
            set_errmsg("null pointer argument");
            return -1;
        }
        let Ok(addr_str) = CStr::from_ptr(daemon_addr).to_str() else {
            set_errmsg("non-UTF8 daemon_addr");
            return -1;
        };
        let Ok(addr) = addr_str.parse::<SocketAddr>() else {
            set_errmsg(&format!("invalid daemon address: {addr_str}"));
            return -1;
        };
        let aeron = &*(aeron_handle.cast::<Aeron>());
        match SelectorClient::connect(aeron, addr) {
            Ok(client) => {
                *out_selector = Box::into_raw(Box::new(aeron_selector_t {
                    owner_thread: std::thread::current().id(),
                    inner: UnsafeCell::new(client),
                }));
                0
            }
            Err(e) => {
                set_errmsg(&e.to_string());
                -1
            }
        }
    })
}

/// # Safety
/// `selector` and `subscription_handle` must be valid pointers. `resolved_channel_override` may be null.
#[no_mangle]
pub unsafe extern "C" fn aeron_selector_register_subscription_raw(
    selector: *mut aeron_selector_t,
    subscription_handle: *const c_void,
    resolved_channel_override: *const c_char,
) -> c_int {
    guard_c_int(|| {
        if selector.is_null() || subscription_handle.is_null() {
            set_errmsg("null selector or subscription pointer");
            return -1;
        }
        if !is_owner_ptr(selector) {
            set_errmsg(&SelectorError::WrongThread.to_string());
            return -1;
        }
        let client = &mut *(*selector).inner.get();
        let sub = &*(subscription_handle.cast::<Subscription>());
        let res = if resolved_channel_override.is_null() {
            client.register_subscription(sub)
        } else {
            match CStr::from_ptr(resolved_channel_override).to_str() {
                Ok(ch) => client.register_subscription_raw(sub.registration_id(), sub.stream_id(), ch),
                Err(_) => {
                    set_errmsg("non-UTF8 resolved_channel_override");
                    return -1;
                }
            }
        };
        match res {
            Ok(()) => 0,
            Err(e) => {
                set_errmsg(&e.to_string());
                -1
            }
        }
    })
}

/// # Safety
/// `selector` and `channel` must be valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn aeron_selector_register_subscription_by_id(
    selector: *mut aeron_selector_t,
    registration_id: i64,
    stream_id: i32,
    channel: *const c_char,
) -> c_int {
    guard_c_int(|| {
        if selector.is_null() || channel.is_null() {
            set_errmsg("null selector or channel pointer");
            return -1;
        }
        if !is_owner_ptr(selector) {
            set_errmsg(&SelectorError::WrongThread.to_string());
            return -1;
        }
        let Ok(ch) = CStr::from_ptr(channel).to_str() else {
            set_errmsg("non-UTF8 channel");
            return -1;
        };
        let client = &mut *(*selector).inner.get();
        match client.register_subscription_raw(registration_id, stream_id, ch) {
            Ok(()) => 0,
            Err(e) => {
                set_errmsg(&e.to_string());
                -1
            }
        }
    })
}

/// # Safety
/// `selector` and `subscription_handle` must be valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn aeron_selector_unregister_subscription(
    selector: *mut aeron_selector_t,
    subscription_handle: *const c_void,
) -> c_int {
    guard_c_int(|| {
        if selector.is_null() || subscription_handle.is_null() {
            set_errmsg("null selector or subscription pointer");
            return -1;
        }
        if !is_owner_ptr(selector) {
            set_errmsg(&SelectorError::WrongThread.to_string());
            return -1;
        }
        let client = &mut *(*selector).inner.get();
        let sub = &*(subscription_handle.cast::<Subscription>());
        match client.unregister_subscription(sub) {
            Ok(()) => 0,
            Err(e) => {
                set_errmsg(&e.to_string());
                -1
            }
        }
    })
}

/// # Safety
/// `selector` must be a valid non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn aeron_selector_unregister_subscription_raw(
    selector: *mut aeron_selector_t,
    registration_id: i64,
) -> c_int {
    guard_c_int(|| {
        if selector.is_null() {
            set_errmsg("null selector pointer");
            return -1;
        }
        if !is_owner_ptr(selector) {
            set_errmsg(&SelectorError::WrongThread.to_string());
            return -1;
        }
        let client = &mut *(*selector).inner.get();
        match client.unregister_subscription_raw(registration_id) {
            Ok(()) => 0,
            Err(e) => {
                set_errmsg(&e.to_string());
                -1
            }
        }
    })
}

/// # Safety
/// `selector` must be a valid non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn aeron_selector_await_ready(
    selector: *mut aeron_selector_t,
    timeout_ns: u64,
) -> i64 {
    guard_i64(|| {
        if selector.is_null() {
            set_errmsg("null selector pointer");
            return -1;
        }
        if !is_owner_ptr(selector) {
            set_errmsg(&SelectorError::WrongThread.to_string());
            return -1;
        }
        let client = &mut *(*selector).inner.get();
        match client.await_ready(Duration::from_nanos(timeout_ns)) {
            Ok(n) => n as i64,
            Err(e) => {
                set_errmsg(&e.to_string());
                -1
            }
        }
    })
}

/// # Safety
/// `selector` must be a valid non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn aeron_selector_ready_count(selector: *const aeron_selector_t) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        if selector.is_null() {
            set_errmsg("null selector pointer");
            return 0;
        }
        if !is_owner_ptr(selector) {
            set_errmsg(&SelectorError::WrongThread.to_string());
            return 0;
        }
        (&*(*selector).inner.get()).ready_registration_ids().len()
    }))
    .unwrap_or_else(|_| {
        set_errmsg("panic across selector FFI boundary");
        0
    })
}

/// # Safety
/// `selector` must be a valid non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn aeron_selector_ready_id_at(
    selector: *const aeron_selector_t,
    index: usize,
) -> i64 {
    guard_i64(|| {
        if selector.is_null() {
            set_errmsg("null selector pointer");
            return -1;
        }
        if !is_owner_ptr(selector) {
            set_errmsg(&SelectorError::WrongThread.to_string());
            return -1;
        }
        (&*(*selector).inner.get())
            .ready_registration_ids()
            .get(index)
            .copied()
            .unwrap_or_else(|| {
                set_errmsg("ready_id_at index out of bounds");
                -1
            })
    })
}

/// # Safety
/// `selector` must have been returned by `aeron_selector_connect_raw` (or be null).
#[no_mangle]
pub unsafe extern "C" fn aeron_selector_close(selector: *mut aeron_selector_t) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !selector.is_null() {
            if !is_owner_ptr(selector) {
                set_errmsg(&SelectorError::WrongThread.to_string());
                return;
            }
            let _ = Box::from_raw(selector);
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_null_guards_set_errmsg_and_errmsg_is_valid_cstr() {
        unsafe {
            assert_eq!(aeron_selector_ready_count(std::ptr::null()), 0);
            let msg1 = CStr::from_ptr(aeron_selector_errmsg()).to_str().unwrap();
            assert!(msg1.contains("null"));

            assert_eq!(aeron_selector_ready_id_at(std::ptr::null(), 0), -1);
            let msg2 = CStr::from_ptr(aeron_selector_errmsg()).to_str().unwrap();
            assert!(msg2.contains("null"));

            aeron_selector_close(std::ptr::null_mut());
        }
    }
}
