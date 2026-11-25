//! The few libfido2 calls the seat key service needs: list devices, ask a device whether it
//! holds a credential, read PIN retries, sign, and cancel a signature from another thread.
//!
//! This is the only crate in the workspace with `unsafe`. Every libfido2 object is owned by a
//! Rust value whose `Drop` frees it, so no error path leaks one.

mod ffi;
mod pin;

use std::ffi::{CStr, CString, c_int};
use std::fmt;
use std::ptr::{self, NonNull};
use std::sync::{Arc, Mutex, Once, PoisonError};

use ffi::{FIDO_ERR_INTERNAL, FIDO_ERR_INVALID_ARGUMENT, FIDO_OK};
pub use pin::{PIN_CAP, PIN_MIN, PinBuf, PinError};

/// The most devices [`devices`] lists.
const MAX_DEVICES: usize = 64;

/// A libfido2 failure the key service tells apart; everything else is `Other` with the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FidoError {
    NoCredential,
    PinInvalid,
    PinBlocked,
    PinAuthBlocked,
    PinNotSet,
    PinRequired,
    Cancelled,
    Timeout,
    /// Only from [`Device::check_pin`]: the check could not be made (no credential management,
    /// a permission the key refuses, a transport failure). It says nothing about the PIN; the
    /// sign checks it again.
    CouldNotCheck,
    Other(i32),
}

impl FidoError {
    /// The error for a libfido2 return code other than `FIDO_OK`.
    #[must_use]
    pub fn from_code(code: i32) -> Self {
        match code {
            ffi::FIDO_ERR_NO_CREDENTIALS => Self::NoCredential,
            ffi::FIDO_ERR_PIN_INVALID => Self::PinInvalid,
            ffi::FIDO_ERR_PIN_BLOCKED => Self::PinBlocked,
            ffi::FIDO_ERR_PIN_AUTH_BLOCKED => Self::PinAuthBlocked,
            ffi::FIDO_ERR_PIN_NOT_SET => Self::PinNotSet,
            ffi::FIDO_ERR_PIN_REQUIRED => Self::PinRequired,
            ffi::FIDO_ERR_KEEPALIVE_CANCEL => Self::Cancelled,
            ffi::FIDO_ERR_USER_ACTION_TIMEOUT | ffi::FIDO_ERR_ACTION_TIMEOUT => Self::Timeout,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for FidoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCredential => f.write_str("no such credential"),
            Self::PinInvalid => f.write_str("wrong PIN"),
            Self::PinBlocked => f.write_str("PIN blocked"),
            Self::PinAuthBlocked => f.write_str("PIN auth blocked until replug"),
            Self::PinNotSet => f.write_str("no PIN set"),
            Self::PinRequired => f.write_str("PIN required"),
            Self::Cancelled => f.write_str("cancelled"),
            Self::Timeout => f.write_str("timed out"),
            Self::CouldNotCheck => f.write_str("the PIN could not be checked alone"),
            Self::Other(code) => write!(f, "libfido2 error {code}"),
        }
    }
}

impl std::error::Error for FidoError {}

fn check(code: c_int) -> Result<(), FidoError> {
    if code == FIDO_OK {
        Ok(())
    } else {
        Err(FidoError::from_code(code))
    }
}

fn init() {
    static INIT: Once = Once::new();
    // SAFETY: fido_init takes no pointers; `Once` runs it a single time, before any other
    // libfido2 call in this crate, which is what libfido2 asks of it.
    INIT.call_once(|| unsafe { ffi::fido_init(0) });
}

/// A device node libfido2 found, such as `/dev/hidraw3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePath(String);

impl DevicePath {
    /// The device at `path`, as an earlier [`devices`] call named it. Opening a path that is no
    /// security key fails in [`Device::open`].
    #[must_use]
    pub fn new(path: &str) -> Self {
        Self(path.to_owned())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DevicePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Owns a `fido_dev_info_t` array of `MAX_DEVICES` entries.
struct DevList(NonNull<ffi::FidoDevInfo>);

impl Drop for DevList {
    fn drop(&mut self) {
        let mut raw = self.0.as_ptr();
        // SAFETY: `raw` came from fido_dev_info_new(MAX_DEVICES) and is freed once, here.
        unsafe { ffi::fido_dev_info_free(&raw mut raw, MAX_DEVICES) };
    }
}

/// The security keys plugged in now. A libfido2 failure reads as none.
#[must_use]
pub fn devices() -> Vec<DevicePath> {
    init();
    // SAFETY: plain allocation call; a null result is handled below.
    let Some(list) = NonNull::new(unsafe { ffi::fido_dev_info_new(MAX_DEVICES) }) else {
        return Vec::new();
    };
    let list = DevList(list);
    let mut found = 0;
    // SAFETY: `list` holds MAX_DEVICES entries and `found` is a valid out-pointer.
    let code = unsafe { ffi::fido_dev_info_manifest(list.0.as_ptr(), MAX_DEVICES, &raw mut found) };
    if code != FIDO_OK {
        return Vec::new();
    }
    (0..found.min(MAX_DEVICES))
        .filter_map(|i| {
            // SAFETY: `i` is below the count manifest filled in, inside the list `list`
            // keeps alive; the path string lives in that entry, and is copied before
            // `list` drops.
            let path =
                unsafe { ffi::fido_dev_info_path(ffi::fido_dev_info_ptr(list.0.as_ptr(), i)) };
            if path.is_null() {
                return None;
            }
            // SAFETY: libfido2 returns a NUL-terminated string owned by the live entry.
            let path = unsafe { CStr::from_ptr(path) };
            path.to_str().ok().map(|p| DevicePath(p.to_owned()))
        })
        .collect()
}

/// The credential to look for or sign with, as read from an SSH security-key handle file.
#[derive(Debug, Clone, Copy)]
pub struct Credential<'a> {
    /// The FIDO relying party, `ssh:` for most SSH keys.
    pub application: &'a str,
    /// The credential id (SSH's key handle).
    pub handle: &'a [u8],
}

/// What the key returned for one signature: everything an SSH security-key signature needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub signature: Vec<u8>,
    pub flags: u8,
    pub counter: u32,
}

/// The error [`Device::check_pin`] gives for libfido2 return `code`: the PIN's own verdicts
/// stay, and anything else that stops the check is [`FidoError::CouldNotCheck`].
fn pin_check_error(code: c_int) -> FidoError {
    match FidoError::from_code(code) {
        FidoError::Timeout
        | FidoError::Other(
            ffi::FIDO_ERR_UNAUTHORIZED_PERM
            | ffi::FIDO_ERR_PIN_AUTH_INVALID
            | ffi::FIDO_ERR_NOT_ALLOWED
            | ffi::FIDO_ERR_UNSUPPORTED_OPTION
            | ffi::FIDO_ERR_INVALID_COMMAND
            | ffi::FIDO_ERR_TIMEOUT
            | ffi::FIDO_ERR_TX
            | ffi::FIDO_ERR_RX
            | ffi::FIDO_ERR_RX_NOT_CBOR
            | ffi::FIDO_ERR_RX_INVALID_CBOR,
        ) => FidoError::CouldNotCheck,
        e => e,
    }
}

/// Owns a `fido_cbor_info_t`.
struct CborInfo(NonNull<ffi::FidoCborInfo>);

impl CborInfo {
    fn new() -> Result<Self, FidoError> {
        // SAFETY: plain allocation call; a null result is handled below.
        NonNull::new(unsafe { ffi::fido_cbor_info_new() })
            .map(Self)
            .ok_or(FidoError::Other(FIDO_ERR_INTERNAL))
    }
}

impl Drop for CborInfo {
    fn drop(&mut self) {
        let mut raw = self.0.as_ptr();
        // SAFETY: `raw` came from fido_cbor_info_new and is freed once, here.
        unsafe { ffi::fido_cbor_info_free(&raw mut raw) };
    }
}

/// Owns a `fido_credman_metadata_t`.
struct CredmanMetadata(NonNull<ffi::FidoCredmanMetadata>);

impl CredmanMetadata {
    fn new() -> Result<Self, FidoError> {
        // SAFETY: plain allocation call; a null result is handled below.
        NonNull::new(unsafe { ffi::fido_credman_metadata_new() })
            .map(Self)
            .ok_or(FidoError::Other(FIDO_ERR_INTERNAL))
    }
}

impl Drop for CredmanMetadata {
    fn drop(&mut self) {
        let mut raw = self.0.as_ptr();
        // SAFETY: `raw` came from fido_credman_metadata_new and is freed once, here.
        unsafe { ffi::fido_credman_metadata_free(&raw mut raw) };
    }
}

/// Owns a `fido_dev_t`, closing it (if opened) and freeing it on drop.
struct DevHandle {
    ptr: NonNull<ffi::FidoDev>,
    open: bool,
    /// Serialises cancels from several `Canceller` clones.
    cancel_lock: Mutex<()>,
}

// SAFETY: a `fido_dev_t` has no thread affinity; libfido2 keeps no thread-local state for it.
unsafe impl Send for DevHandle {}
// SAFETY: through `&DevHandle` other threads only call fido_dev_cancel, one at a time under
// `cancel_lock`, which libfido2 supports while another thread waits in a device call. Every
// other call goes through `&mut Device`, so at most one of those runs at once.
unsafe impl Sync for DevHandle {}

impl Drop for DevHandle {
    fn drop(&mut self) {
        let mut raw = self.ptr.as_ptr();
        // SAFETY: this is the last owner (the `Arc` is gone), so no call is in flight; `raw`
        // came from fido_dev_new, is closed only if it was opened, and is freed once.
        unsafe {
            if self.open {
                // A failed close leaves nothing to undo; the free below releases it anyway.
                let _ = ffi::fido_dev_close(raw);
            }
            ffi::fido_dev_free(&raw mut raw);
        }
    }
}

/// Owns a `fido_assert_t`.
struct Assert(NonNull<ffi::FidoAssert>);

impl Assert {
    fn new() -> Result<Self, FidoError> {
        // SAFETY: plain allocation call; a null result is handled below.
        NonNull::new(unsafe { ffi::fido_assert_new() })
            .map(Self)
            .ok_or(FidoError::Other(FIDO_ERR_INTERNAL))
    }

    fn first(&self) -> Result<Assertion, FidoError> {
        let a = self.0.as_ptr();
        // SAFETY: `a` is the live assert `self` owns; libfido2 range-checks index 0 and
        // returns null or 0 when there is no statement.
        let (sig, len, flags, counter) = unsafe {
            (
                ffi::fido_assert_sig_ptr(a, 0),
                ffi::fido_assert_sig_len(a, 0),
                ffi::fido_assert_flags(a, 0),
                ffi::fido_assert_sigcount(a, 0),
            )
        };
        if sig.is_null() || len == 0 {
            return Err(FidoError::Other(FIDO_ERR_INTERNAL));
        }
        // SAFETY: libfido2 says `sig` points to `len` bytes owned by the assert, which
        // `self` keeps alive for this borrow; they are copied out before it ends.
        let signature = unsafe { std::slice::from_raw_parts(sig, len) }.to_vec();
        Ok(Assertion {
            signature,
            flags,
            counter,
        })
    }
}

impl Drop for Assert {
    fn drop(&mut self) {
        let mut raw = self.0.as_ptr();
        // SAFETY: `raw` came from fido_assert_new and is freed once, here.
        unsafe { ffi::fido_assert_free(&raw mut raw) };
    }
}

/// One open security key. Calls take `&mut self`, so one runs at a time.
pub struct Device {
    handle: Arc<DevHandle>,
}

impl Device {
    /// Open the device at `path`.
    ///
    /// # Errors
    /// The libfido2 error, or `Other` for a path with a NUL or an allocation failure.
    pub fn open(path: &DevicePath) -> Result<Device, FidoError> {
        init();
        let path =
            CString::new(path.as_str()).map_err(|_| FidoError::Other(FIDO_ERR_INVALID_ARGUMENT))?;
        // SAFETY: plain allocation call; a null result is handled below.
        let ptr = NonNull::new(unsafe { ffi::fido_dev_new() })
            .ok_or(FidoError::Other(FIDO_ERR_INTERNAL))?;
        let mut handle = DevHandle {
            ptr,
            open: false,
            cancel_lock: Mutex::new(()),
        };
        // SAFETY: `handle.ptr` is a fresh, unopened device; `path` is NUL-terminated and
        // outlives the call. On failure `handle` drops and frees the device.
        check(unsafe { ffi::fido_dev_open(handle.ptr.as_ptr(), path.as_ptr()) })?;
        handle.open = true;
        Ok(Device {
            handle: Arc::new(handle),
        })
    }

    /// Bounds every later call on this device to `limit`; one that runs out fails. Without
    /// this, libfido2 waits for a key's answer forever.
    ///
    /// # Errors
    /// The libfido2 error.
    pub fn set_timeout(&mut self, limit: std::time::Duration) -> Result<(), FidoError> {
        let ms = c_int::try_from(limit.as_millis()).unwrap_or(c_int::MAX);
        // SAFETY: the device is open and owned by `self`; the call only stores the limit.
        check(unsafe { ffi::fido_dev_set_timeout(self.handle.ptr.as_ptr(), ms) })
    }

    /// Whether this device holds `cred`, asked without a touch or a PIN.
    ///
    /// # Errors
    /// Any libfido2 failure other than "no such credential".
    pub fn holds(&mut self, cred: &Credential) -> Result<bool, FidoError> {
        match self.assert(cred, &[0; 32], ffi::FIDO_OPT_FALSE, None) {
            Ok(_) => Ok(true),
            Err(FidoError::NoCredential) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// PIN tries left before the key blocks its PIN.
    ///
    /// # Errors
    /// The libfido2 error, or `Other` if the key reports a negative count.
    pub fn retries(&mut self) -> Result<u32, FidoError> {
        let mut left: c_int = 0;
        // SAFETY: the device is open and owned by `self`; `left` is a valid out-pointer.
        check(unsafe { ffi::fido_dev_get_retry_count(self.handle.ptr.as_ptr(), &raw mut left) })?;
        u32::try_from(left).map_err(|_| FidoError::Other(FIDO_ERR_INTERNAL))
    }

    /// Checks `pin` against the key with no touch, by reading the key's credential-management
    /// metadata, which the key allows only with a valid PIN token. A wrong PIN costs one try,
    /// as at a sign. This only spares the owner a misleading screen, since the sign checks the
    /// PIN again, so it fails open: nothing is sent unless the key reports credential
    /// management.
    ///
    /// # Errors
    /// [`FidoError::PinInvalid`], [`FidoError::PinBlocked`], [`FidoError::PinAuthBlocked`],
    /// [`FidoError::PinNotSet`], [`FidoError::PinRequired`] and [`FidoError::Cancelled`] as a
    /// sign gives them. [`FidoError::CouldNotCheck`] for everything else that stops the check:
    /// no credential management, a refused permission, a transport failure or a timeout. The
    /// PIN is then unchecked, and no try was spent unless the key took the PIN.
    pub fn check_pin(&mut self, pin: &PinBuf) -> Result<(), FidoError> {
        if !self.has_credman()? {
            return Err(FidoError::CouldNotCheck);
        }
        let metadata = CredmanMetadata::new()?;
        // SAFETY: the device is open and owned by `self`; `metadata` is the live object it
        // owns; the PIN is a NUL-terminated string (PinBuf's invariant) that outlives the call,
        // and libfido2 does not keep it.
        let code = unsafe {
            ffi::fido_credman_get_dev_metadata(
                self.handle.ptr.as_ptr(),
                metadata.0.as_ptr(),
                pin.as_c_ptr(),
            )
        };
        check(code).map_err(|_| pin_check_error(code))
    }

    /// Whether the key says its credential management works (`credMgmt`, or the older
    /// `credentialMgmtPreview`), read from its `authenticatorGetInfo` with no PIN.
    fn has_credman(&mut self) -> Result<bool, FidoError> {
        let info = CborInfo::new()?;
        let i = info.0.as_ptr();
        // SAFETY: the device is open and owned by `self`; `i` is the live info `info` owns.
        let code = unsafe { ffi::fido_dev_get_cbor_info(self.handle.ptr.as_ptr(), i) };
        if code != FIDO_OK {
            return Err(pin_check_error(code));
        }
        // SAFETY: `i` is live; the name and value arrays are owned by it, hold `len` entries
        // each (libfido2 fills them together), and are read only inside this block, before
        // `info` drops. A null array is checked before it is indexed.
        unsafe {
            let len = ffi::fido_cbor_info_options_len(i);
            let names = ffi::fido_cbor_info_options_name_ptr(i);
            let values = ffi::fido_cbor_info_options_value_ptr(i);
            if names.is_null() || values.is_null() {
                return Ok(false);
            }
            Ok((0..len).any(|n| {
                let name = *names.add(n);
                !name.is_null()
                    && *values.add(n)
                    && matches!(
                        CStr::from_ptr(name).to_bytes(),
                        b"credMgmt" | b"credentialMgmtPreview"
                    )
            }))
        }
    }

    /// Sign `client_data_hash` with `cred`. Blocks until the key answers, the touch times out,
    /// or a [`Canceller`] cancels it.
    ///
    /// # Errors
    /// The libfido2 error, such as [`FidoError::PinInvalid`] or [`FidoError::Cancelled`].
    pub fn sign(
        &mut self,
        cred: &Credential,
        client_data_hash: &[u8; 32],
        user_presence: bool,
        pin: Option<&PinBuf>,
    ) -> Result<Assertion, FidoError> {
        let up = if user_presence {
            ffi::FIDO_OPT_TRUE
        } else {
            ffi::FIDO_OPT_FALSE
        };
        self.assert(cred, client_data_hash, up, pin)?.first()
    }

    /// A handle that cancels this device's pending call from another thread.
    #[must_use]
    pub fn canceller(&self) -> Canceller {
        Canceller {
            handle: Arc::clone(&self.handle),
        }
    }

    fn assert(
        &mut self,
        cred: &Credential,
        client_data_hash: &[u8; 32],
        up: ffi::FidoOpt,
        pin: Option<&PinBuf>,
    ) -> Result<Assert, FidoError> {
        let rp = CString::new(cred.application)
            .map_err(|_| FidoError::Other(FIDO_ERR_INVALID_ARGUMENT))?;
        let assert = Assert::new()?;
        let a = assert.0.as_ptr();
        let pin = pin.map_or(ptr::null(), PinBuf::as_c_ptr);
        // SAFETY: `a` is the live assert `assert` owns and the device is open and owned by
        // `self`. `rp`, `client_data_hash`, `cred.handle` and the PIN buffer outlive these
        // calls, and the setters copy what they are given. `pin` is null or a NUL-terminated
        // string (PinBuf's invariant). UV is left to the authenticator: with a PIN libfido2
        // sends pinUvAuthParam itself.
        unsafe {
            check(ffi::fido_assert_set_rp(a, rp.as_ptr()))?;
            check(ffi::fido_assert_set_clientdata_hash(
                a,
                client_data_hash.as_ptr(),
                client_data_hash.len(),
            ))?;
            check(ffi::fido_assert_allow_cred(
                a,
                cred.handle.as_ptr(),
                cred.handle.len(),
            ))?;
            check(ffi::fido_assert_set_up(a, up))?;
            check(ffi::fido_assert_set_uv(a, ffi::FIDO_OPT_OMIT))?;
            check(ffi::fido_dev_get_assert(self.handle.ptr.as_ptr(), a, pin))?;
        }
        Ok(assert)
    }
}

/// Cancels the pending call on one device. Keeps the device open and allocated until it and
/// the `Device` are both gone, so a late cancel never reaches a freed device. Drop it when the
/// call it guards returns: while one lives, the device stays open.
#[derive(Clone)]
pub struct Canceller {
    handle: Arc<DevHandle>,
}

impl Canceller {
    /// Send `CTAPHID_CANCEL`. The blocked call then returns [`FidoError::Cancelled`].
    ///
    /// # Errors
    /// The libfido2 error, for example when the device is not a FIDO2 device.
    pub fn cancel(&self) -> Result<(), FidoError> {
        let _serial = self
            .handle
            .cancel_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // SAFETY: the `Arc` keeps the device open and allocated; fido_dev_cancel is the one
        // call libfido2 allows while another thread is inside a call on the same device.
        check(unsafe { ffi::fido_dev_cancel(self.handle.ptr.as_ptr()) })
    }
}

#[cfg(test)]
mod tests {
    use super::{Canceller, Device, FidoError, pin_check_error};

    #[test]
    fn canceller_and_device_cross_threads() {
        fn send_clone<T: Send + Clone>() {}
        fn send<T: Send>() {}
        send_clone::<Canceller>();
        send::<Device>();
    }

    #[test]
    fn pin_check_errors_fail_open_except_pin_verdicts() {
        for code in [
            0x40, 0x33, 0x30, 0x2b, 0x01, 0x05, 0x2f, 0x3a, -1, -2, -3, -4,
        ] {
            assert_eq!(pin_check_error(code), FidoError::CouldNotCheck, "{code:#x}");
        }
        for (code, want) in [
            (0x31, FidoError::PinInvalid),
            (0x32, FidoError::PinBlocked),
            (0x34, FidoError::PinAuthBlocked),
            (0x35, FidoError::PinNotSet),
            (0x36, FidoError::PinRequired),
            (0x2d, FidoError::Cancelled),
            (-9, FidoError::Other(-9)),
        ] {
            assert_eq!(pin_check_error(code), want, "{code:#x}");
        }
    }

    #[test]
    fn error_codes_map() {
        for (code, want) in [
            (0x2e, FidoError::NoCredential),
            (0x31, FidoError::PinInvalid),
            (0x32, FidoError::PinBlocked),
            (0x34, FidoError::PinAuthBlocked),
            (0x35, FidoError::PinNotSet),
            (0x36, FidoError::PinRequired),
            (0x2d, FidoError::Cancelled),
            (0x2f, FidoError::Timeout),
            (0x3a, FidoError::Timeout),
            (-7, FidoError::Other(-7)),
        ] {
            assert_eq!(FidoError::from_code(code), want, "code {code:#x}");
        }
    }
}
