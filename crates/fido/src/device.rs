use std::ffi::{CStr, CString, c_int};
use std::ptr::{self, NonNull};
use std::sync::{Arc, Mutex};

use super::ffi::{self, FIDO_ERR_INTERNAL, FIDO_ERR_INVALID_ARGUMENT, FIDO_OK};
use super::pin::PinBuf;
use super::{
    Assert, Assertion, Canceller, CborInfo, Credential, CredmanMetadata, DevHandle, Device,
    DevicePath, FidoError, check, init, pin_check_error,
};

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
