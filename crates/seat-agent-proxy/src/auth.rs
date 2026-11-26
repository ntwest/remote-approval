//! What the service asks of the security keys, behind a trait so tests run on a fake key.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use fido::{Canceller, Device, DevicePath, FidoError, PinBuf};
use sha2::{Digest, Sha256};

use crate::keys::EnrolledKey;
use crate::sksig::sk_signature;

/// libfido2's code for a signature that is not what was asked for.
const FIDO_ERR_INVALID_SIG: i32 = -6;

/// How long a probe or a PIN-tries question may take. These run while other requests wait on
/// the device, so a key that never answers must not hold them for ever; it counts as not
/// answering.
const QUESTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The device at `dev`, opened for a quick question.
fn open_for_question(dev: &str) -> Result<Device, FidoError> {
    let mut device = Device::open(&DevicePath::new(dev))?;
    device.set_timeout(QUESTION_TIMEOUT)?;
    Ok(device)
}

/// The security keys, as the service talks to them.
pub trait Authenticator: Send + Sync {
    /// The device paths of the keys plugged in now.
    fn devices(&self) -> Vec<String>;

    /// Which key is at `dev` now. A replug that reuses the path returns a different value.
    /// `0` means the identity could not be read, so a cached answer for that path is not used
    /// across a change. The default is `0`.
    fn epoch(&self, _dev: &str) -> u64 {
        0
    }

    /// Whether the key at `dev` holds `key`'s probe credential (the key's own, or the touch key
    /// named by `found_by`), asked without a touch or a PIN.
    ///
    /// # Errors
    /// The key's error.
    fn holds(&self, dev: &str, key: &EnrolledKey) -> Result<bool, FidoError>;

    /// PIN tries left on the key at `dev`.
    ///
    /// # Errors
    /// The key's error.
    fn retries(&self, dev: &str) -> Result<u32, FidoError>;

    /// Checks `pin` on the key at `dev` with no touch. A wrong PIN costs one try, as at a sign.
    ///
    /// # Errors
    /// [`FidoError::PinInvalid`] and the other PIN errors, [`FidoError::CouldNotCheck`] for a key
    /// that cannot check a PIN without a touch (the PIN is then unchecked), or the key's error.
    fn check_pin(&self, dev: &str, pin: &PinBuf) -> Result<(), FidoError>;

    /// Signs `data` with `key` on the key at `dev`, returning the finished SSH signature blob.
    /// Blocks until the key answers, its touch times out, or [`Authenticator::cancel`].
    ///
    /// # Errors
    /// The key's error, such as [`FidoError::PinInvalid`] or [`FidoError::Cancelled`].
    fn sign(
        &self,
        dev: &str,
        key: &EnrolledKey,
        data: &[u8],
        pin: Option<&PinBuf>,
    ) -> Result<Vec<u8>, FidoError>;

    /// Cancels the sign in flight on `dev`, if there is one.
    fn cancel(&self, dev: &str);
}

/// The real keys, through libfido2. Each call opens the device afresh, so a cancel meant for
/// one sign can never reach a later one.
#[derive(Default)]
pub struct Libfido2 {
    /// The canceller of each device's sign in flight, removed when that sign returns.
    in_flight: Mutex<HashMap<String, Canceller>>,
}

impl Libfido2 {
    fn in_flight(&self) -> std::sync::MutexGuard<'_, HashMap<String, Canceller>> {
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Authenticator for Libfido2 {
    fn devices(&self) -> Vec<String> {
        fido::devices()
            .iter()
            .map(|d| d.as_str().to_owned())
            .collect()
    }

    fn epoch(&self, dev: &str) -> u64 {
        use std::os::unix::fs::MetadataExt;
        // The hidraw node's inode, not a FIDO open. A replug creates a new node at the same path.
        std::fs::metadata(dev).map_or(0, |meta| meta.ino())
    }

    fn holds(&self, dev: &str, key: &EnrolledKey) -> Result<bool, FidoError> {
        open_for_question(dev)?.holds(&key.probe_credential())
    }

    fn retries(&self, dev: &str) -> Result<u32, FidoError> {
        open_for_question(dev)?.retries()
    }

    fn check_pin(&self, dev: &str, pin: &PinBuf) -> Result<(), FidoError> {
        // No canceller is registered: the check takes no touch, and the 2 s device timeout
        // bounds it.
        open_for_question(dev)?.check_pin(pin)
    }

    fn sign(
        &self,
        dev: &str,
        key: &EnrolledKey,
        data: &[u8],
        pin: Option<&PinBuf>,
    ) -> Result<Vec<u8>, FidoError> {
        let mut device = Device::open(&DevicePath::new(dev))?;
        self.in_flight().insert(dev.to_owned(), device.canceller());
        // As OpenSSH's sk-usbhid.c: the key signs the SHA-256 of the data as client data hash.
        let hash: [u8; 32] = Sha256::digest(data).into();
        let signed = device.sign(&key.credential(), &hash, key.needs_touch(), pin);
        // Dropping the canceller lets the device close with `device`.
        self.in_flight().remove(dev);
        let assertion = signed?;
        let sig: &[u8; 64] = assertion
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| FidoError::Other(FIDO_ERR_INVALID_SIG))?;
        Ok(sk_signature(sig, assertion.flags, assertion.counter))
    }

    fn cancel(&self, dev: &str) {
        if let Some(canceller) = self.in_flight().get(dev) {
            // A failed cancel leaves the sign to end at the key's own timeout; the caller
            // tracks that key as held either way.
            let _ = canceller.cancel();
        }
    }
}
