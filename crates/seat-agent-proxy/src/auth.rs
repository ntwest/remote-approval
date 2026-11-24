//! What the service asks of the security keys, behind a trait so tests run on a fake key.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use fido::{Canceller, Device, DevicePath, FidoError, PinBuf};
use sha2::{Digest, Sha256};

use crate::keys::EnrolledKey;
use crate::sksig::sk_signature;

/// libfido2's code for a signature that is not what was asked for.
const FIDO_ERR_INVALID_SIG: i32 = -6;

/// The security keys, as the service talks to them.
pub trait Authenticator: Send + Sync {
    /// The device paths of the keys plugged in now.
    fn devices(&self) -> Vec<String>;

    /// Whether the key at `dev` holds `key`'s credential, asked without a touch or a PIN.
    ///
    /// # Errors
    /// The key's error.
    fn holds(&self, dev: &str, key: &EnrolledKey) -> Result<bool, FidoError>;

    /// PIN tries left on the key at `dev`.
    ///
    /// # Errors
    /// The key's error.
    fn retries(&self, dev: &str) -> Result<u32, FidoError>;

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

    fn holds(&self, dev: &str, key: &EnrolledKey) -> Result<bool, FidoError> {
        Device::open(&DevicePath::new(dev))?.holds(&key.credential())
    }

    fn retries(&self, dev: &str) -> Result<u32, FidoError> {
        Device::open(&DevicePath::new(dev))?.retries()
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
