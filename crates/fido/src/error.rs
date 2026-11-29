use std::fmt;

use super::FidoError;
use super::ffi;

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
