//! The remote-approval challenge: the exact bytes a seat's security key signs.
//!
//! Layout: [`PREFIX`], then every [`Challenge`] field in declaration order, untagged.
//! Strings and byte arrays are SSH-style (`u32` big-endian length, then the bytes).
//! Lists are a `u32` count followed by that many strings. Integers are big-endian.
//! The first prefix byte is `0xFF`, so no SSHSIG blob or SSH session data starts the same way.

/// Seconds a challenge stays valid: the request path's whole budget. A request record is matched
/// for this long and `approve-pam` ends by then; the timing test in `approve-pam` holds the rest
/// of the system to it.
pub const CHALLENGE_SECS: u64 = 25;

use std::fmt;

mod decode;
pub use decode::decode;

/// Every encoded challenge starts with these bytes. One version only.
pub const PREFIX: &[u8] = b"\xFFremote-approval/1\0";

/// Longest string or byte field `decode` accepts, in bytes.
pub const MAX_STRING: usize = 4096;

/// Most entries `decode` accepts in a list field.
pub const MAX_LIST: usize = 256;

/// One approval request, as shown on the seat's card and signed by its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub host_key_fingerprint: String,
    pub user: String,
    pub uid: u32,
    pub request_hash: [u8; 32],
    pub action_id: String,
    pub program: String,
    pub argv: Vec<String>,
    pub reported_chain: Vec<String>,
    pub nonce: [u8; 32],
    pub expires_unix: u64,
}

/// Why a byte string is not a valid challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    MissingPrefix,
    Truncated,
    TrailingBytes,
    TooLong { field: &'static str },
    InvalidUtf8 { field: &'static str },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefix => f.write_str("missing remote-approval prefix"),
            Self::Truncated => f.write_str("challenge is truncated"),
            Self::TrailingBytes => f.write_str("bytes after the last field"),
            Self::TooLong { field } => write!(f, "field {field} is over its length limit"),
            Self::InvalidUtf8 { field } => write!(f, "field {field} is not UTF-8"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why a challenge cannot be encoded: a field is over a limit `decode` enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    TooLong { field: &'static str },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::TooLong { field } = self;
        write!(f, "field {field} is over its length limit")
    }
}

impl std::error::Error for EncodeError {}

/// Encodes `c`, refusing any field `decode` would reject, so every encoding decodes.
///
/// # Errors
///
/// Returns [`EncodeError::TooLong`] for a string over [`MAX_STRING`] bytes or a list over
/// [`MAX_LIST`] entries.
pub fn encode(c: &Challenge) -> Result<Vec<u8>, EncodeError> {
    let mut out = PREFIX.to_vec();
    put_bytes(
        &mut out,
        "host_key_fingerprint",
        c.host_key_fingerprint.as_bytes(),
    )?;
    put_bytes(&mut out, "user", c.user.as_bytes())?;
    out.extend_from_slice(&c.uid.to_be_bytes());
    put_bytes(&mut out, "request_hash", &c.request_hash)?;
    put_bytes(&mut out, "action_id", c.action_id.as_bytes())?;
    put_bytes(&mut out, "program", c.program.as_bytes())?;
    put_list(&mut out, "argv", &c.argv)?;
    put_list(&mut out, "reported_chain", &c.reported_chain)?;
    put_bytes(&mut out, "nonce", &c.nonce)?;
    out.extend_from_slice(&c.expires_unix.to_be_bytes());
    Ok(out)
}

fn len_u32(field: &'static str, n: usize, max: usize) -> Result<[u8; 4], EncodeError> {
    u32::try_from(n)
        .ok()
        .filter(|_| n <= max)
        .map(u32::to_be_bytes)
        .ok_or(EncodeError::TooLong { field })
}

fn put_bytes(out: &mut Vec<u8>, field: &'static str, b: &[u8]) -> Result<(), EncodeError> {
    out.extend_from_slice(&len_u32(field, b.len(), MAX_STRING)?);
    out.extend_from_slice(b);
    Ok(())
}

fn put_list(out: &mut Vec<u8>, field: &'static str, items: &[String]) -> Result<(), EncodeError> {
    out.extend_from_slice(&len_u32(field, items.len(), MAX_LIST)?);
    for s in items {
        put_bytes(out, field, s.as_bytes())?;
    }
    Ok(())
}
