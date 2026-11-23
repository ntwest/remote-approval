//! The remote-approval challenge: the exact bytes a seat's security key signs.
//!
//! Layout: [`PREFIX`], then every [`Challenge`] field in declaration order, untagged.
//! Strings and byte arrays are SSH-style (`u32` big-endian length, then the bytes).
//! Lists are a `u32` count followed by that many strings. Integers are big-endian.
//! The first prefix byte is `0xFF`, so no SSHSIG blob or SSH session data starts the same way.

use std::fmt;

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

/// True when `bytes` starts with [`PREFIX`].
#[must_use]
pub fn has_prefix(bytes: &[u8]) -> bool {
    bytes.starts_with(PREFIX)
}

/// Encodes `c`. Fields over the decode limits are encoded as given; `decode` rejects them.
///
/// # Panics
///
/// Panics if a field or list is longer than `u32::MAX`, which no caller can build in memory
/// as a sane challenge.
#[must_use]
pub fn encode(c: &Challenge) -> Vec<u8> {
    let mut out = PREFIX.to_vec();
    put_bytes(&mut out, c.host_key_fingerprint.as_bytes());
    put_bytes(&mut out, c.user.as_bytes());
    out.extend_from_slice(&c.uid.to_be_bytes());
    put_bytes(&mut out, &c.request_hash);
    put_bytes(&mut out, c.action_id.as_bytes());
    put_bytes(&mut out, c.program.as_bytes());
    put_list(&mut out, &c.argv);
    put_list(&mut out, &c.reported_chain);
    put_bytes(&mut out, &c.nonce);
    out.extend_from_slice(&c.expires_unix.to_be_bytes());
    out
}

/// Decodes a challenge, rejecting anything that is not exactly one well-formed encoding.
///
/// # Errors
///
/// Returns a [`DecodeError`] for a missing prefix, a short buffer, a field over its limit,
/// a string that is not UTF-8, a fixed-size field of the wrong length, or trailing bytes.
pub fn decode(bytes: &[u8]) -> Result<Challenge, DecodeError> {
    let Some(rest) = bytes.strip_prefix(PREFIX) else {
        return Err(if PREFIX.starts_with(bytes) {
            DecodeError::Truncated
        } else {
            DecodeError::MissingPrefix
        });
    };
    let mut r = Reader { rest };
    let c = Challenge {
        host_key_fingerprint: r.string("host_key_fingerprint")?,
        user: r.string("user")?,
        uid: u32::from_be_bytes(r.array()?),
        request_hash: r.fixed32("request_hash")?,
        action_id: r.string("action_id")?,
        program: r.string("program")?,
        argv: r.list("argv")?,
        reported_chain: r.list("reported_chain")?,
        nonce: r.fixed32("nonce")?,
        expires_unix: u64::from_be_bytes(r.array()?),
    };
    if r.rest.is_empty() {
        Ok(c)
    } else {
        Err(DecodeError::TrailingBytes)
    }
}

fn len_u32(n: usize) -> [u8; 4] {
    u32::try_from(n)
        .expect("challenge field length fits in u32")
        .to_be_bytes()
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&len_u32(b.len()));
    out.extend_from_slice(b);
}

fn put_list(out: &mut Vec<u8>, items: &[String]) {
    out.extend_from_slice(&len_u32(items.len()));
    for s in items {
        put_bytes(out, s.as_bytes());
    }
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.rest.len() < n {
            return Err(DecodeError::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    /// Reads a `u32` length or count, rejecting it before anything is allocated.
    fn length(&mut self, field: &'static str, max: usize) -> Result<usize, DecodeError> {
        let n = u32::from_be_bytes(self.array()?);
        usize::try_from(n)
            .ok()
            .filter(|&n| n <= max)
            .ok_or(DecodeError::TooLong { field })
    }

    fn bytes(&mut self, field: &'static str) -> Result<&'a [u8], DecodeError> {
        let n = self.length(field, MAX_STRING)?;
        self.take(n)
    }

    fn string(&mut self, field: &'static str) -> Result<String, DecodeError> {
        let b = self.bytes(field)?;
        std::str::from_utf8(b)
            .map(str::to_owned)
            .map_err(|_| DecodeError::InvalidUtf8 { field })
    }

    /// A 32-byte field, encoded SSH-style with its length. Any other length is truncation
    /// (short) or an over-length field (long).
    fn fixed32(&mut self, field: &'static str) -> Result<[u8; 32], DecodeError> {
        let b = self.bytes(field)?;
        b.try_into().map_err(|_| {
            if b.len() < 32 {
                DecodeError::Truncated
            } else {
                DecodeError::TooLong { field }
            }
        })
    }

    fn list(&mut self, field: &'static str) -> Result<Vec<String>, DecodeError> {
        let n = self.length(field, MAX_LIST)?;
        let mut items = Vec::with_capacity(n);
        for _ in 0..n {
            items.push(self.string(field)?);
        }
        Ok(items)
    }
}
