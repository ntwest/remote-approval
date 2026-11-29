use super::{Challenge, DecodeError, MAX_LIST, MAX_STRING, PREFIX};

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
