//! A PIN on its way to the key: one fixed buffer, locked in memory, wiped when dropped.
//!
//! The buffer sits alone on its own page, so `mlock` keeps it out of swap without pinning
//! anything else and `munlock` on drop cannot unlock a neighbour. If `mlock` fails (for
//! example under a tight `RLIMIT_MEMLOCK`) the PIN still works: [`PinBuf::is_locked`]
//! reports it so the caller can log it, and the wipe on drop happens either way.

use std::fmt;
use std::io::{self, Read};
use std::sync::atomic::{Ordering, compiler_fence};

/// Bytes in the buffer: the longest PIN CTAP allows (63) plus libfido2's NUL terminator.
pub const PIN_CAP: usize = 64;
/// The shortest PIN CTAP allows.
pub const PIN_MIN: usize = 4;

/// The PIN bytes. Page-aligned, so the allocation is one page that holds nothing else.
#[repr(C, align(4096))]
struct Secret {
    bytes: [u8; PIN_CAP],
}

impl Secret {
    /// Overwrite every byte with zero in a way the optimiser may not remove.
    fn wipe(&mut self) {
        for byte in &mut self.bytes {
            // SAFETY: `byte` is a unique reference to an initialised `u8`, so it is valid,
            // aligned and writable.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// A PIN read once from a reader. It never prints its contents and cannot be cloned.
///
/// Invariant: `len` is in `PIN_MIN..PIN_CAP`, and every byte from `len` on is zero, so the
/// buffer is always a NUL-terminated C string with no interior NUL.
pub struct PinBuf {
    secret: Box<Secret>,
    len: usize,
    locked: bool,
}

/// Why a PIN was refused.
#[derive(Debug)]
pub enum PinError {
    /// Fewer than 4 bytes.
    TooShort,
    /// More than 63 bytes before the end of the line.
    TooLong,
    /// A NUL byte, which libfido2 would read as the end of the PIN.
    Nul,
    /// The reader failed.
    Io(io::Error),
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "PIN shorter than {PIN_MIN} bytes"),
            Self::TooLong => write!(f, "PIN longer than {} bytes", PIN_CAP - 1),
            Self::Nul => f.write_str("PIN contains a NUL byte"),
            Self::Io(e) => write!(f, "reading the PIN: {e}"),
        }
    }
}

impl std::error::Error for PinError {}

impl PinBuf {
    /// Read one PIN: at most 64 bytes, ending at `\n` or at end of input. Bytes after the
    /// newline stay in the reader. The bytes go straight into the locked buffer, one read
    /// per byte, so pass an unbuffered reader such as the socket itself: a `BufReader`
    /// would keep its own unwiped copy.
    ///
    /// # Errors
    /// [`PinError::TooShort`] under 4 bytes, [`PinError::TooLong`] over 63,
    /// [`PinError::Nul`] for a NUL byte, [`PinError::Io`] when the reader fails. Whatever
    /// was read is wiped before the error returns.
    pub fn from_reader(r: &mut impl Read) -> Result<PinBuf, PinError> {
        let mut pin = PinBuf::empty();
        let mut len = 0;
        loop {
            let Some(slot) = pin.secret.bytes.get_mut(len..=len) else {
                return Err(PinError::TooLong);
            };
            match r.read(slot) {
                Ok(0) => break,
                Ok(_) if slot[0] == b'\n' => {
                    slot[0] = 0;
                    break;
                }
                Ok(_) if slot[0] == 0 => return Err(PinError::Nul),
                Ok(_) => len += 1,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(PinError::Io(e)),
            }
        }
        if len < PIN_MIN {
            return Err(PinError::TooShort);
        }
        pin.len = len;
        Ok(pin)
    }

    /// A zeroed buffer on its own page, locked if the kernel allows it.
    fn empty() -> PinBuf {
        let mut secret = Box::new(Secret {
            bytes: [0; PIN_CAP],
        });
        let ptr: *mut Secret = &raw mut *secret;
        // SAFETY: `ptr` points to a live heap allocation of `PIN_CAP` bytes or more that this
        // `PinBuf` owns; mlock only changes the page's residency, not its contents.
        let locked = unsafe { rustix::mm::mlock(ptr.cast(), PIN_CAP) }.is_ok();
        PinBuf {
            secret,
            len: 0,
            locked,
        }
    }

    /// The PIN bytes, without the terminator.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.secret.bytes[..self.len]
    }

    /// Whether `mlock` succeeded. When it did not, the PIN could reach swap.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// The PIN as a NUL-terminated C string, valid while `self` is borrowed.
    pub(crate) fn as_c_ptr(&self) -> *const std::ffi::c_char {
        // The type's invariant puts a zero at `bytes[len]`, inside the buffer.
        self.secret.bytes.as_ptr().cast()
    }
}

impl Drop for PinBuf {
    fn drop(&mut self) {
        // Wipe before unlocking, so the bytes are gone while the page is still pinned.
        self.secret.wipe();
        if self.locked {
            let ptr: *mut Secret = &raw mut *self.secret;
            // SAFETY: the same live allocation `empty` locked; it is freed only after this.
            // A failed munlock leaves the page locked until exit, which is harmless.
            let _ = unsafe { rustix::mm::munlock(ptr.cast(), PIN_CAP) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PIN_CAP, PinBuf, PinError, Secret};
    use std::mem::ManuallyDrop;

    fn read(input: &[u8]) -> Result<PinBuf, PinError> {
        PinBuf::from_reader(&mut &input[..])
    }

    #[test]
    fn pin_reads_one_line() {
        let pin = read(b"123456\nleft for the next reader").expect("a six-digit line is a PIN");
        assert_eq!(pin.expose(), b"123456");
        let pin = read(b"4321").expect("end of input also ends the line");
        assert_eq!(pin.expose(), b"4321");
    }

    #[test]
    fn pin_too_short_refused() {
        assert!(matches!(read(b"123\n"), Err(PinError::TooShort)));
        assert!(matches!(read(b""), Err(PinError::TooShort)));
    }

    #[test]
    fn pin_too_long_refused() {
        let longest = [b'7'; PIN_CAP - 1];
        let pin = read(&longest).expect("63 bytes is the longest PIN");
        assert_eq!(pin.expose(), longest);
        assert!(matches!(read(&[b'7'; PIN_CAP]), Err(PinError::TooLong)));
        assert!(matches!(
            read(&[b'7'; PIN_CAP + 10]),
            Err(PinError::TooLong)
        ));
    }

    #[test]
    fn pin_nul_refused() {
        assert!(matches!(read(b"12\x0034\n"), Err(PinError::Nul)));
    }

    #[test]
    fn pin_wiped_on_drop() {
        let mut secret = ManuallyDrop::new(Secret {
            bytes: [b'9'; PIN_CAP],
        });
        let bytes = std::ptr::addr_of!(secret.bytes);
        // SAFETY: `secret` is a live, initialised value that is dropped exactly once here;
        // ManuallyDrop keeps the compiler from dropping it again at the end of the scope.
        unsafe { std::ptr::drop_in_place(&raw mut *secret) };
        // SAFETY: `Secret` owns no allocation, so its storage stays valid stack memory after
        // the drop; `bytes` points into that storage and a `[u8; N]` has no invalid values.
        let after = unsafe { bytes.read_volatile() };
        assert_eq!(after, [0; PIN_CAP]);
    }
}
