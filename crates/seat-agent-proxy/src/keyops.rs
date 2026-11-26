//! Signing on the security keys: one sign per device at a time, cancelled when its request
//! ends, and the key that keeps waiting after a cancel tracked as held.
//!
//! A cancelled sign normally returns at once. A key that ignores the cancel keeps waiting for
//! its touch, and only that sign coming back says when the key lets go (the touch, or the key's
//! own timeout). Its answer is thrown away. The next sign on that device waits behind it, and
//! its card says the key is held meanwhile.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use fido::{FidoError, PinBuf};

use crate::auth::Authenticator;
use crate::keys::EnrolledKey;

/// How often a sign at the key, or one waiting for its device, checks whether its request ended.
const POLL: Duration = Duration::from_millis(20);

/// How often an ended sign's cancel is sent again, in case the first one came before the
/// device was open.
const CANCEL_AGAIN: Duration = Duration::from_millis(250);

/// A cancelled request the key is still waiting out.
struct Held {
    dev: String,
    command: String,
    until: Instant,
    /// [`Authenticator::epoch`] of the key that is still waiting. A replug at `dev` is not this.
    epoch: u64,
}

/// One sign at a device path, and which key it opened.
struct AtKey {
    /// Address of that sign's `ended` flag.
    flag: usize,
    epoch: u64,
}

/// The signing core, shared by every connection.
pub struct KeyOps {
    auth: Arc<dyn Authenticator>,
    log: fn(&str),
    /// Closes the "still waiting" notice, if it is up.
    clear_notice: Arc<dyn Fn() + Send + Sync>,
    /// Each device path with a sign at the key: that sign's `ended` flag, by address, and the
    /// key it opened. The flag outlives the entry, so no other flag can share its address while
    /// the entry exists.
    at_key: Mutex<HashMap<String, AtKey>>,
    /// Signalled whenever a device's sign returns.
    device_free: Condvar,
    held: Mutex<Option<Held>>,
    /// What each path's last probe found, and which key was there. A busy path is not opened
    /// again only while that same key is still there.
    found: Mutex<HashMap<String, Probed>>,
}

/// A path's last probe, kept only for the key that was probed.
#[derive(Default)]
struct Probed {
    /// [`Authenticator::epoch`] of the key that was probed. A new key at the same path differs.
    epoch: u64,
    handles: HashSet<Vec<u8>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn address(flag: &AtomicBool) -> usize {
    std::ptr::from_ref(flag).addr()
}

impl KeyOps {
    #[must_use]
    pub fn new(
        auth: Arc<dyn Authenticator>,
        log: fn(&str),
        clear_notice: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            auth,
            log,
            clear_notice,
            at_key: Mutex::new(HashMap::new()),
            device_free: Condvar::new(),
            held: Mutex::new(None),
            found: Mutex::new(HashMap::new()),
        }
    }

    /// The first plugged device holding `key`'s credential, asked with no touch and no PIN; a
    /// key that wants its PIN even for that counts as holding it. A device busy with a sign of
    /// ours, at the key or held, is not opened while the key that sign opened is still there.
    /// It holds `key` only when the last probe was of that same key. A replug that reuses the
    /// path, with no sign of ours on the new key, is probed again. Probes run one at a time
    /// under `at_key`'s lock, so no sign of ours starts on a device while it is probed.
    #[must_use]
    pub fn find_device(&self, key: &EnrolledKey) -> Option<String> {
        let devices = self.auth.devices();
        let at_key = lock(&self.at_key);
        let held = lock(&self.held).as_ref().map(|h| (h.dev.clone(), h.epoch));
        let mut found = lock(&self.found);
        // A device that went away forgets what it held.
        found.retain(|dev, _| devices.contains(dev));
        devices.into_iter().find(|dev| {
            let epoch = self.auth.epoch(dev);
            let known = found.entry(dev.clone()).or_default();
            let same_key = known.epoch == epoch;
            // A sign of ours is on this path only while the key it opened is still there.
            // Do not open that key. A cache from another plugging does not answer for it.
            let busy = at_key.get(dev).is_some_and(|at| at.epoch == epoch)
                || held
                    .as_ref()
                    .is_some_and(|(name, held_epoch)| name == dev && *held_epoch == epoch);
            if busy {
                return same_key && known.handles.contains(&key.probe.handle);
            }
            if !same_key {
                known.handles.clear();
                known.epoch = epoch;
            }
            match self.auth.holds(dev, key) {
                Ok(true) | Err(FidoError::PinRequired) => {
                    known.handles.insert(key.probe.handle.clone());
                    true
                }
                Ok(false) => {
                    known.handles.remove(&key.probe.handle);
                    false
                }
                Err(_) => false,
            }
        })
    }

    /// PIN tries left on `dev`, asked as the probe is: not while a sign of ours is at the key
    /// or held there, which reads as `Ok(None)`, unknown.
    ///
    /// # Errors
    /// The key's error.
    pub fn retries(&self, dev: &str) -> Result<Option<u32>, FidoError> {
        let epoch = self.auth.epoch(dev);
        let at_key = lock(&self.at_key);
        let held = lock(&self.held)
            .as_ref()
            .is_some_and(|h| h.dev == dev && h.epoch == epoch);
        if at_key.get(dev).is_some_and(|at| at.epoch == epoch) || held {
            return Ok(None);
        }
        self.auth.retries(dev).map(Some)
    }

    /// Signs `data` with `key` on `dev` once no other sign is there. Setting `ended` ends the
    /// request: a sign still waiting for the device never reaches it, and one at the key is
    /// cancelled. An ended request gets no signature, even from a key that signed anyway.
    ///
    /// # Errors
    /// [`FidoError::Cancelled`] once `ended` is set, or the key's error.
    pub fn sign(
        &self,
        dev: &str,
        key: &EnrolledKey,
        data: &[u8],
        pin: Option<&PinBuf>,
        ended: &AtomicBool,
    ) -> Result<Vec<u8>, FidoError> {
        self.take_device(dev, ended)?;
        let signed = self.sign_until_ended(dev, key, data, pin, ended);
        self.let_go(dev, ended);
        if ended.load(Ordering::SeqCst) {
            return Err(FidoError::Cancelled);
        }
        signed
    }

    /// Checks `pin` on `dev` with no touch, once no sign or other check is there. As
    /// [`KeyOps::sign`], `ended` set before the key is reached ends it, and it never overlaps
    /// another call on the device.
    ///
    /// # Errors
    /// [`FidoError::Cancelled`] once `ended` is set, or the key's error, including
    /// [`FidoError::CouldNotCheck`] for a key that cannot check a PIN without a touch.
    pub fn check_pin(&self, dev: &str, pin: &PinBuf, ended: &AtomicBool) -> Result<(), FidoError> {
        self.take_device(dev, ended)?;
        let checked = self.auth.check_pin(dev, pin);
        {
            let mut at_key = lock(&self.at_key);
            if at_key.get(dev).is_some_and(|at| at.flag == address(ended)) {
                at_key.remove(dev);
            }
            self.device_free.notify_all();
        }
        if ended.load(Ordering::SeqCst) {
            return Err(FidoError::Cancelled);
        }
        checked
    }

    /// Waits until no call of ours is on `dev`, then takes it for the request whose `ended` flag
    /// this is.
    fn take_device(&self, dev: &str, ended: &AtomicBool) -> Result<(), FidoError> {
        let mut at_key = lock(&self.at_key);
        loop {
            if ended.load(Ordering::SeqCst) {
                return Err(FidoError::Cancelled);
            }
            if !at_key.contains_key(dev) {
                at_key.insert(
                    dev.to_owned(),
                    AtKey {
                        flag: address(ended),
                        epoch: self.auth.epoch(dev),
                    },
                );
                return Ok(());
            }
            at_key = self
                .device_free
                .wait_timeout(at_key, POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The sign itself, with a watcher that cancels it when `ended` is set.
    fn sign_until_ended(
        &self,
        dev: &str,
        key: &EnrolledKey,
        data: &[u8],
        pin: Option<&PinBuf>,
        ended: &AtomicBool,
    ) -> Result<Vec<u8>, FidoError> {
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            let watcher = s.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    if ended.load(Ordering::SeqCst) {
                        self.auth.cancel(dev);
                        std::thread::park_timeout(CANCEL_AGAIN);
                    } else {
                        std::thread::park_timeout(POLL);
                    }
                }
            });
            let signed = self.auth.sign(dev, key, data, pin);
            done.store(true, Ordering::SeqCst);
            watcher.thread().unpark();
            signed
        })
    }

    /// A sign came back: the device is free. If its request had ended, the key has let go of
    /// the cancelled touch, so the "still waiting" notice closes. Under `at_key`'s lock, so it
    /// cannot cross [`KeyOps::hold_key`]. The log and the notice are called after the locks are
    /// dropped, so neither can wait on them.
    fn let_go(&self, dev: &str, ended: &AtomicBool) {
        let released = {
            let mut at_key = lock(&self.at_key);
            if at_key.get(dev).is_some_and(|at| at.flag == address(ended)) {
                at_key.remove(dev);
            }
            self.device_free.notify_all();
            let mut held = lock(&self.held);
            let released =
                ended.load(Ordering::SeqCst) && held.as_ref().is_some_and(|h| h.dev == dev);
            if released {
                *held = None;
            }
            released
        };
        if released {
            (self.log)("the key let go of the cancelled sign");
            (self.clear_notice)();
        }
    }

    /// Whether a sign other than the one whose `ended` flag this is is at the key on `dev`, so
    /// that one waits behind it.
    #[must_use]
    pub fn behind_another(&self, dev: &str, ended: &AtomicBool) -> bool {
        let epoch = self.auth.epoch(dev);
        lock(&self.at_key)
            .get(dev)
            .is_some_and(|at| at.epoch == epoch && at.flag != address(ended))
    }

    /// The request whose `ended` flag this is has ended: if its sign is still at the key on
    /// `dev`, note that `command` holds the key, and return `true` so the caller tells the owner.
    pub fn hold_key(&self, dev: &str, command: &str, ended: &AtomicBool) -> bool {
        let at_key = lock(&self.at_key);
        let Some(at) = at_key.get(dev) else {
            return false;
        };
        if at.flag != address(ended) {
            return false;
        }
        let epoch = at.epoch;
        *lock(&self.held) = Some(Held {
            dev: dev.to_owned(),
            command: command.to_owned(),
            until: Instant::now() + crate::KEY_WAIT,
            epoch,
        });
        true
    }

    /// The cancelled request a key is still waiting out at `now`, until its wait is over.
    #[must_use]
    pub fn held_by(&self, now: Instant) -> Option<String> {
        lock(&self.held)
            .as_ref()
            .filter(|h| now < h.until)
            .map(|h| h.command.clone())
    }

    /// A request was signed: the key is free and any still-waiting notice is out of date.
    pub fn note_signed(&self) {
        *lock(&self.held) = None;
        (self.clear_notice)();
    }
}
