//! A fake [`Authenticator`] backed by software keys, so tests never touch a security key.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use fido::{FidoError, PinBuf};
use machine_config::Purposes;
use trust::testkit::SoftSkKey;

use crate::auth::Authenticator;
use crate::keys::{EnrolledKey, Probe, USER_PRESENCE, USER_VERIFICATION};

/// PIN tries a fresh key has.
const FULL_RETRIES: u32 = 8;

/// Wrong PINs in a row after which a key takes no PIN until it is plugged in again.
const PIN_AUTH_BLOCK: u32 = 3;

/// libfido2's code for a device that stopped answering, as when it is unplugged mid-sign.
const FIDO_ERR_RX: i32 = -2;

/// An enrolled key for `soft`, allowed for logins and approvals, with no logins listed.
#[must_use]
pub fn enrolled(soft: &SoftSkKey, flags: u8) -> EnrolledKey {
    let public = soft.public();
    // The fake finds keys by public key; the handle only has to be some credential id.
    let (application, handle) = public.key_data().sk_ed25519().map_or_else(
        || ("ssh:".to_owned(), Vec::new()),
        |sk| (sk.application().to_owned(), sk.public_key().0.to_vec()),
    );
    EnrolledKey {
        probe: Probe {
            public: public.clone(),
            handle: handle.clone(),
            application: application.clone(),
        },
        public,
        handle,
        application,
        flags,
        security_key: None,
        purposes: Purposes {
            login: true,
            approval: true,
        },
        logins: Vec::new(),
    }
}

/// An enrolled key for `soft` found through `touch`'s credential, as a `found_by` key is: the
/// probe asks about `touch`, which the device must hold.
#[must_use]
pub fn enrolled_found_by(soft: &SoftSkKey, flags: u8, touch: &SoftSkKey) -> EnrolledKey {
    EnrolledKey {
        probe: enrolled(touch, USER_PRESENCE).probe,
        ..enrolled(soft, flags)
    }
}

struct FakeDevice {
    keys: Vec<SoftSkKey>,
    retries: u32,
    /// Wrong PINs since the last right one; at three the key refuses PINs until replugged.
    wrong_in_row: u32,
    in_flight: usize,
    max_in_flight: usize,
    signs: usize,
    cancel: bool,
    /// Identity of this plugging. A later `plug` at the same path gets a new one.
    epoch: u64,
}

struct Settings {
    devices: HashMap<String, FakeDevice>,
    touch_after: Duration,
    pin: Option<String>,
    ignores_cancel: bool,
    /// Whether keys answer the PIN check; without it they say `CouldNotCheck`.
    credman: bool,
    /// How long a PIN check takes.
    check_delay: Duration,
    /// An error every PIN check gives before it looks at the PIN, as a transport failure does.
    check_error: Option<FidoError>,
    /// An error every PIN-tries question gives, or `None` for the device's own count.
    retries_error: Option<FidoError>,
    /// The next identity handed to a plugged device. A replug at the same path gets a new one.
    next_epoch: u64,
    /// `"check_pin"` and `"sign"`, in the order they reached a key.
    calls: Vec<&'static str>,
    /// How many times a key was asked which credential it holds.
    probes: usize,
}

/// Plugged devices holding software keys. Defaults: touched after 50 ms, PIN `1234`, eight
/// PIN tries, and cancel obeyed. As a real key, the third wrong PIN in a row blocks PIN entry
/// until the device is plugged in again.
pub struct FakeAuthenticator {
    settings: Mutex<Settings>,
}

impl Default for FakeAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeAuthenticator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            settings: Mutex::new(Settings {
                devices: HashMap::new(),
                touch_after: Duration::from_millis(50),
                pin: Some("1234".to_owned()),
                ignores_cancel: false,
                credman: true,
                check_delay: Duration::ZERO,
                check_error: None,
                retries_error: None,
                next_epoch: 0,
                calls: Vec::new(),
                probes: 0,
            }),
        }
    }

    fn settings(&self) -> MutexGuard<'_, Settings> {
        self.settings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Plugs in a device at `dev` holding `keys`. A path that was already plugged gets a new
    /// identity, as a replug that reuses the hidraw name does.
    pub fn plug(&self, dev: &str, keys: &[SoftSkKey]) {
        let mut settings = self.settings();
        settings.next_epoch = settings.next_epoch.saturating_add(1);
        let device = FakeDevice {
            keys: keys.to_vec(),
            retries: FULL_RETRIES,
            wrong_in_row: 0,
            in_flight: 0,
            max_in_flight: 0,
            signs: 0,
            cancel: false,
            epoch: settings.next_epoch,
        };
        settings.devices.insert(dev.to_owned(), device);
    }

    /// Unplugs `dev`; a sign in flight there fails.
    pub fn unplug(&self, dev: &str) {
        self.settings().devices.remove(dev);
    }

    pub fn set_touch_after(&self, after: Duration) {
        self.settings().touch_after = after;
    }

    /// The PIN every device has, or `None` for no PIN set.
    pub fn set_pin(&self, pin: Option<&str>) {
        self.settings().pin = pin.map(str::to_owned);
    }

    pub fn set_retries(&self, dev: &str, retries: u32) {
        if let Some(d) = self.settings().devices.get_mut(dev) {
            d.retries = retries;
        }
    }

    /// A key that keeps waiting for its touch after a cancel.
    pub fn set_ignores_cancel(&self, ignores: bool) {
        self.settings().ignores_cancel = ignores;
    }

    /// Whether keys can check a PIN without a touch (the default); if not, they answer
    /// [`FidoError::CouldNotCheck`].
    pub fn set_credman(&self, credman: bool) {
        self.settings().credman = credman;
    }

    /// An error every PIN check gives at once, spending no try, or `None` for none.
    pub fn set_check_error(&self, error: Option<FidoError>) {
        self.settings().check_error = error;
    }

    /// An error every PIN-tries question gives, or `None` for the device's own count.
    pub fn set_retries_error(&self, error: Option<FidoError>) {
        self.settings().retries_error = error;
    }

    /// How long a PIN check takes at the key.
    pub fn set_check_delay(&self, delay: Duration) {
        self.settings().check_delay = delay;
    }

    /// The calls that reached a key, `"check_pin"` and `"sign"`, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<&'static str> {
        self.settings().calls.clone()
    }

    /// Whether a sign is at `dev` now.
    #[must_use]
    pub fn signing(&self, dev: &str) -> bool {
        self.settings()
            .devices
            .get(dev)
            .is_some_and(|d| d.in_flight > 0)
    }

    /// The most signs that were ever at `dev` at once.
    #[must_use]
    pub fn max_concurrent(&self, dev: &str) -> usize {
        self.settings()
            .devices
            .get(dev)
            .map_or(0, |d| d.max_in_flight)
    }

    /// How many signs reached `dev`.
    #[must_use]
    pub fn signs(&self, dev: &str) -> usize {
        self.settings().devices.get(dev).map_or(0, |d| d.signs)
    }

    /// How many times a key was asked which credential it holds.
    #[must_use]
    pub fn probes(&self) -> usize {
        self.settings().probes
    }

    /// Checks the PIN for `key` on `dev` as a key does; the key's software twin, and that
    /// plugging's identity, if it may sign.
    fn admit(
        &self,
        dev: &str,
        key: &EnrolledKey,
        pin: Option<&PinBuf>,
    ) -> Result<(SoftSkKey, u64), FidoError> {
        let mut s = self.settings();
        let Settings {
            devices,
            pin: expected,
            ..
        } = &mut *s;
        let d = devices.get_mut(dev).ok_or(FidoError::Other(FIDO_ERR_RX))?;
        let soft = d
            .keys
            .iter()
            .find(|k| k.public() == key.public)
            .ok_or(FidoError::NoCredential)?
            .clone();
        if key.needs_pin() {
            if expected.is_none() {
                return Err(FidoError::PinNotSet);
            }
            let given = pin.ok_or(FidoError::PinRequired)?;
            verify_pin(d, expected.as_deref(), given)?;
        }
        d.signs += 1;
        d.in_flight += 1;
        d.max_in_flight = d.max_in_flight.max(d.in_flight);
        d.cancel = false;
        Ok((soft, d.epoch))
    }

    /// Waits for the touch, or a cancel the key obeys, or the device going away. A replug at
    /// `dev` is that device going away: `epoch` is the plugging this sign opened.
    fn touch(&self, dev: &str, epoch: u64) -> Result<(), FidoError> {
        let started = Instant::now();
        loop {
            {
                let s = self.settings();
                let d = s.devices.get(dev).ok_or(FidoError::Other(FIDO_ERR_RX))?;
                if d.epoch != epoch {
                    return Err(FidoError::Other(FIDO_ERR_RX));
                }
                if d.cancel && !s.ignores_cancel {
                    return Err(FidoError::Cancelled);
                }
                if started.elapsed() >= s.touch_after {
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Checks `given` against `expected` as a key does, counting a wrong one against `d`.
fn verify_pin(d: &mut FakeDevice, expected: Option<&str>, given: &PinBuf) -> Result<(), FidoError> {
    let expected = expected.ok_or(FidoError::PinNotSet)?;
    if d.retries == 0 {
        return Err(FidoError::PinBlocked);
    }
    if d.wrong_in_row >= PIN_AUTH_BLOCK {
        return Err(FidoError::PinAuthBlocked);
    }
    if given.expose() != expected.as_bytes() {
        d.retries -= 1;
        d.wrong_in_row += 1;
        return Err(if d.retries == 0 {
            FidoError::PinBlocked
        } else if d.wrong_in_row >= PIN_AUTH_BLOCK {
            FidoError::PinAuthBlocked
        } else {
            FidoError::PinInvalid
        });
    }
    d.retries = FULL_RETRIES;
    d.wrong_in_row = 0;
    Ok(())
}

impl Authenticator for FakeAuthenticator {
    fn devices(&self) -> Vec<String> {
        let mut devs: Vec<String> = self.settings().devices.keys().cloned().collect();
        devs.sort();
        devs
    }

    fn holds(&self, dev: &str, key: &EnrolledKey) -> Result<bool, FidoError> {
        self.settings().probes += 1;
        let s = self.settings();
        let d = s.devices.get(dev).ok_or(FidoError::Other(FIDO_ERR_RX))?;
        // As a real key: a device busy with a sign, even a cancelled one it still waits out,
        // answers no other call.
        if d.in_flight > 0 {
            return Err(FidoError::Other(FIDO_ERR_RX));
        }
        // As a real key enrolled with credProtect "UV required": a PIN key asked about itself
        // answers no without the PIN, so it is found through its `found_by` touch credential.
        if key.needs_pin() && key.probe.public == key.public {
            return Ok(false);
        }
        Ok(d.keys.iter().any(|k| k.public() == key.probe.public))
    }

    fn retries(&self, dev: &str) -> Result<u32, FidoError> {
        let s = self.settings();
        if let Some(error) = s.retries_error {
            return Err(error);
        }
        s.devices
            .get(dev)
            .map(|d| d.retries)
            .ok_or(FidoError::Other(FIDO_ERR_RX))
    }

    fn epoch(&self, dev: &str) -> u64 {
        self.settings().devices.get(dev).map_or(0, |d| d.epoch)
    }

    fn check_pin(&self, dev: &str, pin: &PinBuf) -> Result<(), FidoError> {
        let delay = {
            let mut s = self.settings();
            s.calls.push("check_pin");
            s.check_delay
        };
        std::thread::sleep(delay);
        let mut s = self.settings();
        let Settings {
            devices,
            pin: expected,
            credman,
            check_error,
            ..
        } = &mut *s;
        let d = devices.get_mut(dev).ok_or(FidoError::Other(FIDO_ERR_RX))?;
        // As a real key: a device busy with a sign answers no other call.
        if d.in_flight > 0 {
            return Err(FidoError::Other(FIDO_ERR_RX));
        }
        if let Some(e) = *check_error {
            return Err(e);
        }
        if !*credman {
            return Err(FidoError::CouldNotCheck);
        }
        verify_pin(d, expected.as_deref(), pin)
    }

    fn sign(
        &self,
        dev: &str,
        key: &EnrolledKey,
        data: &[u8],
        pin: Option<&PinBuf>,
    ) -> Result<Vec<u8>, FidoError> {
        self.settings().calls.push("sign");
        let (soft, epoch) = self.admit(dev, key, pin)?;
        let touched = if key.needs_touch() {
            self.touch(dev, epoch)
        } else {
            Ok(())
        };
        // A replug dropped the device this sign opened. Its count died with it, and the key
        // now at `dev` is not this sign.
        let still_there = {
            let mut s = self.settings();
            match s.devices.get_mut(dev) {
                Some(d) if d.epoch == epoch => {
                    d.in_flight -= 1;
                    d.cancel = false;
                    true
                }
                _ => false,
            }
        };
        touched?;
        if !still_there {
            return Err(FidoError::Other(FIDO_ERR_RX));
        }
        let mut flags = key.flags & USER_PRESENCE;
        if pin.is_some() && key.needs_pin() {
            flags |= USER_VERIFICATION;
        }
        Ok(soft.sign(data, flags))
    }

    fn cancel(&self, dev: &str) {
        if let Some(d) = self.settings().devices.get_mut(dev)
            && d.in_flight > 0
        {
            d.cancel = true;
        }
    }
}
