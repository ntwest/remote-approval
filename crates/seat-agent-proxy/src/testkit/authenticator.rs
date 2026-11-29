use fido::{FidoError, PinBuf};

use crate::auth::Authenticator;
use crate::keys::{EnrolledKey, USER_PRESENCE, USER_VERIFICATION};

use super::{FIDO_ERR_RX, FakeAuthenticator, Settings, verify_pin};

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
