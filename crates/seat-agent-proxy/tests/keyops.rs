//! The signing core against the fake authenticator: signature format, one sign per device,
//! cancel, a key that ignores cancel, PIN failures and the key store. No real key is touched.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fido::{FidoError, PinBuf};
use machine_config::{KeyEntry, Purposes, SeatConfig};
use seat_agent_proxy::auth::Authenticator;
use seat_agent_proxy::keyops::KeyOps;
use seat_agent_proxy::keys::{EnrolledKey, load_keys, reload_keys};
use seat_agent_proxy::sksig::sk_signature;
use seat_agent_proxy::testkit::{FakeAuthenticator, enrolled, enrolled_found_by};
use signature::Verifier;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{LineEnding, PrivateKey};
use trust::testkit::SoftSkKey;

const DEV: &str = "/dev/fake-key-0";

/// A throwaway `ssh-keygen -t ed25519 -N fixture-passphrase` key: an encrypted key file.
const ENCRYPTED: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDtqYguhA
1tq/m8HOsqkinIAAAAIAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIE/hA6mTbzkRImzv
Qbkrbf0afMjGuhmYxS63XmWswrJkAAAAkA9IuOlyaJv/WgBmqXwnBeGR9UEJ6ImRbFEJLj
WBNupLnt3RuibP/vG1WwkrD8kJn4+dePVxf0Wb0/YuluaqV7F6m5CIfwiYAZQ9DxuY/I+f
Jyy+FVsQLwOqs3heFHTBlzpQI6Y9Xs5DgiB+5oOvWnlEi5KDnSgvTQMb+nIiHvgzZ/syfC
0B2cLLNy0r8Rhl+A==
-----END OPENSSH PRIVATE KEY-----
";

fn no_log(_: &str) {}

/// A fake with one device holding `soft`, the key ops over it, and a count of notice clears.
fn rig(soft: &SoftSkKey) -> (Arc<FakeAuthenticator>, KeyOps, Arc<AtomicUsize>) {
    let fake = Arc::new(FakeAuthenticator::new());
    fake.plug(DEV, std::slice::from_ref(soft));
    let cleared = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&cleared);
    let ops = KeyOps::new(
        Arc::clone(&fake) as Arc<dyn Authenticator>,
        no_log,
        Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }),
    );
    (fake, ops, cleared)
}

fn wait_until(what: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !what() {
        assert!(Instant::now() < until, "timed out waiting");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn pin(text: &[u8]) -> PinBuf {
    let mut r = text;
    PinBuf::from_reader(&mut r).expect("test PIN is 4 to 63 bytes")
}

fn verifies(soft: &SoftSkKey, data: &[u8], blob: &[u8]) -> bool {
    let public = soft.public();
    let sk = public.key_data().sk_ed25519().expect("soft key is sk");
    let sig = ssh_key::Signature::try_from(blob).expect("signature blob decodes");
    sk.verify(data, &sig).is_ok()
}

#[test]
fn sk_signature_verifies_with_openssh_format() {
    let soft = SoftSkKey::generate();
    let data = b"userauth request";
    let blob = soft.sign(data, 0x05);
    let mut r = blob.as_slice();
    assert_eq!(
        agent_wire::take_string(&mut r),
        Some(b"sk-ssh-ed25519@openssh.com".as_slice())
    );
    let sig: [u8; 64] = agent_wire::take_string(&mut r)
        .and_then(|s| s.try_into().ok())
        .expect("64-byte signature");
    let (&flags, counter) = r.split_first().expect("flags byte");
    let counter = u32::from_be_bytes(counter.try_into().expect("4-byte counter"));

    let rebuilt = sk_signature(&sig, flags, counter);

    assert_eq!(rebuilt, blob);
    assert!(verifies(&soft, data, &rebuilt));
    assert!(!verifies(&soft, b"other data", &rebuilt));
}

#[test]
fn one_sign_per_device() {
    let soft = SoftSkKey::generate();
    let (fake, ops, _) = rig(&soft);
    fake.set_touch_after(Duration::from_millis(150));
    let key = enrolled(&soft, 0x01);
    let started = Instant::now();
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| ops.sign(DEV, &key, b"first", None, &AtomicBool::new(false)));
        let b = s.spawn(|| ops.sign(DEV, &key, b"second", None, &AtomicBool::new(false)));
        (
            a.join().expect("first sign thread"),
            b.join().expect("second sign thread"),
        )
    });
    assert!(verifies(&soft, b"first", &a.expect("first signs")));
    assert!(verifies(&soft, b"second", &b.expect("second signs")));
    assert_eq!(fake.max_concurrent(DEV), 1);
    assert!(started.elapsed() >= Duration::from_millis(300));
}

#[test]
fn cancel_ends_a_waiting_sign() {
    let soft = SoftSkKey::generate();
    let (fake, ops, _) = rig(&soft);
    fake.set_touch_after(Duration::from_secs(30));
    let key = enrolled(&soft, 0x01);
    let ended = AtomicBool::new(false);
    std::thread::scope(|s| {
        let sign = s.spawn(|| ops.sign(DEV, &key, b"data", None, &ended));
        wait_until(|| fake.signing(DEV));
        let cancelled_at = Instant::now();
        ended.store(true, Ordering::SeqCst);
        assert_eq!(sign.join().expect("sign thread"), Err(FidoError::Cancelled));
        assert!(cancelled_at.elapsed() < Duration::from_secs(2));
    });
}

#[test]
fn an_ended_request_never_reaches_the_key() {
    let soft = SoftSkKey::generate();
    let (fake, ops, _) = rig(&soft);
    let key = enrolled(&soft, 0x01);
    let ended = AtomicBool::new(true);
    assert_eq!(
        ops.sign(DEV, &key, b"data", None, &ended),
        Err(FidoError::Cancelled)
    );
    assert_eq!(fake.signs(DEV), 0);
}

#[test]
fn a_key_that_ignores_cancel_is_held() {
    let soft = SoftSkKey::generate();
    let (fake, ops, cleared) = rig(&soft);
    fake.set_touch_after(Duration::from_millis(400));
    fake.set_ignores_cancel(true);
    let key = enrolled(&soft, 0x01);
    let ended_a = AtomicBool::new(false);
    let ended_b = AtomicBool::new(false);
    std::thread::scope(|s| {
        let a = s.spawn(|| ops.sign(DEV, &key, b"a", None, &ended_a));
        wait_until(|| fake.signing(DEV));
        ended_a.store(true, Ordering::SeqCst);
        assert!(ops.hold_key(DEV, "/usr/bin/true A", &ended_a));
        assert!(!ops.hold_key(DEV, "/usr/bin/true X", &AtomicBool::new(true)));

        let b = s.spawn(|| ops.sign(DEV, &key, b"b", None, &ended_b));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(fake.signs(DEV), 1, "the next sign waits for the held key");
        assert_eq!(
            ops.held_by(Instant::now()),
            Some("/usr/bin/true A".to_owned())
        );

        // The key ignored the cancel and signed, but an ended request gets no signature.
        assert_eq!(a.join().expect("sign a"), Err(FidoError::Cancelled));
        let b = b
            .join()
            .expect("sign b")
            .expect("b signs once the key lets go");
        assert!(verifies(&soft, b"b", &b));
    });
    assert_eq!(ops.held_by(Instant::now()), None);
    assert!(cleared.load(Ordering::SeqCst) >= 1, "the notice closed");
}

#[test]
fn wrong_pin_reports_tries() {
    let soft = SoftSkKey::generate();
    let (fake, ops, _) = rig(&soft);
    let key = enrolled(&soft, 0x05);
    let ended = AtomicBool::new(false);
    assert_eq!(fake.retries(DEV), Ok(8));
    assert_eq!(
        ops.sign(DEV, &key, b"data", None, &ended),
        Err(FidoError::PinRequired)
    );
    assert_eq!(
        ops.sign(DEV, &key, b"data", Some(&pin(b"0000")), &ended),
        Err(FidoError::PinInvalid)
    );
    assert_eq!(fake.retries(DEV), Ok(7));
    let blob = ops
        .sign(DEV, &key, b"data", Some(&pin(b"1234")), &ended)
        .expect("right PIN signs");
    assert!(verifies(&soft, b"data", &blob));
    assert_eq!(fake.retries(DEV), Ok(8));
}

#[test]
fn needs_pin_from_flags() {
    let soft = SoftSkKey::generate();
    assert!(!enrolled(&soft, 0x01).needs_pin());
    assert!(enrolled(&soft, 0x05).needs_pin());
    assert!(enrolled(&soft, 0x04).needs_pin());
}

fn seat_with(file: &Path) -> SeatConfig {
    SeatConfig {
        card_waits: machine_config::CardWaits::default(),
        security_keys: vec![],
        keys: vec![KeyEntry {
            file: file.to_owned(),
            found_by: None,
            security_key: None,
            purposes: Purposes {
                login: false,
                approval: true,
            },
            logins: vec![],
        }],
        hosts: vec![],
    }
}

#[test]
fn load_keys_refuses_encrypted_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("id_encrypted");
    std::fs::write(&file, ENCRYPTED).expect("write fixture");
    let err = load_keys(&seat_with(&file)).expect_err("encrypted file refused");
    assert!(err.contains(&file.display().to_string()), "{err}");
    assert!(err.contains("encrypted"), "{err}");
}

#[test]
fn load_keys_refuses_a_plain_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("id_ed25519");
    let plain = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[7; 32])),
        "",
    )
    .expect("plain key");
    plain
        .write_openssh_file(&file, LineEnding::LF)
        .expect("write key");
    let err = load_keys(&seat_with(&file)).expect_err("plain key refused");
    assert!(err.contains(&file.display().to_string()), "{err}");
}

#[test]
fn load_keys_reads_an_sk_handle() {
    let soft = SoftSkKey::generate();
    let public = soft.public();
    let sk_public = public.key_data().sk_ed25519().expect("sk").clone();
    let pair = ssh_key::private::SkEd25519::new(sk_public, 0x01, vec![1, 2, 3]).expect("pair");
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("id_ed25519_sk");
    PrivateKey::new(KeypairData::SkEd25519(pair), "")
        .expect("sk key")
        .write_openssh_file(&file, LineEnding::LF)
        .expect("write key");

    let keys = load_keys(&seat_with(&file)).expect("sk handle loads");

    let [key] = keys.as_slice() else {
        panic!("one key, got {}", keys.len())
    };
    assert_eq!(key.public, public);
    assert_eq!(key.handle, [1, 2, 3]);
    assert_eq!(key.application, "ssh:");
    assert_eq!(key.flags, 0x01);
    assert!(key.purposes.approval && !key.purposes.login);
}

/// Writes `soft`'s handle file with `flags` and credential id `handle`.
fn write_handle(dir: &Path, name: &str, soft: &SoftSkKey, flags: u8, handle: &[u8]) -> PathBuf {
    let public = soft.public();
    let sk_public = public.key_data().sk_ed25519().expect("sk").clone();
    let pair = ssh_key::private::SkEd25519::new(sk_public, flags, handle.to_vec()).expect("pair");
    let file = dir.join(name);
    PrivateKey::new(KeypairData::SkEd25519(pair), "")
        .expect("sk key")
        .write_openssh_file(&file, LineEnding::LF)
        .expect("write key");
    file
}

fn seat_found_by(file: &Path, found_by: Option<&Path>) -> SeatConfig {
    let mut seat = seat_with(file);
    seat.keys[0].found_by = found_by.map(Path::to_owned);
    seat
}

#[test]
fn pin_key_without_found_by_is_refused_naming_the_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = write_handle(dir.path(), "id_pin", &SoftSkKey::generate(), 0x05, &[1]);
    let err = load_keys(&seat_found_by(&file, None)).expect_err("PIN key needs found_by");
    assert!(err.contains(&file.display().to_string()), "{err}");
    assert!(err.contains("found_by"), "{err}");
}

#[test]
fn found_by_pointing_at_a_pin_key_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = write_handle(dir.path(), "id_pin", &SoftSkKey::generate(), 0x05, &[1]);
    let other = write_handle(dir.path(), "id_pin2", &SoftSkKey::generate(), 0x05, &[2]);
    let err = load_keys(&seat_found_by(&file, Some(&other))).expect_err("partner needs PIN");
    assert!(err.contains(&other.display().to_string()), "{err}");
    assert!(err.contains("PIN"), "{err}");
}

#[test]
fn found_by_that_cannot_be_read_is_refused_naming_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = write_handle(dir.path(), "id_pin", &SoftSkKey::generate(), 0x05, &[1]);
    let missing = dir.path().join("no_such_key");
    let err = load_keys(&seat_found_by(&file, Some(&missing))).expect_err("missing partner");
    assert!(err.contains(&missing.display().to_string()), "{err}");
}

#[test]
fn found_by_sets_the_probe_credential() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pin, touch) = (SoftSkKey::generate(), SoftSkKey::generate());
    let file = write_handle(dir.path(), "id_pin", &pin, 0x05, &[1]);
    let partner = write_handle(dir.path(), "id_touch", &touch, 0x01, &[9, 9]);

    let keys = load_keys(&seat_found_by(&file, Some(&partner))).expect("loads");

    let [key] = keys.as_slice() else {
        panic!("one key, got {}", keys.len())
    };
    assert_eq!(key.public, pin.public());
    assert_eq!(key.handle, [1]);
    assert_eq!(key.probe.public, touch.public());
    assert_eq!(key.probe.handle, [9, 9]);
    assert_eq!(key.probe.application, "ssh:");
    assert_eq!(key.probe_credential().handle, [9, 9]);
}

#[test]
fn a_touch_key_probes_its_own_credential() {
    let dir = tempfile::tempdir().expect("tempdir");
    let touch = SoftSkKey::generate();
    let file = write_handle(dir.path(), "id_touch", &touch, 0x01, &[4, 5]);
    let keys = load_keys(&seat_found_by(&file, None)).expect("loads");
    assert_eq!(keys[0].probe.public, touch.public());
    assert_eq!(keys[0].probe.handle, [4, 5]);
}

#[test]
fn pin_key_is_found_through_its_touch_credential() {
    let (pin_soft, touch) = (SoftSkKey::generate(), SoftSkKey::generate());
    let fake = Arc::new(FakeAuthenticator::new());
    fake.plug(DEV, &[pin_soft.clone(), touch.clone()]);
    let ops = KeyOps::new(
        Arc::clone(&fake) as Arc<dyn Authenticator>,
        no_log,
        Arc::new(|| {}),
    );
    let key = enrolled_found_by(&pin_soft, 0x05, &touch);

    assert_eq!(ops.find_device(&key).as_deref(), Some(DEV));
    let ended = AtomicBool::new(false);
    let blob = ops
        .sign(DEV, &key, b"data", Some(&pin(b"1234")), &ended)
        .expect("right PIN signs");
    assert!(verifies(&pin_soft, b"data", &blob));
}

#[test]
fn a_pin_key_is_invisible_to_a_probe_of_itself() {
    // The fake models credProtect: the PIN key alone answers no without the PIN.
    let soft = SoftSkKey::generate();
    let (_fake, ops, _) = rig(&soft);
    assert_eq!(ops.find_device(&enrolled(&soft, 0x05)), None);
}

#[test]
fn pin_key_whose_partner_is_unplugged_gets_no_card() {
    let (pin_soft, touch) = (SoftSkKey::generate(), SoftSkKey::generate());
    // The device holds the PIN key only; its touch partner is on another security key.
    let (_fake, ops, _) = rig(&pin_soft);
    assert_eq!(
        ops.find_device(&enrolled_found_by(&pin_soft, 0x05, &touch)),
        None
    );
}

#[test]
fn the_notice_closes_outside_the_signing_locks() {
    // The notice callback asks the key ops who holds the key. Called under their locks it would
    // deadlock, so the sign runs on a thread of its own and the test only waits for the callback.
    let soft = SoftSkKey::generate();
    let fake = Arc::new(FakeAuthenticator::new());
    fake.plug(DEV, std::slice::from_ref(&soft));
    fake.set_touch_after(Duration::from_millis(200));
    fake.set_ignores_cancel(true);
    let ops_cell: Arc<std::sync::OnceLock<std::sync::Weak<KeyOps>>> = Arc::default();
    let cleared = Arc::new(AtomicUsize::new(0));
    let (cell, counter) = (Arc::clone(&ops_cell), Arc::clone(&cleared));
    let ops = Arc::new(KeyOps::new(
        Arc::clone(&fake) as Arc<dyn Authenticator>,
        no_log,
        Arc::new(move || {
            if let Some(ops) = cell.get().and_then(std::sync::Weak::upgrade) {
                let _ = ops.held_by(Instant::now());
            }
            counter.fetch_add(1, Ordering::SeqCst);
        }),
    ));
    ops_cell
        .set(Arc::downgrade(&ops))
        .expect("the cell is set once");
    let key = enrolled(&soft, 0x01);
    let ended = Arc::new(AtomicBool::new(false));
    let (signer, ended_there) = (Arc::clone(&ops), Arc::clone(&ended));
    std::thread::spawn(move || signer.sign(DEV, &key, b"a", None, &ended_there));
    wait_until(|| fake.signing(DEV));
    ended.store(true, Ordering::SeqCst);
    assert!(ops.hold_key(DEV, "/usr/bin/true A", &ended));
    wait_until(|| cleared.load(Ordering::SeqCst) == 1);
    assert_eq!(ops.held_by(Instant::now()), None);
}

/// Writes `soft`'s handle file and a `seat.toml` listing it for approvals, in `dir`.
fn seat_toml(dir: &Path, soft: &SoftSkKey) -> std::path::PathBuf {
    let public = soft.public();
    let sk_public = public.key_data().sk_ed25519().expect("sk").clone();
    let pair = ssh_key::private::SkEd25519::new(sk_public, 0x01, vec![4, 5, 6]).expect("pair");
    let file = dir.join("id_ed25519_sk");
    PrivateKey::new(KeypairData::SkEd25519(pair), "")
        .expect("sk key")
        .write_openssh_file(&file, LineEnding::LF)
        .expect("write key");
    let config = dir.join("seat.toml");
    std::fs::write(
        &config,
        format!(
            "[[key]]\nfile = \"{}\"\npurposes = [\"approval\"]\n\n\
             [[host]]\nalias = \"basement-root\"\nhost = \"basement\"\n\n\
             [[host]]\nalias = \"laptop\"\n",
            file.display()
        ),
    )
    .expect("write seat.toml");
    config
}

#[test]
fn reload_replaces_the_keys_host_names_and_card_waits() {
    let soft = SoftSkKey::generate();
    let dir = tempfile::tempdir().expect("tempdir");
    let config = seat_toml(dir.path(), &soft);
    let text = std::fs::read_to_string(&config).expect("read seat.toml");
    std::fs::write(
        &config,
        format!("[card_wait]\ntouch_secs = 28\npin_secs = 60\n{text}"),
    )
    .expect("configure card waits");
    let keys = std::sync::RwLock::new(Vec::new());
    let hosts = std::sync::RwLock::new(HashMap::from([("old".to_owned(), "gone".to_owned())]));
    let (count, waits) = reload_keys(&keys, &hosts, &config, dir.path()).expect("reload");
    assert_eq!((count, waits.touch_secs, waits.pin_secs), (1, 28, 60));
    let keys = keys.read().expect("keys");
    assert_eq!(keys.first().map(|k| &k.public), Some(&soft.public()));
    let hosts = hosts.read().expect("hosts");
    let want = HashMap::from([
        ("basement-root".to_owned(), "basement".to_owned()),
        ("laptop".to_owned(), "laptop".to_owned()),
    ]);
    assert_eq!(*hosts, want);
}

#[test]
fn a_failed_reload_keeps_the_old_keys() {
    let soft = SoftSkKey::generate();
    let dir = tempfile::tempdir().expect("tempdir");
    let config = seat_toml(dir.path(), &soft);
    let keys = std::sync::RwLock::new(vec![enrolled(&soft, 0x01)]);
    let hosts = std::sync::RwLock::new(HashMap::from([("a".to_owned(), "b".to_owned())]));
    std::fs::write(&config, "[[key]]\nfile = ").expect("break seat.toml");
    let err = reload_keys(&keys, &hosts, &config, dir.path()).expect_err("broken config refused");
    assert!(err.contains("seat.toml"), "{err}");
    std::fs::remove_file(&config).expect("remove seat.toml");
    assert!(reload_keys(&keys, &hosts, &config, dir.path()).is_err());
    assert_eq!(keys.read().expect("keys").len(), 1, "the old keys stay");
    assert_eq!(
        hosts.read().expect("hosts").len(),
        1,
        "the old host names stay"
    );
}

#[test]
fn find_device_names_the_device_holding_the_key() {
    let soft = SoftSkKey::generate();
    let (fake, ops, _) = rig(&soft);
    fake.plug("/dev/fake-key-1", &[SoftSkKey::generate()]);
    assert_eq!(
        ops.find_device(&enrolled(&soft, 0x01)),
        Some(DEV.to_owned())
    );
    assert_eq!(
        ops.find_device(&enrolled(&SoftSkKey::generate(), 0x01)),
        None
    );
}

/// Starts a sign of `key` on `DEV` that waits for its touch until `ended` is set.
fn sign_in_flight(
    fake: &FakeAuthenticator,
    ops: &Arc<KeyOps>,
    key: EnrolledKey,
    ended: &Arc<AtomicBool>,
) -> std::thread::JoinHandle<Result<Vec<u8>, FidoError>> {
    fake.set_touch_after(Duration::from_secs(30));
    let (ops, ended) = (Arc::clone(ops), Arc::clone(ended));
    let sign = std::thread::spawn(move || ops.sign(DEV, &key, b"data", None, &ended));
    wait_until(|| fake.signing(DEV));
    sign
}

#[test]
fn a_device_busy_with_our_sign_is_not_opened_and_holds_what_it_held() {
    let (a, b) = (SoftSkKey::generate(), SoftSkKey::generate());
    let (fake, ops, _) = rig(&a);
    let ops = Arc::new(ops);
    fake.plug(DEV, &[a.clone(), b.clone()]);
    let (key_a, key_b) = (enrolled(&a, 0x01), enrolled(&b, 0x01));
    assert_eq!(ops.find_device(&key_a), Some(DEV.to_owned()), "probed");
    let ended = Arc::new(AtomicBool::new(false));
    let sign = sign_in_flight(&fake, &ops, key_a.clone(), &ended);
    // Opening the busy device would fail; the last probe's answer stands for `a` only.
    assert_eq!(ops.find_device(&key_a), Some(DEV.to_owned()));
    assert_eq!(ops.find_device(&key_b), None, "never probed, so skipped");
    ended.store(true, Ordering::SeqCst);
    assert_eq!(sign.join().expect("sign"), Err(FidoError::Cancelled));
    assert_eq!(ops.find_device(&key_b), Some(DEV.to_owned()), "free again");
}

#[test]
fn a_replug_onto_the_same_path_while_busy_is_probed_again() {
    let (a, b) = (SoftSkKey::generate(), SoftSkKey::generate());
    let (fake, ops, _) = rig(&a);
    let ops = Arc::new(ops);
    let (key_a, key_b) = (enrolled(&a, 0x01), enrolled(&b, 0x01));
    assert_eq!(ops.find_device(&key_a), Some(DEV.to_owned()), "probed");
    let ended = Arc::new(AtomicBool::new(false));
    let sign = sign_in_flight(&fake, &ops, key_a.clone(), &ended);
    // The path stays, and a sign of ours is still at the old key. The new key does not hold `a`.
    fake.plug(DEV, std::slice::from_ref(&b));
    assert_eq!(ops.find_device(&key_a), None, "the new key does not hold a");
    assert_eq!(
        ops.find_device(&key_b).as_deref(),
        Some(DEV),
        "the new key is probed"
    );
    // Leave the request running. Setting it ended would turn any signature into a cancel.
    assert_eq!(
        sign.join().expect("sign thread"),
        Err(FidoError::Other(-2)),
        "the unplugged key stopped answering"
    );
    assert_eq!(fake.signs(DEV), 0, "the new key was not signed");
}

#[test]
fn a_sign_on_the_current_plugging_is_not_probed_from_a_stale_cache() {
    let a = SoftSkKey::generate();
    let (fake, ops, _) = rig(&a);
    let ops = Arc::new(ops);
    let key_a = enrolled(&a, 0x01);
    assert_eq!(ops.find_device(&key_a), Some(DEV.to_owned()), "probed");
    let probes = fake.probes();
    // The same key comes back at a new inode while the cache still names the old one.
    // The sign opens this plugging; a later find must not open it and must not forget it.
    fake.plug(DEV, std::slice::from_ref(&a));
    let ended = Arc::new(AtomicBool::new(false));
    let sign = sign_in_flight(&fake, &ops, key_a.clone(), &ended);
    assert_eq!(
        ops.find_device(&key_a),
        None,
        "not opened while it is signing"
    );
    assert_eq!(fake.probes(), probes, "the signing key was opened");
    ended.store(true, Ordering::SeqCst);
    assert_eq!(sign.join().expect("sign thread"), Err(FidoError::Cancelled));
    assert_eq!(
        ops.find_device(&key_a),
        Some(DEV.to_owned()),
        "remembered once the sign is gone"
    );
}

#[test]
fn a_no_or_an_unplug_clears_what_a_device_held() {
    let (a, b) = (SoftSkKey::generate(), SoftSkKey::generate());
    let (fake, ops, _) = rig(&a);
    let ops = Arc::new(ops);
    let (key_a, key_b) = (enrolled(&a, 0x01), enrolled(&b, 0x01));
    for forget in ["a no", "an unplug"] {
        assert_eq!(ops.find_device(&key_a), Some(DEV.to_owned()), "{forget}");
        if forget == "a no" {
            fake.plug(DEV, std::slice::from_ref(&b));
        } else {
            fake.unplug(DEV);
        }
        assert_eq!(ops.find_device(&key_a), None, "{forget}");
        fake.plug(DEV, &[a.clone(), b.clone()]);
        let ended = Arc::new(AtomicBool::new(false));
        let sign = sign_in_flight(&fake, &ops, key_b.clone(), &ended);
        assert_eq!(
            ops.find_device(&key_a),
            None,
            "after {forget} `a` is unknown"
        );
        ended.store(true, Ordering::SeqCst);
        let _ = sign.join().expect("sign");
        fake.plug(DEV, std::slice::from_ref(&a));
    }
}
