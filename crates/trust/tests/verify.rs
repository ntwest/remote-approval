use approval_msg::{Challenge, encode};
use trust::testkit::SoftSkKey;
use trust::{CredentialKind, NonceLedger, TrustedCredential, VerifyError, issue, verify};

const NOW: u64 = 1_800_000_000;
const PRESENT: u8 = 0x01;

fn challenge(nonce: u8) -> Challenge {
    Challenge {
        host_key_fingerprint: "SHA256:host".to_owned(),
        user: "ntw".to_owned(),
        uid: 1000,
        request_hash: [1; 32],
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        program: "/usr/bin/true".to_owned(),
        argv: vec!["/usr/bin/true".to_owned()],
        reported_chain: vec![],
        nonce: [nonce; 32],
        expires_unix: NOW + 25,
    }
}

fn trusted(key: &SoftSkKey) -> Vec<TrustedCredential> {
    vec![TrustedCredential {
        kind: CredentialKind::SshSk,
        key: key.public(),
    }]
}

#[test]
fn accepts_touch_signature_over_issued_challenge() {
    let key = SoftSkKey::generate();
    let issued = issue(&challenge(2)).expect("issues");
    let sig = key.sign(issued.bytes(), PRESENT);
    let mut ledger = NonceLedger::new();
    assert_eq!(
        verify(
            &trusted(&key),
            &issued,
            &mut ledger,
            NOW,
            &key.public(),
            &sig
        ),
        Ok(())
    );
}

#[test]
fn rejects_untrusted_key() {
    let key = SoftSkKey::generate();
    let other = SoftSkKey::generate();
    let issued = issue(&challenge(3)).expect("issues");
    let sig = other.sign(issued.bytes(), PRESENT);
    let got = verify(
        &trusted(&key),
        &issued,
        &mut NonceLedger::new(),
        NOW,
        &other.public(),
        &sig,
    );
    assert_eq!(got, Err(VerifyError::NotTrusted));
}

#[test]
fn rejects_missing_user_presence() {
    let key = SoftSkKey::generate();
    let issued = issue(&challenge(4)).expect("issues");
    let sig = key.sign(issued.bytes(), 0x00);
    let got = verify(
        &trusted(&key),
        &issued,
        &mut NonceLedger::new(),
        NOW,
        &key.public(),
        &sig,
    );
    assert_eq!(got, Err(VerifyError::NoUserPresence));
}

#[test]
fn rejects_signature_over_other_bytes() {
    let key = SoftSkKey::generate();
    let c = challenge(5);
    let issued = issue(&c).expect("issues");
    let encoded = encode(&c).expect("encodes");
    let without_first_byte = key.sign(&encoded[1..], PRESENT);
    let sshsig = key.sign(b"SSHSIG\0\0\0\x0eremote-approval", PRESENT);
    for sig in [without_first_byte, sshsig] {
        let got = verify(
            &trusted(&key),
            &issued,
            &mut NonceLedger::new(),
            NOW,
            &key.public(),
            &sig,
        );
        assert_eq!(got, Err(VerifyError::BadSignature));
    }
}

#[test]
fn rejects_replay_in_same_run() {
    let key = SoftSkKey::generate();
    let issued = issue(&challenge(6)).expect("issues");
    let sig = key.sign(issued.bytes(), PRESENT);
    let list = trusted(&key);
    let mut ledger = NonceLedger::new();
    assert_eq!(
        verify(&list, &issued, &mut ledger, NOW, &key.public(), &sig),
        Ok(())
    );
    assert_eq!(
        verify(&list, &issued, &mut ledger, NOW, &key.public(), &sig),
        Err(VerifyError::Replayed)
    );
}

#[test]
fn rejects_at_expiry_second() {
    let key = SoftSkKey::generate();
    let c = challenge(7);
    let issued = issue(&c).expect("issues");
    let sig = key.sign(issued.bytes(), PRESENT);
    let got = verify(
        &trusted(&key),
        &issued,
        &mut NonceLedger::new(),
        c.expires_unix,
        &key.public(),
        &sig,
    );
    assert_eq!(got, Err(VerifyError::Expired));
}

#[test]
fn rejects_non_sk_signer() {
    let key = SoftSkKey::generate();
    let plain = key.plain_ed25519_public();
    let list = vec![TrustedCredential {
        kind: CredentialKind::SshSk,
        key: plain.clone(),
    }];
    let issued = issue(&challenge(8)).expect("issues");
    let sig = key.sign(issued.bytes(), PRESENT);
    let got = verify(&list, &issued, &mut NonceLedger::new(), NOW, &plain, &sig);
    assert_eq!(got, Err(VerifyError::WrongKeyType));
}

#[test]
fn presence_flag_variants() {
    // 0x04 is user-verified without presence: refused. 0x05 is present and verified: accepted.
    for (flags, want) in [(0x04, Err(VerifyError::NoUserPresence)), (0x05, Ok(()))] {
        let key = SoftSkKey::generate();
        let issued = issue(&challenge(9)).expect("issues");
        let sig = key.sign(issued.bytes(), flags);
        let got = verify(
            &trusted(&key),
            &issued,
            &mut NonceLedger::new(),
            NOW,
            &key.public(),
            &sig,
        );
        assert_eq!(got, want, "flags {flags:#x}");
    }
}
