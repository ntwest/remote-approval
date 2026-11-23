mod support;

use std::time::{Duration, Instant};

use approval_msg::Challenge;
use seat::{Outcome, ask};
use support::fake_agent::{Mode, spawn};
use trust::testkit::SoftSkKey;
use trust::{CredentialKind, NonceLedger, TrustedCredential, issue, verify};

const NOW: u64 = 1_800_000_000;

fn issued() -> trust::Issued {
    issue(&Challenge {
        host_key_fingerprint: "SHA256:host".to_owned(),
        user: "ntw".to_owned(),
        uid: 1000,
        request_hash: [1; 32],
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        program: "/usr/bin/true".to_owned(),
        argv: vec!["/usr/bin/true".to_owned()],
        reported_chain: vec![],
        nonce: [3; 32],
        expires_unix: NOW + 25,
    })
    .expect("issues")
}

fn trusted(k: &SoftSkKey) -> Vec<TrustedCredential> {
    vec![TrustedCredential {
        kind: CredentialKind::SshSk,
        key: k.public(),
    }]
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

#[test]
fn signs_with_trusted_key() {
    let key = SoftSkKey::generate();
    let list = trusted(&key);
    let (stream, _h) = spawn(Mode::Keys(vec![key]));
    let iss = issued();
    let Outcome::Signed { signer, signature } = ask(&stream, &list, iss.bytes(), soon()) else {
        panic!("expected a signature");
    };
    assert_eq!(
        verify(
            &list,
            &iss,
            &mut NonceLedger::new(),
            NOW,
            &signer,
            &signature
        ),
        Ok(())
    );
}

#[test]
fn skips_untrusted_identities() {
    let key = SoftSkKey::generate();
    let other = SoftSkKey::generate();
    let list = trusted(&key);
    let want = key.public();
    let (stream, _h) = spawn(Mode::Keys(vec![other, key]));
    let Outcome::Signed { signer, .. } = ask(&stream, &list, issued().bytes(), soon()) else {
        panic!("expected a signature");
    };
    assert_eq!(signer.key_data(), want.key_data());
}

#[test]
fn no_trusted_identity_cannot_answer() {
    let list = trusted(&SoftSkKey::generate());
    let (stream, _h) = spawn(Mode::Keys(vec![SoftSkKey::generate()]));
    assert!(matches!(
        ask(&stream, &list, issued().bytes(), soon()),
        Outcome::CannotAnswer(_)
    ));
}

#[test]
fn agent_failure_cannot_answer() {
    let list = trusted(&SoftSkKey::generate());
    let (stream, _h) = spawn(Mode::Failure);
    assert!(matches!(
        ask(&stream, &list, issued().bytes(), soon()),
        Outcome::CannotAnswer(_)
    ));
}

#[test]
fn silent_agent_hits_deadline() {
    let list = trusted(&SoftSkKey::generate());
    let (stream, _h) = spawn(Mode::Silent);
    let start = Instant::now();
    let got = ask(
        &stream,
        &list,
        issued().bytes(),
        start + Duration::from_millis(200),
    );
    assert!(matches!(got, Outcome::CannotAnswer(_)));
    assert!(start.elapsed() < Duration::from_millis(500));
}

#[test]
fn oversized_reply_cannot_answer() {
    let list = trusted(&SoftSkKey::generate());
    let (stream, _h) = spawn(Mode::Oversized);
    assert!(matches!(
        ask(&stream, &list, issued().bytes(), soon()),
        Outcome::CannotAnswer(_)
    ));
}

#[test]
fn four_gib_reply_length_cannot_answer() {
    let list = trusted(&SoftSkKey::generate());
    let (stream, _h) = spawn(Mode::Huge);
    assert!(matches!(
        ask(&stream, &list, issued().bytes(), soon()),
        Outcome::CannotAnswer(_)
    ));
}

#[test]
fn garbage_identity_is_skipped() {
    let key = SoftSkKey::generate();
    let list = trusted(&key);
    let (stream, _h) = spawn(Mode::GarbageFirst(vec![key]));
    assert!(matches!(
        ask(&stream, &list, issued().bytes(), soon()),
        Outcome::Signed { .. }
    ));
}

#[test]
fn agent_refusing_the_sign_is_a_refusal() {
    let k = SoftSkKey::generate();
    let list = trusted(&k);
    let (stream, _h) = spawn(Mode::RefuseSign(vec![k]));
    assert!(matches!(
        ask(&stream, &list, issued().bytes(), soon()),
        Outcome::Refused
    ));
}

#[test]
fn agent_failing_the_sign_cannot_answer() {
    let k = SoftSkKey::generate();
    let list = trusted(&k);
    let (stream, _h) = spawn(Mode::FailSign(vec![k]));
    assert!(matches!(
        ask(&stream, &list, issued().bytes(), soon()),
        Outcome::CannotAnswer(_)
    ));
}
