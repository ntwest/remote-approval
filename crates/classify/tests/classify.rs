use approval_msg::{Challenge, encode};
use card_client::RowKind;
use classify::{Bound, Kind, KnownHosts, classify, host_rows, parse_session_bind};
use ed25519_dalek::{Signer, SigningKey};
use std::fmt::Write as _;

fn challenge(fp: &str) -> Challenge {
    Challenge {
        host_key_fingerprint: fp.to_owned(),
        user: "ntw".to_owned(),
        uid: 1000,
        request_hash: [1; 32],
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        program: "/usr/bin/true".to_owned(),
        argv: vec!["/usr/bin/true".to_owned()],
        reported_chain: vec![],
        nonce: [2; 32],
        expires_unix: 1_800_000_000,
    }
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u32::try_from(b.len()).expect("fits").to_be_bytes());
    out.extend_from_slice(b);
}

fn host_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn host_blob(k: &SigningKey) -> Vec<u8> {
    let mut b = Vec::new();
    put(&mut b, b"ssh-ed25519");
    put(&mut b, k.verifying_key().as_bytes());
    b
}

fn session_bind(k: &SigningKey, sid: &[u8], sign_over: &[u8]) -> Vec<u8> {
    let mut sig = Vec::new();
    put(&mut sig, b"ssh-ed25519");
    put(&mut sig, &k.sign(sign_over).to_bytes());
    let mut p = Vec::new();
    put(&mut p, b"session-bind@openssh.com");
    put(&mut p, &host_blob(k));
    put(&mut p, sid);
    put(&mut p, &sig);
    p.push(1);
    p
}

fn fingerprint(k: &SigningKey) -> String {
    ssh_key::PublicKey::from_bytes(&host_blob(k))
        .expect("key")
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string()
}

#[test]
fn approval_challenge_is_approval() {
    let c = challenge("SHA256:x");
    assert_eq!(
        classify(&encode(&c).expect("encodes")),
        Kind::Approval(Box::new(c))
    );
}

#[test]
fn sshsig_blob_is_refused() {
    let mut d = b"SSHSIG".to_vec();
    put(&mut d, b"file");
    assert!(matches!(classify(&d), Kind::Refuse(_)));
}

#[test]
fn git_signature_namespace_is_refused() {
    let mut d = b"SSHSIG".to_vec();
    put(&mut d, b"git");
    assert!(matches!(classify(&d), Kind::Refuse(_)));
}

#[test]
fn userauth_data_is_refused() {
    let mut d = Vec::new();
    put(&mut d, &[9; 32]); // session id
    d.push(50); // SSH_MSG_USERAUTH_REQUEST
    put(&mut d, b"ntw");
    assert!(matches!(classify(&d), Kind::Refuse(_)));
}

#[test]
fn garbage_is_refused() {
    assert!(matches!(classify(b"\xff\xfe nonsense"), Kind::Refuse(_)));
    assert!(matches!(classify(b""), Kind::Refuse(_)));
}

#[test]
fn session_bind_ed25519_verifies() {
    let k = host_key();
    let b = parse_session_bind(&session_bind(&k, b"sid-1", b"sid-1")).expect("verifies");
    assert_eq!(b.session_id, b"sid-1");
    assert!(b.forwarding);
}

#[test]
fn session_bind_bad_signature_is_none() {
    let k = host_key();
    assert!(parse_session_bind(&session_bind(&k, b"sid-1", b"other")).is_none());
}

fn other_host_key() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}

fn known_hosts(entries: &[(&str, &SigningKey)]) -> KnownHosts {
    let mut text = String::new();
    for (name, k) in entries {
        let line = ssh_key::PublicKey::from_bytes(&host_blob(k))
            .expect("key")
            .to_openssh()
            .expect("line");
        let _ = writeln!(text, "{name} {line}");
    }
    KnownHosts::parse(&format!("# comment\n100.64.0.7 garbage\n{text}"))
}

#[test]
fn known_hosts_prefers_a_name_over_an_address() {
    let k = host_key();
    let kh = known_hosts(&[("100.64.0.7,omarchy-legion-laptop", &k)]);
    assert_eq!(
        kh.name(&fingerprint(&k)).as_deref(),
        Some("omarchy-legion-laptop")
    );
    assert_eq!(kh.name("SHA256:nobody"), None);
}

#[test]
fn host_rows_match_names_the_host() {
    let k = host_key();
    let kh = known_hosts(&[("omarchy-legion-laptop", &k)]);
    let b = parse_session_bind(&session_bind(&k, b"s", b"s")).expect("verifies");
    let rows = host_rows(&challenge(&fingerprint(&k)), Some(&b), &kh);
    assert_eq!(rows[0].kind, RowKind::Trusted);
    assert_eq!(rows[0].value, "omarchy-legion-laptop");
}

#[test]
fn host_rows_two_known_hops_is_not_a_warning() {
    let (legion, basement) = (host_key(), other_host_key());
    let kh = known_hosts(&[
        ("omarchy-legion-laptop", &legion),
        ("omarchy-basement", &basement),
    ]);
    let b = parse_session_bind(&session_bind(&legion, b"s", b"s")).expect("verifies");
    let rows = host_rows(&challenge(&fingerprint(&basement)), Some(&b), &kh);
    assert_eq!(rows[0].kind, RowKind::Observed);
    assert_eq!(
        rows[0].value,
        "omarchy-basement, through omarchy-legion-laptop"
    );
}

#[test]
fn host_rows_unknown_asker_warns_in_words() {
    let k = host_key();
    let kh = known_hosts(&[("omarchy-legion-laptop", &k)]);
    let b = parse_session_bind(&session_bind(&k, b"s", b"s")).expect("verifies");
    let rows = host_rows(&challenge("SHA256:someoneelse"), Some(&b), &kh);
    assert_eq!(rows[0].kind, RowKind::Warning);
    assert_eq!(
        rows[0].value,
        "a host this seat does not know, through omarchy-legion-laptop"
    );
}

#[test]
fn host_rows_unbound_warns() {
    let k = host_key();
    let kh = known_hosts(&[("omarchy-legion-laptop", &k)]);
    let rows = host_rows(&challenge(&fingerprint(&k)), None::<&Bound>, &kh);
    assert_eq!(rows[0].kind, RowKind::Warning);
    assert_eq!(
        rows[0].value,
        "omarchy-legion-laptop (destination not verified)"
    );
}
