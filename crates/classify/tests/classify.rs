use approval_msg::{Challenge, encode};
use classify::testkit::{fingerprint, host_blob, session_bind};
use classify::{Bound, HostKind, Kind, KnownHosts, classify, host_name, parse_session_bind};
use ed25519_dalek::SigningKey;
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
    agent_wire::put_string(out, b).expect("put");
}

fn host_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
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
    assert!(parse_session_bind(&session_bind(&k, b"sid-1", b"other")).is_err());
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
fn known_hosts_keeps_every_name_of_a_key() {
    let (k, other) = (host_key(), other_host_key());
    let kh = known_hosts(&[
        ("100.64.0.7,omarchy-legion-laptop", &k),
        ("laptop,!blocked", &k),
        ("omarchy-legion-laptop", &k),
        ("basement", &other),
    ]);
    assert_eq!(
        kh.names(&fingerprint(&k)),
        ["100.64.0.7", "omarchy-legion-laptop", "laptop"],
        "every name, once, no negated pattern"
    );
    // What a card shows is still the first name that is not an address.
    assert_eq!(
        kh.name(&fingerprint(&k)).as_deref(),
        Some("omarchy-legion-laptop")
    );
    assert_eq!(kh.names("SHA256:nobody"), &[] as &[String]);
    assert!(kh.knows_name("laptop") && kh.knows_name("basement"));
    assert!(!kh.knows_name("blocked") && !kh.knows_name("printer"));
}

#[test]
fn known_hosts_counts_hashed_lines() {
    let k = host_key();
    let line = ssh_key::PublicKey::from_bytes(&host_blob(&k))
        .expect("key")
        .to_openssh()
        .expect("line");
    let kh = KnownHosts::parse(&format!("|1|c2FsdA==|aGFzaA== {line}\nlaptop {line}\n"));
    assert_eq!(kh.hashed(), 1);
    assert!(kh.knows_name("laptop"));
}

#[test]
fn host_rows_match_names_the_host() {
    let k = host_key();
    let kh = known_hosts(&[("omarchy-legion-laptop", &k)]);
    let b = parse_session_bind(&session_bind(&k, b"s", b"s")).expect("verifies");
    let host = host_name(&challenge(&fingerprint(&k)), Some(&b), false, &kh);
    assert_eq!(host.kind, HostKind::Trusted);
    assert_eq!(host.name, "omarchy-legion-laptop");
}

#[test]
fn host_rows_two_known_hops_is_not_a_warning() {
    let (legion, basement) = (host_key(), other_host_key());
    let kh = known_hosts(&[
        ("omarchy-legion-laptop", &legion),
        ("omarchy-basement", &basement),
    ]);
    let b = parse_session_bind(&session_bind(&legion, b"s", b"s")).expect("verifies");
    let host = host_name(&challenge(&fingerprint(&basement)), Some(&b), false, &kh);
    assert_eq!(host.kind, HostKind::Observed);
    assert_eq!(host.name, "omarchy-basement, through omarchy-legion-laptop");
}

#[test]
fn host_rows_unknown_asker_warns_in_words() {
    let k = host_key();
    let kh = known_hosts(&[("omarchy-legion-laptop", &k)]);
    let b = parse_session_bind(&session_bind(&k, b"s", b"s")).expect("verifies");
    let host = host_name(&challenge("SHA256:someoneelse"), Some(&b), false, &kh);
    assert_eq!(host.kind, HostKind::Warning);
    assert_eq!(
        host.name,
        "a host this seat does not know, through omarchy-legion-laptop"
    );
}

#[test]
fn host_rows_unbound_warns() {
    let k = host_key();
    let kh = known_hosts(&[("omarchy-legion-laptop", &k)]);
    let host = host_name(&challenge(&fingerprint(&k)), None::<&Bound>, false, &kh);
    assert_eq!(host.kind, HostKind::Warning);
    assert_eq!(
        host.name,
        "omarchy-legion-laptop (destination not verified)"
    );
}

#[test]
fn host_rows_with_further_hops_cannot_claim_first_hop_as_trusted() {
    let k = host_key();
    let kh = known_hosts(&[("omarchy-main", &k)]);
    let b = parse_session_bind(&session_bind(&k, b"s", b"s")).expect("verifies");
    let host = host_name(&challenge(&fingerprint(&k)), Some(&b), true, &kh);
    assert_eq!(host.kind, HostKind::Observed);
    assert_eq!(host.name, "omarchy-main, claimed from beyond omarchy-main");
}
