use classify::testkit::{host_blob, session_bind_with, userauth};
use classify::{Bound, Kind, Login, classify, login_target, parse_session_bind};
use ed25519_dalek::SigningKey;
use trust::testkit::SoftSkKey;

const SK: &str = "sk-ssh-ed25519@openssh.com";

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn user_key() -> Vec<u8> {
    SoftSkKey::from_seed([3; 32])
        .public()
        .to_bytes()
        .expect("blob")
}

fn bind(k: &SigningKey, sid: &[u8], forwarding: bool) -> Bound {
    parse_session_bind(&session_bind_with(k, sid, sid, forwarding)).expect("verifies")
}

fn login(sid: &[u8], host: &SigningKey) -> Login {
    match classify(&userauth(
        sid,
        "ntw",
        SK,
        &user_key(),
        Some(&host_blob(host)),
    )) {
        Kind::Login(l) => *l,
        other => panic!("not a login: {other:?}"),
    }
}

#[test]
fn hostbound_logins_parse() {
    let l = login(b"sid-bc", &key(2));
    assert_eq!(l.session_id, b"sid-bc");
    assert_eq!(l.user, "ntw");
    assert_eq!(l.algorithm, SK);
    assert_eq!(l.key_blob, user_key());
    assert_eq!(l.host_key_blob, Some(host_blob(&key(2))));
}

#[test]
fn plain_publickey_parses_but_has_no_verified_host() {
    let d = userauth(b"sid", "ntw", SK, &user_key(), None);
    let Kind::Login(l) = classify(&d) else {
        panic!("not a login");
    };
    assert_eq!(l.user, "ntw");
    assert_eq!(l.key_blob, user_key());
    assert_eq!(l.host_key_blob, None);
    // Even with a matching bind, nothing ties it to that host.
    let binds = [bind(&key(2), b"sid", false)];
    assert_eq!(
        login_target(&l, &binds),
        Err("SSH login without a host-bound key")
    );
}

#[test]
fn login_with_trailing_bytes_or_wrong_service_is_refused() {
    let unparsable = Kind::Refuse("SSH login data that does not parse");
    let mut d = userauth(b"sid", "ntw", SK, &user_key(), Some(&host_blob(&key(2))));
    d.push(0);
    assert_eq!(classify(&d), unparsable);

    let good = userauth(b"sid", "ntw", SK, &user_key(), Some(&host_blob(&key(2))));
    // Same length, so the framing still holds; only the service differs.
    let mut d = good.clone();
    let at = good
        .windows(14)
        .position(|w| w == b"ssh-connection")
        .expect("service");
    d[at..at + 14].copy_from_slice(b"ssh-connectiom");
    assert_eq!(classify(&d), unparsable);

    // The algorithm must be the key's own type.
    let d = userauth(
        b"sid",
        "ntw",
        "ssh-ed25519",
        &user_key(),
        Some(&host_blob(&key(2))),
    );
    assert_eq!(classify(&d), unparsable);

    // A user name past 256 bytes.
    let long = "u".repeat(257);
    let d = userauth(b"sid", &long, SK, &user_key(), Some(&host_blob(&key(2))));
    assert_eq!(classify(&d), unparsable);
}

#[test]
fn login_rules_match_openssh() {
    let (b, c) = (key(1), key(2));
    let l = login(b"sid-bc", &c);

    // seat→B forwarding, then B→C for the login.
    let ok = login_target(&l, &[bind(&b, b"sid-ab", true), bind(&c, b"sid-bc", false)])
        .expect("a login target");
    assert_eq!(ok.destination.to_bytes().expect("blob"), host_blob(&c));
    assert_eq!(ok.hops.len(), 1);
    assert_eq!(ok.hops[0].to_bytes().expect("blob"), host_blob(&b));

    assert_eq!(
        login_target(&l, &[]).err(),
        Some("no verified host for this login")
    );
    assert_eq!(
        login_target(&l, &[bind(&b, b"sid-ab", true), bind(&c, b"sid-bc", true)]).err(),
        Some("login on a forwarding hop")
    );
    assert_eq!(
        login_target(
            &l,
            &[bind(&b, b"sid-ab", false), bind(&c, b"sid-bc", false)]
        )
        .err(),
        Some("binds out of order")
    );
    assert_eq!(
        login_target(&l, &[bind(&b, b"sid-ab", true), bind(&c, b"sid-xx", false)]).err(),
        Some("session does not match")
    );
    let other = login(b"sid-bc", &key(9));
    assert_eq!(
        login_target(
            &other,
            &[bind(&b, b"sid-ab", true), bind(&c, b"sid-bc", false)]
        )
        .err(),
        Some("host key does not match the session")
    );
}

#[test]
fn a_login_for_a_forwarding_bind_is_refused() {
    // B knows the seat→B session id; a login signed for it must not pass.
    let b = key(1);
    let l = login(b"sid-ab", &b);
    assert_eq!(
        login_target(&l, &[bind(&b, b"sid-ab", true)]).err(),
        Some("login on a forwarding hop")
    );
}

#[test]
fn a_two_hop_login_names_both_hops() {
    let (hop_b, hop_c, dest) = (key(1), key(2), key(4));
    let wanted = login(b"sid-cd", &dest);
    let target = login_target(
        &wanted,
        &[
            bind(&hop_b, b"sid-ab", true),
            bind(&hop_c, b"sid-bc", true),
            bind(&dest, b"sid-cd", false),
        ],
    )
    .expect("a login target");
    let hops: Vec<Vec<u8>> = target
        .hops
        .iter()
        .map(|h| h.to_bytes().expect("blob"))
        .collect();
    assert_eq!(hops, vec![host_blob(&hop_b), host_blob(&hop_c)]);
}

#[test]
fn a_bind_that_fails_says_why() {
    let k = key(1);
    assert_eq!(
        parse_session_bind(&session_bind_with(&k, b"sid", b"other", true)).err(),
        Some("bad signature")
    );
    assert_eq!(parse_session_bind(b"junk").err(), Some("malformed"));
}
