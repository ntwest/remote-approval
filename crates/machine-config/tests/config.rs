use std::path::{Path, PathBuf};

use machine_config::{ConfigError, UserHost, load_seat, load_target};

const SK_KEY: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAAAABHNzaDo=";

fn home() -> &'static Path {
    Path::new("/home/someone")
}

fn seat_err(text: &str) -> String {
    match load_seat(text, home()) {
        Ok(_) => panic!("accepted: {text}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn examples_parse() {
    let seat = include_str!("../../../examples/seat.toml");
    let seat = load_seat(seat, home()).unwrap();
    assert_eq!(seat.keys.len(), 3);
    assert_eq!(seat.hosts.len(), 2);
    assert!(seat.hosts[0].forward);
    assert!(!seat.hosts[1].forward);
    let target = load_target(include_str!("../../../examples/target.toml")).unwrap();
    assert_eq!(target.trusted.len(), 1);
    assert_eq!(target.seats, ["desk", "laptop"]);
}

#[test]
fn tilde_expands_to_home() {
    let seat = load_seat(
        "[[key]]\nfile = \"~/.ssh/k\"\npurposes = [\"approval\"]\n\
         [[key]]\nfile = \"/abs/k2\"\npurposes = [\"approval\"]\n",
        home(),
    )
    .unwrap();
    assert_eq!(seat.keys[0].file, PathBuf::from("/home/someone/.ssh/k"));
    assert_eq!(seat.keys[1].file, PathBuf::from("/abs/k2"));
}

#[test]
fn found_by_is_parsed_and_expanded() {
    let seat = load_seat(
        "[[key]]\nfile = \"/abs/pin\"\npurposes = [\"approval\"]\nfound_by = \"~/.ssh/touch\"\n\
         [[key]]\nfile = \"/abs/touch\"\npurposes = [\"approval\"]\n",
        home(),
    )
    .unwrap();
    assert_eq!(
        seat.keys[0].found_by,
        Some(PathBuf::from("/home/someone/.ssh/touch"))
    );
    assert_eq!(seat.keys[1].found_by, None);
}

#[test]
fn key_name_is_parsed() {
    let seat = load_seat(
        "[[key]]\nfile = \"/k\"\nname = \"ntw-nfc_a2\"\npurposes = [\"approval\"]\n\
         [[key]]\nfile = \"/k2\"\npurposes = [\"approval\"]\n",
        home(),
    )
    .unwrap();
    assert_eq!(seat.keys[0].name.as_deref(), Some("ntw-nfc_a2"));
    assert_eq!(seat.keys[1].name, None);
}

#[test]
fn bad_key_name_is_refused() {
    let long = "a".repeat(33);
    for bad in [
        "",
        "has space",
        "caf\u{e9}",
        "semi;colon",
        "dot.name",
        long.as_str(),
    ] {
        let e = seat_err(&format!(
            "[[key]]\nfile = \"/k\"\nname = {bad:?}\npurposes = [\"approval\"]\n"
        ));
        assert!(e.contains("/k") && e.contains("name"), "{bad:?}: {e}");
    }
    let ok = "a".repeat(32);
    let text = format!("[[key]]\nfile = \"/k\"\nname = {ok:?}\npurposes = [\"approval\"]\n");
    assert!(load_seat(&text, home()).is_ok());
}

#[test]
fn unknown_field_is_refused() {
    let e = seat_err("[[key]]\nfile = \"/k\"\npurposes = [\"approval\"]\nextra = 1\n");
    assert!(e.contains("extra"), "{e}");
    assert!(matches!(
        load_seat("bogus = 1\n", home()),
        Err(ConfigError::Parse(_))
    ));
    assert!(matches!(
        load_target("trusted = []\nseats = []\nbogus = 1\n"),
        Err(ConfigError::Parse(_))
    ));
}

#[test]
fn empty_purposes_refused() {
    let e = seat_err("[[key]]\nfile = \"/k\"\npurposes = []\n");
    assert!(e.contains("/k"), "{e}");
}

#[test]
fn login_purpose_needs_logins() {
    let e = seat_err("[[key]]\nfile = \"/k\"\npurposes = [\"login\"]\n");
    assert!(e.contains("/k") && e.contains("logins"), "{e}");
}

#[test]
fn logins_on_approval_only_key_refused() {
    let e = seat_err("[[key]]\nfile = \"/k\"\npurposes = [\"approval\"]\nlogins = [\"root@h\"]\n");
    assert!(e.contains("/k") && e.contains("logins"), "{e}");
}

#[test]
fn bad_user_host_refused() {
    for bad in ["root", "@h", "a b@h", "u@", "a@b@c"] {
        let e = seat_err(&format!(
            "[[key]]\nfile = \"/k\"\npurposes = [\"login\"]\nlogins = [\"{bad}\"]\n"
        ));
        assert!(e.contains(bad), "{bad}: {e}");
    }
}

#[test]
fn user_host_matches_exactly() {
    let seat = load_seat(
        "[[key]]\nfile = \"/k\"\npurposes = [\"login\"]\nlogins = [\"root@Box\"]\n",
        home(),
    )
    .unwrap();
    let uh: &UserHost = &seat.keys[0].logins[0];
    assert!(uh.matches("root", "Box"));
    assert!(!uh.matches("root", "box"));
    assert!(!uh.matches("Root", "Box"));
}

#[test]
fn alias_with_space_refused() {
    let e = seat_err("[[host]]\nalias = \"a b\"\n");
    assert!(e.contains("a b"), "{e}");
    let e = seat_err("[[host]]\nalias = \"\"\n");
    assert!(e.contains("alias"), "{e}");
}

#[test]
fn duplicate_key_file_refused() {
    let one = "[[key]]\nfile = \"~/k\"\npurposes = [\"approval\"]\n";
    let e = seat_err(&format!("{one}{one}"));
    assert!(e.contains("/home/someone/k"), "{e}");
}

#[test]
fn both_purposes_allowed() {
    let seat = load_seat(
        "[[key]]\nfile = \"/k\"\npurposes = [\"login\", \"approval\"]\nlogins = [\"root@h\"]\n",
        home(),
    )
    .unwrap();
    let k = &seat.keys[0];
    assert!(k.purposes.login && k.purposes.approval);
    assert_eq!(k.logins.len(), 1);
}

#[test]
fn target_trusted_must_be_sk_keys() {
    let ok = format!("trusted = [\"{SK_KEY} comment\"]\nseats = [\"a\"]\n");
    assert_eq!(load_target(&ok).unwrap().trusted.len(), 1);
    for bad in [
        "not a key",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtNPkpnX40wflf5b41EYc95HbvaoHR2HJj6mfhBOTaA",
    ] {
        let e = load_target(&format!("trusted = [\"{bad}\"]\nseats = []\n"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("trusted"), "{e}");
    }
}

#[test]
fn host_defaults_to_alias() {
    let seat = load_seat(
        "[[host]]\nalias = \"a\"\n[[host]]\nalias = \"b\"\nhost = \"dest\"\n",
        home(),
    )
    .unwrap();
    assert_eq!(seat.hosts[0].host, "a");
    assert_eq!(seat.hosts[1].host, "dest");
    let e = seat_err("[[host]]\nalias = \"a\"\nhost = \"x y\"\n");
    assert!(e.contains("host"), "{e}");
}
