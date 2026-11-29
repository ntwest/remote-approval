use std::path::{Path, PathBuf};

use machine_config::{ConfigError, SecurityKey, UserHost, load_seat, load_target};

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
fn security_key_table_is_parsed() {
    let seat = load_seat(
        "[[security_key]]\nname = \"ntw-nano_a2\"\nmaker = \"Yubico\"\n\
         model = \"YubiKey 5 Nano (USB-A)\"\nserial = 12345678\n\
         [[security_key]]\nname = \"bare\"\n\
         [[key]]\nfile = \"/k\"\non = \"ntw-nano_a2\"\npurposes = [\"approval\"]\n\
         [[key]]\nfile = \"/k2\"\npurposes = [\"approval\"]\n",
        home(),
    )
    .unwrap();
    assert_eq!(seat.security_keys.len(), 2);
    let want = SecurityKey {
        name: "ntw-nano_a2".to_owned(),
        maker: Some("Yubico".to_owned()),
        model: Some("YubiKey 5 Nano (USB-A)".to_owned()),
        serial: Some(12_345_678),
    };
    assert_eq!(seat.security_keys[0], want);
    assert_eq!(seat.security_keys[1].maker, None);
    assert_eq!(seat.keys[0].security_key.as_ref(), Some(&want));
    assert_eq!(seat.keys[1].security_key, None);
}

#[test]
fn bad_security_key_text_is_refused() {
    let long = "a".repeat(33);
    for bad in [
        "",
        "has space",
        "caf\u{e9}",
        "semi;colon",
        "dot.name",
        long.as_str(),
    ] {
        let e = seat_err(&format!("[[security_key]]\nname = {bad:?}\n"));
        assert!(
            e.contains("security_key") && e.contains("name"),
            "{bad:?}: {e}"
        );
    }
    let text = "x".repeat(65);
    for field in ["maker", "model"] {
        for bad in [
            text.as_str(),
            "tab\there",
            "new\nline",
            "",
            "bidi\u{202e}override",
            "isolate\u{2066}x",
            "zero\u{200b}width",
            "mark\u{200f}",
            "bom\u{feff}",
        ] {
            // A TOML basic string, every character past plain ASCII written as \uXXXX.
            let value: String = bad
                .chars()
                .map(|c| {
                    if c.is_ascii_graphic() || c == ' ' {
                        c.to_string()
                    } else {
                        format!("\\u{:04X}", u32::from(c))
                    }
                })
                .collect();
            let value = format!("\"{value}\"");
            let e = seat_err(&format!(
                "[[security_key]]\nname = \"n\"\n{field} = {value}\n"
            ));
            assert!(
                e.contains("\"n\"") && e.contains(field),
                "{field} {bad:?}: {e}"
            );
        }
    }
    let ok = "a".repeat(32);
    let text = format!(
        "[[security_key]]\nname = {ok:?}\nmaker = {:?}\n",
        "m".repeat(64)
    );
    assert!(load_seat(&text, home()).is_ok());
}

#[test]
fn on_naming_no_security_key_is_refused() {
    let e = seat_err(
        "[[security_key]]\nname = \"a\"\n\
         [[key]]\nfile = \"/k\"\non = \"b\"\npurposes = [\"approval\"]\n",
    );
    assert!(
        e.contains("/k") && e.contains("\"b\"") && e.contains("security_key"),
        "{e}"
    );
    let e = seat_err("[[key]]\nfile = \"/k\"\non = \"b\"\npurposes = [\"approval\"]\n");
    assert!(e.contains("/k") && e.contains("\"b\""), "{e}");
}

#[test]
fn duplicate_security_key_name_is_refused() {
    let e = seat_err("[[security_key]]\nname = \"a\"\n[[security_key]]\nname = \"a\"\n");
    assert!(e.contains("security_key") && e.contains("\"a\""), "{e}");
}

#[test]
fn the_old_per_key_name_is_gone() {
    let e = seat_err("[[key]]\nfile = \"/k\"\nname = \"x\"\npurposes = [\"approval\"]\n");
    assert!(e.contains("name"), "{e}");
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

#[test]
fn seat_card_waits_default_and_validate() {
    let defaults = load_seat("", home()).unwrap().card_waits;
    assert_eq!((defaults.touch_secs, defaults.pin_secs), (20, 45));
    let configured = load_seat("[card_wait]\ntouch_secs = 27\npin_secs = 55\n", home()).unwrap();
    assert_eq!(
        (
            configured.card_waits.touch_secs,
            configured.card_waits.pin_secs
        ),
        (27, 55)
    );
    for settings in ["touch_secs = 0", "touch_secs = 30", "pin_secs = 0"] {
        assert!(load_seat(&format!("[card_wait]\n{settings}\n"), home()).is_err());
    }
}
