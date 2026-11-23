use trust::testkit::SoftSkKey;
use trust::{CredentialKind, ListError, load_trusted};

#[test]
fn loads_sk_entries_skipping_comments_and_blanks() {
    let a = SoftSkKey::generate().public();
    let b = SoftSkKey::generate().public();
    let text = format!(
        "# trusted seat keys\n\nssh-sk {}\n   \n# second key\nssh-sk {}\n",
        a.to_openssh().expect("encodes"),
        b.to_openssh().expect("encodes"),
    );
    let list = load_trusted(&text).expect("loads");
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|c| c.kind == CredentialKind::SshSk));
    assert_eq!(list[0].key.key_data(), a.key_data());
    assert_eq!(list[1].key.key_data(), b.key_data());
}

#[test]
fn reports_line_of_non_sk_key() {
    let sk = SoftSkKey::generate();
    let plain = sk.plain_ed25519_public().to_openssh().expect("encodes");
    let text = format!(
        "# keys\nssh-sk {}\nssh-sk {plain}\n",
        sk.public().to_openssh().expect("encodes")
    );
    assert_eq!(
        load_trusted(&text),
        Err(ListError::WrongKeyType { line: 3 })
    );
}

#[test]
fn reports_line_of_unknown_kind() {
    let text = "# keys\nwebauthn AAAA\n";
    assert_eq!(load_trusted(text), Err(ListError::UnknownKind { line: 2 }));
}
