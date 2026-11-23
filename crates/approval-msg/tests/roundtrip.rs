use approval_msg::{Challenge, DecodeError, PREFIX, decode, encode};

fn sample() -> Challenge {
    Challenge {
        host_key_fingerprint: "SHA256:abcdef".to_owned(),
        user: "ntw".to_owned(),
        uid: 1000,
        request_hash: [7; 32],
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        program: "/usr/bin/true".to_owned(),
        argv: vec!["/usr/bin/true".to_owned(), "APPROVE-1".to_owned()],
        reported_chain: vec!["bash".to_owned(), "codex".to_owned()],
        nonce: [9; 32],
        expires_unix: 1_800_000_000,
    }
}

fn put_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(
        &u32::try_from(b.len())
            .expect("test field fits u32")
            .to_be_bytes(),
    );
    buf.extend_from_slice(b);
}

/// Hand-built encoding of everything up to and including `program`.
fn head_through_program(user: &[u8], program: &[u8]) -> Vec<u8> {
    let mut buf = PREFIX.to_vec();
    put_bytes(&mut buf, b"SHA256:abcdef");
    put_bytes(&mut buf, user);
    buf.extend_from_slice(&1000u32.to_be_bytes());
    put_bytes(&mut buf, &[7; 32]);
    put_bytes(&mut buf, b"org.freedesktop.policykit.exec");
    put_bytes(&mut buf, program);
    buf
}

#[test]
fn roundtrip_preserves_every_field() {
    let c = sample();
    assert_eq!(decode(&encode(&c).expect("encodes")), Ok(c));
}

#[test]
fn encoding_starts_with_prefix() {
    assert!(encode(&sample()).expect("encodes").starts_with(PREFIX));
    assert_eq!(PREFIX[0], 0xFF);
}

#[test]
fn rejects_trailing_byte() {
    let bytes = [encode(&sample()).expect("encodes"), vec![0]].concat();
    assert_eq!(decode(&bytes), Err(DecodeError::TrailingBytes));
}

#[test]
fn rejects_missing_prefix() {
    assert_eq!(decode(b"SSHSIG..."), Err(DecodeError::MissingPrefix));
}

#[test]
fn rejects_truncation_at_every_length() {
    let bytes = encode(&sample()).expect("encodes");
    for len in 0..bytes.len() {
        let got = decode(&bytes[..len]);
        assert!(
            matches!(
                got,
                Err(DecodeError::Truncated | DecodeError::MissingPrefix)
            ),
            "length {len}: {got:?}"
        );
    }
}

#[test]
fn rejects_oversized_list_without_allocating() {
    let mut buf = head_through_program(b"ntw", b"/usr/bin/true");
    buf.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(decode(&buf), Err(DecodeError::TooLong { field: "argv" }));
}

#[test]
fn rejects_oversized_string() {
    let buf = head_through_program(b"ntw", "x".repeat(4097).as_bytes());
    assert_eq!(decode(&buf), Err(DecodeError::TooLong { field: "program" }));
}

#[test]
fn rejects_invalid_utf8() {
    let buf = head_through_program(&[0xC3, 0x28], b"/usr/bin/true");
    assert_eq!(
        decode(&buf),
        Err(DecodeError::InvalidUtf8 { field: "user" })
    );
}

#[test]
fn encode_rejects_fields_over_decode_limits() {
    let mut c = sample();
    c.argv = vec!["a".to_owned(); approval_msg::MAX_LIST + 1];
    assert_eq!(
        encode(&c),
        Err(approval_msg::EncodeError::TooLong { field: "argv" })
    );
    let mut c = sample();
    c.program = "x".repeat(approval_msg::MAX_STRING + 1);
    assert_eq!(
        encode(&c),
        Err(approval_msg::EncodeError::TooLong { field: "program" })
    );
}
