use polkit_agent::SessionLock;

#[test]
fn second_acquire_in_same_session_gets_none() {
    let d = tempfile::tempdir().expect("tmp");
    let _first = SessionLock::acquire(d.path(), "447")
        .expect("io")
        .expect("lock");
    assert!(SessionLock::acquire(d.path(), "447").expect("io").is_none());
}

#[test]
fn acquire_after_drop_succeeds() {
    let d = tempfile::tempdir().expect("tmp");
    drop(
        SessionLock::acquire(d.path(), "447")
            .expect("io")
            .expect("lock"),
    );
    assert!(SessionLock::acquire(d.path(), "447").expect("io").is_some());
}

#[test]
fn different_sessions_do_not_block() {
    let d = tempfile::tempdir().expect("tmp");
    let _a = SessionLock::acquire(d.path(), "447")
        .expect("io")
        .expect("lock");
    assert!(SessionLock::acquire(d.path(), "52").expect("io").is_some());
}

#[test]
fn session_id_with_path_characters_is_refused() {
    let d = tempfile::tempdir().expect("tmp");
    let err = SessionLock::acquire(d.path(), "../x").expect_err("refused");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}
