//! The note one `approve-pam` run leaves for the next PAM line when the seat refused.

use std::time::{Duration, SystemTime};

use approve_pam::refusal;

#[test]
fn a_recorded_refusal_is_taken_once() {
    let tmp = tempfile::tempdir().expect("tmp");
    refusal::record(tmp.path(), 4242);
    assert!(refusal::take(tmp.path(), 4242, SystemTime::now()));
    assert!(!refusal::take(tmp.path(), 4242, SystemTime::now()));
}

#[test]
fn another_helper_sees_no_refusal() {
    let tmp = tempfile::tempdir().expect("tmp");
    refusal::record(tmp.path(), 4242);
    assert!(!refusal::take(tmp.path(), 4243, SystemTime::now()));
}

#[test]
fn an_old_refusal_counts_for_nothing() {
    let tmp = tempfile::tempdir().expect("tmp");
    refusal::record(tmp.path(), 4242);
    let later = SystemTime::now() + Duration::from_secs(120);
    assert!(!refusal::take(tmp.path(), 4242, later));
}

#[test]
fn no_directory_means_no_refusal() {
    let tmp = tempfile::tempdir().expect("tmp");
    let missing = tmp.path().join("missing");
    refusal::record(&missing, 4242);
    assert!(!refusal::take(&missing, 4242, SystemTime::now()));
}
