//! The timeouts the request path relies on, in the order it relies on them.

use std::time::Duration;

#[test]
fn timing_budget_holds() {
    let life = approval_msg::CHALLENGE_SECS;
    // A record is matched for as long as a challenge lives, and approve-pam ends by then.
    assert_eq!(requester::RECORD_WINDOW_SECS, life);
    assert_eq!(approve_pam::CHALLENGE_SECS, life);
    assert_eq!(approve_pam::DEADLINE, Duration::from_secs(life));
    // The polkit agent outlasts approve-pam's deadline and its one-second watchdog margin.
    assert!(polkit_agent::AUTH_DEADLINE > approve_pam::DEADLINE + Duration::from_secs(1));
}
