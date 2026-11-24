//! The service holds PINs in memory, so it must not be dumpable. A binary of its own, because
//! hardening changes the whole test process.

use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};

#[test]
fn process_is_not_dumpable() {
    seat_agent_proxy::harden_process().expect("hardens");
    assert_eq!(
        dumpable_behavior().expect("PR_GET_DUMPABLE"),
        DumpableBehavior::NotDumpable
    );
    let core = getrlimit(Resource::Core);
    assert_eq!((core.current, core.maximum), (Some(0), Some(0)));
}
