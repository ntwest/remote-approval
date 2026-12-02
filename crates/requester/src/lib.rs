//! The polkit rule's request records, and the requester's reported process chain.
//!
//! The rule spawns `approval-record`, which writes one JSON file per request into a spool only
//! root and `polkitd` can write. `approve-pam` finds the one record for its user. Two live
//! records for the same user are ambiguous, and the caller steps aside rather than guess.

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

mod chain;
mod record;

mod process;

pub use chain::reported_chain;
pub use process::{HerdrPane, Lineage, lineage, parent_of};
pub use record::{
    Competitor, MAX_RECORDS, Match, RECORD_WINDOW_SECS, Record, consume, describe_competitors,
    find_for_user_at, prune, start_time, write_record,
};
