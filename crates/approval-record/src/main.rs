//! Spawned by the polkit rule as `polkitd`:
//! `approval-record <action_id> <subject_pid> <subject_user> <program> <command_line>`.
//! Writes one request record and always exits 0, so the rule never waits on or fails with it.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use nix::unistd::User;
use requester::{Record, prune, start_time, write_record};

const SPOOL: &str = "/run/remote-approval/requests";

fn main() {
    let _ = record(std::env::args().skip(1).collect());
}

fn record(args: Vec<String>) -> Option<()> {
    let [action_id, pid, user, program, command_line]: [String; 5] = args.try_into().ok()?;
    let subject_pid: u32 = pid.parse().ok()?;
    let uid = User::from_name(&user).ok()??.uid.as_raw();
    let subject_start = start_time(Path::new("/proc"), subject_pid)?;
    let written_unix = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let r = Record {
        action_id,
        subject_pid,
        subject_start,
        uid,
        program,
        command_line,
        written_unix,
    };
    prune(Path::new(SPOOL), written_unix);
    write_record(Path::new(SPOOL), &r).ok().map(|_| ())
}
