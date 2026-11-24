//! `pam_exec` entry point. Exit 0 only when [`approve_pam::run`] approves; 1 otherwise.
//! Writes nothing to stdout or stderr.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use approve_pam::{Config, DEADLINE, Host, Verdict, journal, run};
use nix::unistd::User;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use socket_resolver::{Logind, SeatFile};

fn main() -> ExitCode {
    // The PAM line after ours: exit 0 (which stops the stack) only when this helper's request was
    // just refused by the seat.
    if std::env::args().nth(1).as_deref() == Some(layout::WAS_REFUSED_FLAG) {
        let me = std::os::unix::process::parent_id();
        return if approve_pam::refusal::take(
            std::path::Path::new(approve_pam::refusal::DIR),
            me,
            std::time::SystemTime::now(),
        ) {
            journal::send("refused: not asking this host's own key");
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    // A panic message on stderr would reach PAM, which the frozen local card takes as the key
    // cue. Log it and fail instead.
    std::panic::set_hook(Box::new(|info| {
        journal::send(&format!("step aside: internal error: {info}"));
        std::process::exit(1);
    }));
    // Whatever happens inside, the process ends by the deadline.
    std::thread::spawn(|| {
        std::thread::sleep(DEADLINE + Duration::from_secs(1));
        journal::send("step aside: overall deadline");
        std::process::exit(1);
    });
    let Some(user) = std::env::var("PAM_USER")
        .ok()
        .and_then(|u| User::from_name(&u).ok().flatten())
    else {
        journal::send("step aside: no PAM user");
        return ExitCode::FAILURE;
    };
    let uid = user.uid.as_raw();
    let cfg = Config {
        spool: PathBuf::from(layout::SPOOL_DIR),
        trusted: PathBuf::from(layout::TRUSTED_FILE),
        host_key: PathBuf::from("/etc/ssh/ssh_host_ed25519_key.pub"),
        home: user.dir.clone(),
        runtime_dir: layout::runtime_dir(uid),
        choices: layout::choices_dir(&layout::runtime_dir(uid)),
        used: PathBuf::from(layout::USED_DIR),
        proc_root: PathBuf::from("/proc"),
        deadline: DEADLINE,
    };
    let seats = SeatFile::read(std::path::Path::new(layout::SEATS_FILE));
    let host_lock = || host_lock::hyprland(&cfg.runtime_dir, uid);
    let host = Host {
        sessions: &Logind,
        addrs: &seats,
        lock: &host_lock,
    };
    let verdict = run(
        &cfg,
        &user.name,
        uid,
        &host,
        &mut watch_requester,
        &mut journal::send,
    );
    match verdict {
        Verdict::Approved => ExitCode::SUCCESS,
        Verdict::Refused => {
            approve_pam::refusal::record(
                std::path::Path::new(approve_pam::refusal::DIR),
                std::os::unix::process::parent_id(),
            );
            ExitCode::FAILURE
        }
        Verdict::StepAside => ExitCode::FAILURE,
    }
}

/// Exits 1 as soon as the requester exits: `pam_exec` gives no other sign the agent gave up.
fn watch_requester(pid: u32) {
    let Some(fd) = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .and_then(|p| pidfd_open(p, PidfdFlags::empty()).ok())
    else {
        return;
    };
    std::thread::spawn(move || {
        use rustix::event::{PollFd, PollFlags, poll};
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        if poll(&mut fds, None).is_ok() {
            journal::send("step aside: requester exited");
            std::process::exit(1);
        }
    });
}
