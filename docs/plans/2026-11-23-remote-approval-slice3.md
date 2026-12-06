# Remote approval slice 3: session-agent and approve-pam Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A `pkexec` started from an SSH session on B, with or without a terminal, is approved by a touch on the seat's key through the forwarded agent, using real crates instead of the spike's shell script.

**Architecture:** `session-agent` registers a polkit agent for each SSH-started session, so `pkexec` never starts its root-run text agent. `approve-pam` runs from `pam_exec` first in `polkit-1`. It reads the polkit rule's record (`requester`), finds the named seat's forwarded socket (`socket-resolver`), asks it to sign one challenge (`seat`), and checks the answer (`trust`). In this slice the seat is a plain `ssh-agent` on main holding the approval key, as in the spike; the seat proxy, its card and the queue turn are slice 4.

**Tech Stack:** Rust workspace at `/mnt/work/projects/remote-approval` (crates `approval-msg` and `trust` exist). `zbus` 5 (blocking API) for D-Bus, `serde_json` for the spool record, `rustix` for pidfd and peer credentials. No async runtime in `approve-pam`.

**Spec:** [`docs/specs/2026-11-22-remote-approval-design.md`](../specs/2026-11-22-remote-approval-design.md), especially "How it works", "Sessions with no polkit agent", "Spike results", "Limits and deadlines" and "Install". Spike evidence: `/mnt/scratch/omarchy-auth-prompts/remote-approval-spike/findings.md`.

**Scope:** Build-order slice 3, plus `session-agent`, which the spike made a prerequisite. Slice 4 (`seat-agent-proxy`, `auth-cards`, the seat's queue turn, `remote-approval-install`) gets its own plan after this one, because how the proxy coexists with the seat's frozen ssh watchdog is still open.

## Global Constraints

- The installed omarchy-auth-prompts system is frozen. Live tasks change only the Legion, only through files they install and remove again, and restore `/etc/pam.d/polkit-1` to sha256 `baad6305622628648b96ed3549cf10a0df2e9d31b87851d8da5545ea27b8deb7`.
- Read `/mnt/work/projects/omarchy-auth-prompts/skills/security-keys/SKILL.md` before any live step. Never run a libfido2 tool (`ssh`, `ssh-keygen -K`, `fido2-*`, `ykman`) while a `pkexec` may be waiting on the same machine.
- Root commands: `pkexec-queued`, never `sudo`. On the Legion `pkexec-queued` refuses ("remote privilege scope could not be verified"); use plain `pkexec` there with an `APPROVE-…` label in the command, and say in chat before each dialog.
- PAM line, verbatim, first in the `auth` section: `auth [success=done default=ignore] pam_exec.so <path>/approve-pam`. No `quiet`.
- `approve-pam` writes nothing to stdout or stderr; every message goes to the journal with identifier `remote-approval`. Exit 0 only after `trust::verify` returns `Ok`. Every other path exits 1.
- `approve-pam` overall deadline: 25 seconds from start. Per-seat connect deadline 2 s, read deadline the remainder.
- Spike lessons for every live step: set `SSH_AUTH_SOCK` on the seat before `ssh`, or forwarding is silently dropped; log in with `ssh -P no-auth-turn -o IdentityFile=~/.ssh/id_ed25519_sk_ntw_touch_0407 -o ControlPath=none`, or the seat's frozen watchdog kills the session when the agent signs.
- Rust gate per crate: `just check <crate>`. Load the `writing-rust` skill before writing Rust. No `unwrap()` in library code.
- Logs cited by docs go to `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice3/` with a `SHA256SUMS`. Remove your own `/tmp` leftovers.

## Review Focus

- **Two requests from the same user at once** (two `pkexec` within the record window) must make `approve-pam` step aside, not show one request's label for the other. Test in Task 3.
- **A named seat with no live session from it** must step aside; it must never send the challenge to another seat's socket. Test in Task 4.
- **A socket in `~/.ssh/agent/` whose listener is not that session's `sshd`**, such as one a user process created, must be ignored. Test in Task 4.
- **A seat that accepts the connection and never answers** must not hold PAM past the 25-second deadline. Test in Task 5.
- **A second SSH channel in the same session** (a ControlMaster mux, `~/.ssh/rc` running again) must not register a second agent. Test in Task 1.

---

### Task 1: `polkit-agent` library and the `session-agent` binary

**Files:**
- Create: `crates/polkit-agent/Cargo.toml`, `src/lib.rs`, `src/helper.rs` (the helper socket protocol), `src/agent.rs` (the D-Bus agent object), `src/lock.rs` (one agent per session)
- Create: `crates/session-agent/Cargo.toml`, `src/main.rs` (glue only)
- Test: `crates/polkit-agent/tests/helper.rs`, `crates/polkit-agent/tests/lock.rs`

**Interfaces:**
- Produces:
  - `pub enum HelperOutcome { Success, Failure }`
  - `pub fn authenticate(socket: &Path, user: &str, cookie: &str, deadline: Instant) -> std::io::Result<HelperOutcome>`. It speaks polkit 128's helper protocol over `/run/polkit/agent-helper.socket`.
  - `pub struct SessionLock` with `pub fn acquire(dir: &Path, session_id: &str) -> std::io::Result<Option<SessionLock>>`. `None` means another agent already holds this session.
  - `pub fn run_agent(session_id: &str, user: &str, uid: u32) -> Result<(), AgentError>`: registers with `org.freedesktop.PolicyKit1.Authority.RegisterAuthenticationAgentWithOptions`, subject `("unix-session", {"session-id": <id>})`, object path `/org/omarchy/RemoteApproval/SessionAgent`, and serves until the logind session ends.
- Rule: this agent answers every prompt with an empty line and never shows anything. It exists so that PAM runs at all; `approve-pam` decides.

- [ ] **Step 1: Pin the helper protocol.** The agent connects to the socket, writes the user name and `\n`, then the cookie and `\n`, then reads lines and answers prompts with a line. `waycrate/zbus_polkit_agent`'s `src/agent_session.rs` implements the same (GPL-3.0: read it, do not copy it into this MIT workspace). Confirm against polkit 128's `src/polkitagent/polkitagentsession.c` and `src/polkitagent/polkitagenthelper-pam.c` (tag `128` on GitHub). Write the exact byte protocol into `helper.rs`'s module docs: what the agent writes after connecting (user name, cookie), each line the helper sends (`PAM_PROMPT_ECHO_OFF`, `PAM_PROMPT_ECHO_ON`, `PAM_ERROR_MSG`, `PAM_TEXT_INFO`, `SUCCESS`, `FAILURE`) and how a prompt is answered. Cite file and line numbers.
- [ ] **Step 2: Write failing tests** in `tests/helper.rs`, each against a fake helper on a temporary Unix socket that records what it received:
  - `sends_user_then_cookie`: the fake receives the documented preamble for user `ntw`, cookie `c-1`.
  - `success_line_returns_success` and `failure_line_returns_failure`.
  - `prompts_get_an_empty_answer`: the fake sends `PAM_PROMPT_ECHO_OFF Password: `, then `FAILURE`; it received an empty line and the result is `Failure`.
  - `info_and_error_lines_are_skipped`: `PAM_TEXT_INFO x`, `PAM_ERROR_MSG y`, then `SUCCESS` gives `Success`.
  - `deadline_returns_timed_out_error`: the fake never answers; `authenticate` returns `Err` with `ErrorKind::TimedOut` within 1 s of a 500 ms deadline.

  And in `tests/lock.rs`:
  - `second_acquire_in_same_session_gets_none`
  - `acquire_after_drop_succeeds`
  - `different_sessions_do_not_block`
- [ ] **Step 3: Run** `just check polkit-agent`. Expected: compile errors for the missing items.
- [ ] **Step 4: Implement** `helper.rs` and `lock.rs`. The lock is an `flock` on `<dir>/session-<id>.lock`, created mode 0600; `session_id` must match `^[A-Za-z0-9]+$` or `acquire` returns `InvalidInput`.
- [ ] **Step 5: Run** `just check polkit-agent`. Expected: 9 tests pass.
- [ ] **Step 6: Implement** `agent.rs` with `zbus::blocking`: the `org.freedesktop.PolicyKit1.AuthenticationAgent` interface's `BeginAuthentication(action_id, message, icon_name, details, cookie, identities)` and `CancelAuthentication(cookie)`. Begin refuses with `org.freedesktop.PolicyKit1.Error.Failed` unless `identities` contains `("unix-user", {"uid": <our uid>})`; otherwise it calls `authenticate` with a 30 s deadline and returns an error on anything but `Success`. Cancel closes that cookie's helper connection. `run_agent` exits when logind's session object for `session_id` reports `State` `closing` or disappears. Each begin, outcome and cancel is one journal line with identifier `remote-approval-session-agent`.
- [ ] **Step 7: Write `session-agent/src/main.rs`.** Read `XDG_SESSION_ID`, `USER` and the real uid. Exit 0 quietly when `XDG_SESSION_ID` is unset or `SessionLock::acquire` under `$XDG_RUNTIME_DIR/remote-approval/` returns `None`. Otherwise detach (`setsid`, stdio to `/dev/null`) and call `run_agent`.
- [ ] **Step 8: Run** `just check polkit-agent && just check session-agent`. Expected: all pass.
- [ ] **Step 9: Commit** `git add -A && git commit -m "feat(session-agent): polkit agent for SSH-started sessions"`

### Task 2: Prove `session-agent` gets an approval past polkitd (live, Legion)

This is the gate for the rest of the plan. If it fails, stop and bring the evidence to the owner.

**Files (scratch only):** `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice3/` with `findings.md`, the spike's `approve-spike`, `record-spike`, rule, `allowed_signers`, `key.pub`, and new `install-APPROVE-slice3-1` and `remove-APPROVE-slice3-2`.

- [ ] **Step 1: Prepare.** Copy the spike files from `/mnt/scratch/omarchy-auth-prompts/remote-approval-spike/` and adapt its install and remove scripts: the install also copies `target/release/session-agent` to `/usr/local/lib/remote-approval-slice3/session-agent`, mode 0755. Build with `cargo build --release -p session-agent`. Put `~/.ssh/rc` on the Legion: it runs `/usr/local/lib/remote-approval-slice3/session-agent`. First check `ls ~/.ssh/rc` on the Legion; if one exists, stop and ask.
- [ ] **Step 2: Install.** Copy the folder to `laptop:~/remote-approval-slice3/` over the open ControlMaster. Say in chat a dialog labelled `install-APPROVE-slice3-1` is coming on the Legion's screen, then run it with plain `pkexec` from a transient user unit, as the spike did. Expected: the PAM line is first and the installer prints the original sha256 `baad6305…`.
- [ ] **Step 3: Start main's seat agent** as in the spike: `ssh-agent -a $XDG_RUNTIME_DIR/slice3-agent.sock`, `ssh-add ~/.ssh/id_ed25519_sk_ntw_approval_touch_0407`, `export SSH_AUTH_SOCK` to it.
- [ ] **Step 3b: Control check.** Before the session-agent run, confirm the upstream workaround on the same setup: `ssh -tt … laptop 'pkttyagent --process $$ --fallback & sleep 1; pkexec /usr/bin/true APPROVE-slice3-pkttyagent; echo pkexec_rc=$?; kill %1'`. Expected: `pkexec_rc=0` and a helper unit ending in `-1000`. This separates a session-agent bug from a polkit one.
- [ ] **Step 4: Run with a terminal.** `ssh -tt -P no-auth-turn -o IdentityFile=~/.ssh/id_ed25519_sk_ntw_touch_0407 -o ForwardAgent=$SSH_AUTH_SOCK -o ControlPath=none laptop 'pkexec /usr/bin/true APPROVE-slice3-tty; echo pkexec_rc=$?'`. Tell the owner: two touches on main's key.
  Expected: `pkexec_rc=0`; the journal shows `remote-approval-session-agent` begin and `Success`, the helper unit name ends in `-1000`, and `approve-spike` logs `verify ok`.
- [ ] **Step 5: Run without a terminal.** The same with no `-tt` and label `APPROVE-slice3-notty`. Expected: `pkexec_rc=0`.
- [ ] **Step 5b: Run from outside any session.** From the Legion's user manager: `ssh laptop 'systemd-run --user --wait --collect --pipe pkexec /usr/bin/true APPROVE-slice3-nosession'` while a forwarded session is held open. Record which agent answered (desktop card or `session-agent`): polkitd falls back to the user's logind Display session, which on a headless host could be an SSH session.
- [ ] **Step 6: Run a mux channel.** With one session held open (`sleep 60` in the background), open a second channel through the same connection and check `pgrep -c session-agent` on the Legion counts one agent for that session.
- [ ] **Step 7: Leave it installed** for Task 6, or, if Task 6 will not run today, remove it with `remove-APPROVE-slice3-2` the same way (approved through the spike path with main's key) and check the sha256 is `baad6305…`.
- [ ] **Step 8: Write `findings.md`** with the journal lines for each step, then fold a dated "session-agent proof" paragraph into the spec's "Sessions with no polkit agent" and commit it in omarchy-auth-prompts.

### Task 3: `requester`: the polkit rule's record

**Files:**
- Create: `crates/requester/Cargo.toml`, `src/lib.rs`, `src/record.rs`, `src/chain.rs`
- Create: `crates/approval-record/src/main.rs` (the program the rule spawns; glue only)
- Create: `polkit/90-remote-approval.rules` (repo root, installed later)
- Test: `crates/requester/tests/record.rs`, `crates/requester/tests/chain.rs`

**Interfaces:**
- Produces:
  - `pub struct Record { pub action_id: String, pub subject_pid: u32, pub subject_start: u64, pub uid: u32, pub program: String, pub command_line: String, pub written_unix: u64 }`, serde JSON, one file per request.
  - `pub fn write_record(spool: &Path, r: &Record) -> std::io::Result<PathBuf>`: file name `<uid>-<subject_pid>-<subject_start>.json`, written to a temporary name and renamed.
  - `pub enum Match { One(Record, PathBuf), None, Ambiguous }`
  - `pub fn find_for_user(spool: &Path, uid: u32, now_unix: u64) -> Match`: records for `uid` written within the last 25 s whose `subject_pid` still has `subject_start` as its start time (read from `/proc/<pid>/stat` field 22). `One` only when exactly one qualifies.
  - `pub fn consume(path: &Path) -> std::io::Result<()>`
  - `pub fn reported_chain(pid: u32, proc_root: &Path) -> Vec<String>`: `comm` of the subject and up to 7 ancestors, nearest first, stopping at pid 1.
- The rule calls `polkit.spawn(["/usr/local/lib/remote-approval/approval-record", action.id, String(subject.pid), String(subject.user), action.lookup("program") || "", action.lookup("command_line") || ""])`, catches errors and returns nothing. `approval-record` resolves the user name to a uid and reads the start time itself.

- [ ] **Step 1: Write failing tests** (all against temporary spool and fake `/proc` directories):
  - `write_then_find_returns_one`
  - `two_live_records_for_same_user_are_ambiguous`
  - `record_older_than_25s_is_ignored`
  - `record_whose_pid_was_reused_is_ignored`: fake `/proc/<pid>/stat` with a different start time
  - `other_users_records_are_ignored`
  - `consume_removes_the_file`
  - `chain_lists_comm_nearest_first_and_stops_at_8`
  - `chain_stops_at_missing_parent`
- [ ] **Step 2: Run** `just check requester`. Expected: compile errors.
- [ ] **Step 3: Implement.** `find_for_user` and `reported_chain` take the `/proc` root as a parameter (`find_for_user` gets an internal `_at(spool, proc_root, uid, now)` used by tests; the public one passes `/proc`). Malformed files are skipped.
- [ ] **Step 4: Run** `just check requester`. Expected: 8 tests pass.
- [ ] **Step 5: Write `approval-record`** and the rule file. `approval-record` writes into `/run/remote-approval/requests`, exits 0 on every path, and finishes within 1 s.
- [ ] **Step 6: Commit** `git add -A && git commit -m "feat(requester): polkit rule record and reported chain"`

### Task 4: `socket-resolver`: seat name to a checked forwarded socket

**Files:**
- Create: `crates/socket-resolver/Cargo.toml`, `src/lib.rs`, `src/sessions.rs` (the logind trait and its D-Bus implementation)
- Test: `crates/socket-resolver/tests/resolve.rs`

**Interfaces:**
- Produces:
  - `pub struct SshSession { pub leader_pid: u32, pub remote_host: String, pub uid: u32 }`
  - `pub trait Sessions { fn ssh_sessions(&self, uid: u32) -> Vec<SshSession>; }` with `pub struct Logind` implementing it from `org.freedesktop.login1` (sessions whose `Service` is `sshd`, with `Leader` and `RemoteHost`).
  - `pub trait SeatAddresses { fn addresses(&self, seat: &str) -> Vec<IpAddr>; }` with `pub struct SeatFile` reading `/etc/remote-approval/seats` (`<name> <address>...`). Not DNS: the helper has no network.
  - `pub struct Resolved { pub socket: PathBuf, pub leader_pid: u32, pub pidfd: OwnedFd }`
  - `pub fn resolve(seat: &str, uid: u32, home: &Path, sessions: &dyn Sessions, addrs: &dyn SeatAddresses) -> Option<Resolved>`
- Rules: a session belongs to the seat when its `RemoteHost` is one of the seat's addresses. Its socket is the one in `<home>/.ssh/agent/` named `s.*.sshd.<owner_pid>.*`, where the owner is the leader's `sshd-session` child running as the user (checked on the Legion). Before returning, `resolve` opens a pidfd for the owner, connects to the socket and checks `SO_PEERCRED`: pid equals the owner and uid equals `uid`. With several sessions from the seat, take the newest socket by modification time. Any failed check means `None`.

- [ ] **Step 1: Write failing tests** with fake `Sessions` and `SeatAddresses` and real sockets in a temporary home:
  - `finds_socket_of_session_from_named_seat`: the test binds the socket itself, so the leader pid is the test's own pid.
  - `named_seat_without_session_is_none`: a session from another address exists and is never returned.
  - `socket_with_wrong_listener_pid_is_none`: the listener's pid is not the session's leader.
  - `socket_name_for_other_pid_is_ignored`
  - `non_socket_file_is_ignored`
  - `newest_of_two_sessions_wins`
- [ ] **Step 2: Run** `just check socket-resolver`. Expected: compile errors.
- [ ] **Step 3: Implement** `resolve` and the two real implementations. Use `rustix` for `pidfd_open` and peer credentials.
- [ ] **Step 4: Run** `just check socket-resolver`. Expected: 6 tests pass.
- [ ] **Step 5: Commit** `git add -A && git commit -m "feat(socket-resolver): named seat to checked agent socket"`

### Task 5: `seat`: ask one seat to sign

**Files:**
- Create: `crates/seat/Cargo.toml`, `src/lib.rs`, `src/wire.rs` (the two ssh-agent messages)
- Test: `crates/seat/tests/seat.rs`, with a fake agent in `tests/support/fake_agent.rs` signing through `trust::testkit::SoftSkKey`

**Interfaces:**
- Consumes: `trust::{TrustedCredential}`, `trust::testkit::SoftSkKey` (dev only)
- Produces:
  - `pub enum Outcome { Signed { signer: ssh_key::PublicKey, signature: Vec<u8> }, CannotAnswer(&'static str) }`. Cancelled is added in slice 4.
  - `pub fn ask(socket: &UnixStream, trusted: &[TrustedCredential], challenge: &[u8], deadline: Instant) -> Outcome`
- Rules: send `SSH_AGENTC_REQUEST_IDENTITIES` (11), pick the first returned key whose key data is in `trusted`, send `SSH_AGENTC_SIGN_REQUEST` (13) with flags 0, accept `SSH_AGENT_SIGN_RESPONSE` (14). `SSH_AGENT_FAILURE` (5), no trusted key, a malformed reply, a reply over 64 KiB or the deadline is `CannotAnswer` with a short reason for the log. No `ssh-agent-lib` dependency: the two messages are small enough to own here.

- [ ] **Step 1: Write failing tests:**
  - `signs_with_trusted_key`: the result verifies with `trust::verify` against the issued challenge.
  - `skips_untrusted_identities`: the fake offers an untrusted key first.
  - `no_trusted_identity_cannot_answer`
  - `agent_failure_cannot_answer`
  - `silent_agent_hits_deadline`: the fake accepts and never replies; `ask` returns within 300 ms of a 200 ms deadline.
  - `oversized_reply_cannot_answer`: a length field of 16 MiB.
- [ ] **Step 2: Run** `just check seat`. Expected: compile errors.
- [ ] **Step 3: Implement** with `set_read_timeout` recomputed from `deadline` before each read.
- [ ] **Step 4: Run** `just check seat`. Expected: 6 tests pass.
- [ ] **Step 5: Commit** `git add -A && git commit -m "feat(seat): ask one agent to sign a challenge"`

### Task 6: `approve-pam`, and the live slice-3 check

**Files:**
- Create: `crates/approve-pam/Cargo.toml`, `src/lib.rs` (`run`, the glue as a testable function), `src/journal.rs`, `src/main.rs`
- Test: `crates/approve-pam/tests/run.rs`

**Interfaces:**
- Consumes: `requester::{find_for_user, consume, reported_chain, Match}`, `socket_resolver::{resolve, Sessions, SeatAddresses}`, `seat::{ask, Outcome}`, `trust::{load_trusted, issue, verify, NonceLedger}`, `approval_msg::Challenge`
- Produces: `pub struct Config { pub spool: PathBuf, pub trusted: PathBuf, pub host_key: PathBuf, pub home: PathBuf, pub runtime_dir: PathBuf, pub proc_root: PathBuf, pub deadline: Duration }` and `pub fn run(cfg: &Config, user: &str, uid: u32, sessions: &dyn Sessions, addrs: &dyn SeatAddresses, log: &mut dyn FnMut(&str)) -> bool`.
- Rules, in order, each failure logged and returning `false`:
  1. The seat name is the first line of `<runtime_dir>/remote-approval/seat`. Missing or empty: step aside. Seat choice with expiry is slice 5.
  2. `find_for_user` must give `One`.
  3. `resolve` must give a socket.
  4. Build the challenge: host key fingerprint from `host_key` (`SHA256:` form), user, uid, `request_hash` = sha256 of the record file's bytes, action id, program, `argv` = `[command_line]`, `reported_chain`, 32 bytes from `/dev/urandom` as nonce, `expires_unix` = now + 25.
  5. `ask`, then `verify`. `consume` the record only on success.
- `main.rs` reads `PAM_USER`, maps it to a uid, builds the real `Config` (`/run/remote-approval/requests`, `/etc/remote-approval/trusted`, `/etc/ssh/ssh_host_ed25519_key.pub`, the user's home, `/run/user/<uid>`, `/proc`, 25 s), and also stops when the record's subject pid exits (poll its pidfd). It exits 0 when `run` returns `true`, else 1, and never writes to stdout or stderr. `journal.rs` sends each line to `/dev/log` with identifier `remote-approval`.

- [ ] **Step 1: Write failing tests** in `tests/run.rs`, wiring real temp dirs, the fake agent from Task 5 and fake `Sessions`/`SeatAddresses`:
  - `approves_with_named_seat_and_trusted_touch`
  - `no_seat_file_steps_aside`
  - `ambiguous_records_step_aside`
  - `seat_without_session_steps_aside`
  - `signature_without_presence_is_refused`
  - `record_is_consumed_only_on_success`
  - `silent_seat_returns_false_before_deadline`: deadline 300 ms.
  - `log_lines_name_the_reason`: each step-aside test's log contains its reason (`no seat chosen`, `ambiguous request`, `no session from seat`, `bad signature`).
- [ ] **Step 2: Run** `just check approve-pam`. Expected: compile errors.
- [ ] **Step 3: Implement** `run`, `journal.rs` and `main.rs`.
- [ ] **Step 4: Run** `just check approve-pam`, then `just check-all`. Expected: all pass.
- [ ] **Step 5: Commit** `git add -A && git commit -m "feat(approve-pam): approve pkexec through a named seat"`
- [ ] **Step 6: Live check on the Legion.** Replace the spike pieces from Task 2 through one labelled dialog, `install-APPROVE-slice3-3`: `approve-pam` replaces `approve-spike` on the PAM line, `approval-record` and `90-remote-approval.rules` replace the spike's recorder and rule, `/run/remote-approval/requests` is created owned by `polkitd`, and `/etc/remote-approval/trusted` holds `ssh-sk <main's approval_touch_0407 public key>`. On the Legion, write `main` (or the seat name that resolves to main's Tailscale address) to `/run/user/1000/remote-approval/seat`.
  Run Task 2's Steps 4 and 5 again with labels `APPROVE-slice3-pam-tty` and `APPROVE-slice3-pam-notty`. Expected: both exit 0 and the journal shows `remote-approval` lines for record, seat, socket and `verified`.
  Then delete the seat file and run once more with `APPROVE-slice3-stepaside`. Expected: `no seat chosen` in the journal, and the request falls through to the Legion's own lines; cancel it at the Legion.
- [ ] **Step 7: Remove everything** with `remove-APPROVE-slice3-4`, approved through `approve-pam` itself with main's key. Expected: `/etc/pam.d/polkit-1` sha256 is `baad6305…`, `/usr/local/lib/remote-approval*`, the rule, `/etc/remote-approval` and `~/.ssh/rc` are gone. Kill main's seat agent. Write `SHA256SUMS`.
- [ ] **Step 8:** Add a dated "Slice 3 live check" line to the spec's "Spike results" and commit it in omarchy-auth-prompts.
