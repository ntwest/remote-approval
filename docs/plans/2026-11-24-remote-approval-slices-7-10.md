# Remote approval: the race (slice 7) and onward logins (slice 10) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `approve-pam` sends one challenge to every qualifying seat at once and takes the first
good signature. An `ssh` from B onward to another host can log in with the seat's key, and each
login gets its own card and touch.

**Architecture:**
- **The race.** `seat-locator` returns a list of seats. A new `race` crate runs `seat::ask`
  against each seat in its own thread and accepts the first signature that the caller's check
  passes. It then shuts the other connections.
- **Closing the losers' cards.** The proxy now watches its connection while a request waits for
  its turn or shows a card, so a shut connection closes that card.
- **One path for every request.** Every request goes through the race. One seat is a race of
  one, so live tests with one seat exercise the race.
- **Logins.** `classify` parses SSH user-authentication data and matches it to the connection's
  session-bind records the way OpenSSH's own agent does for destination-constrained keys. The
  proxy keeps every bind on a connection. It shows a login card through the same queue, card,
  key and finish path as an approval.

**Tech Stack:** Rust 2024 workspace `/mnt/work/projects/remote-approval` (`just check-all`).

**Spec:** [`docs/specs/2026-11-22-remote-approval-design.md`](../specs/2026-11-22-remote-approval-design.md)
("Choosing the seat" step 5 and the race; "Classifying signing requests"; "Limits and deadlines";
"Logging").

**Plan review (2026-11-24):** two reviewers checked this plan. One checked it against the spec and
the code. The other checked it against openssh-portable master: `ssh-agent.c`
`process_ext_session_bind`, `identity_permitted` and `parse_userauth_request`; `clientloop.c`
`client_request_agent`; `sshconnect2.c`; and `nchan.c`. Their findings are folded in below.

## Global Constraints

- Race (spec): "The same challenge goes to every seat at once. The first signature that `trust`
  accepts wins, and the other seats are told to close their cards. A seat that cannot answer drops
  out and the others keep going. Escape at a seat ends the race and the request. A plain refusal
  counts as dropping out." Each seat's outcome is logged (spec "Logging").
- `race` depends on `seat` only. `seat` re-exports `trust::TrustedCredential`, and the caller
  passes the acceptance check.
- Login (spec): "the bytes parse exactly as SSH user-authentication data, and the connection has a
  session-bind record whose signature the proxy verified itself, whose session id equals the one
  in the data. The card says 'Log in to <destination> as <user>, asked from <first hop>', naming
  the destination's host key from the seat's `known_hosts` or showing it as unverified."
- How OpenSSH delivers binds:
  - Each forwarded agent channel is a new connection to the proxy.
  - The seat's ssh first sends `[B, sid_AB, forwarding=1]`. Each ssh that forwards further adds
    its own `forwarding=1` bind.
  - The ssh that logs in adds `[dest, sid, forwarding=0]` last.
  - `git` signing and `ssh-add -l` on B bring only `[B, 1]`.
- Unchanged:
  - the approval wire format, the PAM lines and the card protocol
  - `approve-pam`'s 25 s deadline and the proxy's `Limits`
  - Escape answers `REFUSED_BY_OWNER` (28)
  - `approve-pam` stays silent on stdout and stderr
- No zbus edge into a light crate (`race`, `classify`, `seat`). Check with `cargo tree`.
- Every task's commit leaves `cargo check --workspace --all-targets` green.
- Never run `ssh`, `ykman`, `fido2-*` or `ssh-keygen -K` while a `pkexec` may be waiting.
- Live checks follow the security-keys rules:
  - keep a root shell open
  - leave `sudo` untouched
  - check `/etc/pam.d/polkit-1`'s checksum after the install
  - after an Escape or a withdrawn request, wait at least 35 s, until main's "still waiting"
    notice clears, before the next card or any `ssh`

## Decisions this plan makes

- **The host-bound login method is required.**
  - Rule: a login is accepted only as `publickey-hostbound-v00@openssh.com`, whose host key must
    equal the matched bind's.
  - Why: through the proxy there are always at least two binds, and OpenSSH's agent refuses plain
    `publickey` then.
  - Cost: servers older than OpenSSH 8.9 cannot be logged into this way. All the owner's hosts
    are newer.
- **Only `ssh-ed25519` host keys are verified.**
  - A bind that fails to verify marks the connection, as OpenSSH's `session_bind_attempted` does.
  - Every login on a marked connection is refused, and the log names the bind's failure.
  - Approvals on it still work. Their host row then shows a warning, never "this seat".
  - Cost: no onward logins to or through hosts the seat reaches by ECDSA or RSA host keys. That
    needs more verifiers later.
- **The proxy keeps at most 8 binds per connection.** OpenSSH keeps 16. A repeated identical
  bind succeeds without using a slot.

## Review Focus

1. A losing seat whose touch lands after another seat won. Its signature must never be used, and
   its card must close. Tests: Task 2 `late_signature_after_a_win_is_ignored`, Task 4
   `a_withdrawn_request_closes_its_card`.
2. A withdrawn request still waiting for its turn must not hold the pending slot or flash a card
   later. Test: Task 4 `a_withdrawn_request_in_the_queue_never_shows_a_card`.
3. The bind order a login is accepted with must match OpenSSH:
   - Every bind before the last is a forwarding bind, and the last is not.
   - The login's session id and host key match the last bind.
   - Nothing may bind after an authentication bind.

   Tests: Task 5 `login_rules_match_openssh` cases; Task 6 `a_bind_after_an_authentication_bind_is_refused`.
4. The key named on the card must be the key that signs. Test: Task 6
   `a_login_whose_sign_key_differs_from_its_data_is_refused`.
5. A non-ed25519 hop, whether the destination or B itself, never yields a card that claims a host
   or "this seat". Test: Task 6 `a_failed_bind_refuses_logins_and_says_why`.

---

### Task 1: `seat-locator` returns every qualifying seat

**Files:** `crates/seat-locator/src/lib.rs`, `crates/seat-locator/tests/locate.rs`, and
`crates/approve-pam/src/lib.rs`. The approve-pam change is only a compile fix: use
`located.seats[0]` until Task 3.

**Interfaces:**
- Produces `Located { seats: Vec<String>, source: Source }`. The list is never empty, sorted and
  deduplicated.
- `NoSeat::SeveralSeats` is removed.
- `Source::Desktop`'s doc changes to "every seat connected over SSH".

- [ ] Write test `desktop_request_while_locked_races_every_connected_seat`: sessions from `main`
  and `laptop` with the host locked give `seats == ["laptop", "main"]` and
  `source == Source::Desktop`. It replaces `several_connected_seats_step_aside_and_name_them`.
- [ ] Change the other tests from `seat == "x"` to `seats == ["x"]`.
- [ ] Implement, then run `cargo test -p seat-locator` and `cargo check --workspace --all-targets`.
- [ ] Commit `feat(seat-locator): every connected seat for a desktop request`.

### Task 2: the `race` crate

**Files:**
- Create `crates/race/{Cargo.toml,src/lib.rs,tests/race.rs}`.
- Move `crates/seat/tests/support/fake_agent.rs` to `crates/seat/src/testkit.rs` behind feature
  `testkit = ["trust/testkit"]`, keeping `Mode`, `spawn` and `serve`.
- Add `Mode::SignAfter(Duration, Vec<SoftSkKey>)` to the fake agent.
- Change `seat`'s own tests and `approve-pam/tests/run.rs` to import it from there. This import
  edit is the only change to `run.rs`.
- `seat` adds `pub use trust::TrustedCredential;`.

**Interfaces:**
- Consumes `seat::{ask, Outcome, TrustedCredential}`.
- Produces these types and function:

  ```rust
  pub struct Contender { pub seat: String, pub stream: UnixStream }
  pub enum Finish {
      Won { seat: String, signer: ssh_key::PublicKey, signature: Vec<u8>, others: Vec<(String, &'static str)> },
      Refused { seat: String, others: Vec<(String, &'static str)> },
      NoneAnswered(Vec<(String, &'static str)>),
  }
  pub fn race(
      contenders: Vec<Contender>,
      trusted: &[TrustedCredential],
      challenge: &[u8],
      deadline: Instant,
      accept: &(dyn Fn(&ssh_key::PublicKey, &[u8]) -> bool + Sync),
  ) -> Finish
  ```

- How the race runs:
  - It uses one scoped thread per contender, with `try_clone` streams.
  - The first `Signed` that `accept` passes wins. A `Refused` ends the race.
  - When it ends, every other stream gets `shutdown(Both)`. This wakes the blocked threads, and
    the scope then joins them. Each loser's reason is "withdrawn", or its own outcome if it
    finished first.
  - A signature that `accept` rejects drops that seat with "bad signature".
  - A seat still asking at the deadline gets "deadline".

- [ ] Write the tests:
  - `first_valid_signature_wins_and_others_are_closed`: the slow seat's fake agent reads EOF.
  - `a_bad_signature_drops_out_and_others_continue`
  - `escape_at_one_seat_ends_the_race`
  - `every_seat_cannot_answer_lists_each_reason`
  - `a_silent_seat_does_not_hold_the_winner`: `race` returns in under 1 s.
  - `late_signature_after_a_win_is_ignored`
  - `a_race_of_one_is_seat_ask`
- [ ] Run them and watch them fail.
- [ ] Implement, then run `cargo test -p race -p seat -p approve-pam`.
- [ ] Run `cargo tree -p race` and check that zbus is absent.
- [ ] Commit `feat(race): run one challenge against several seats`.

### Task 3: `approve-pam` races every request

**Files:** `crates/approve-pam/{Cargo.toml,src/lib.rs,tests/run.rs}`.

**Interfaces:**
- Consumes `Located.seats` from Task 1 and `race::{race, Contender, Finish}` from Task 2.
- Logging:
  - Keep the line `seat <names comma-separated> (<source>)`.
  - Resolve each seat with `resolve_from`. Leave out a seat with no session and log `no session
    from seat <name>`. With none left, step aside with `no session from seat <names>`. For one
    seat this keeps today's text.
  - Log `racing <a, b>`.
- Outcomes:
  - `Won`: verify again with `trust::verify`, log `verified by <seat>`, and log one line per
    other seat.
  - `Refused`: becomes `Ended::Refused`, with one line per other seat.
  - `NoneAnswered`: step aside with `no seat answered (<seat>: <reason>, …)`. A single seat keeps
    today's `seat cannot answer: <reason>` text.
- `accept` is `trust::verify(...).is_ok()` over the issued challenge.
- Fixture for two seats:
  - Each seat's socket needs its own owner process under its own fake leader, because
    `resolve_from` checks the socket's peer pid and its parent.
  - The second owner is the test binary re-run as a fake-agent server, selected by an
    environment variable and given its socket path. Its pid gets a fake `/proc` entry under a
    second fake leader.
  - The run.rs `#[test]` harness re-execs with `--exact <helper test name> --nocapture`.

- [ ] Write the tests in `run.rs`:
  - `desktop_request_races_two_seats_and_the_signer_wins`: one seat signs, giving `Approved`.
  - `escape_at_either_seat_refuses`
  - `a_seat_without_a_session_is_left_out`
- [ ] Check that every existing `run.rs` assertion passes unchanged.
- [ ] Implement, then run `cargo test -p approve-pam`.
- [ ] Commit `feat(approve-pam): race every qualifying seat`.

### Task 4: the proxy drops a request whose asker went away

**Files:** `crates/seat-agent-proxy/src/{conn.rs,queue.rs,lib.rs}`,
`crates/seat-agent-proxy/tests/proxy.rs`.

**Interfaces:**
- `fn peer_gone(stream: &UnixStream) -> bool`. It is true when `recv` with
  `MSG_PEEK | MSG_DONTWAIT` returns 0, or an error other than `EAGAIN` or `EINTR`. Its doc says
  a peer that half-closed after sending counts as gone, and that agent clients do not do this.
  The seat's ssh does `shutdown(SHUT_WR)` when B closes the channel (`nchan.c`).
- `SeatQueue::take(&self, label: &str, deadline: Instant, keep_going: &dyn Fn() -> bool)`.
  `AuthTurn` waits in steps of 1 s (`auth-turn wait <seq> --timeout 1`) until the turn comes,
  `keep_going` fails or the deadline passes. Check first that a timed-out `wait` leaves the entry
  registered. The fake queue in tests takes the closure too.
- `sign` takes the stream:
  - It passes `|| !peer_gone(stream)` to `take`.
  - It checks the stream again just before `card_client::open`.
  - Its `shown.wait` predicates stop when the peer is gone.
- A withdrawn request:
  - closes its card if one is open
  - ends a sign still at the key with `end_stuck_sign`
  - logs `refused: request withdrawn` and answers `FAILURE`

- [ ] Write the tests:
  - `a_withdrawn_request_closes_its_card`: drop the client once the card shows. The fake shell
    sees the close within 1 s, and nothing is signed.
  - `a_withdrawn_request_at_the_key_resets_the_signer`
  - `a_withdrawn_request_in_the_queue_never_shows_a_card`: the fake queue holds the turn. Drop
    the client and then release the turn. No card opens, and a new request gets the pending slot.
- [ ] Check that every existing proxy test passes.
- [ ] Commit `feat(seat-agent-proxy): drop a request whose asker went away`.

### Task 5: `classify` recognizes onward logins

**Files:** `crates/classify/src/{lib.rs,login.rs,session_bind.rs,testkit.rs}`,
`crates/classify/tests/classify.rs`, and `crates/seat-agent-proxy/src/conn.rs`. The conn.rs change
is only a `Kind::Login(_) => refuse` arm until Task 6.

**Interfaces:**
- `parse_session_bind` returns `Result<Bound, &'static str>`, with reasons such as "host key is
  not ssh-ed25519", "bad signature" and "malformed". Its tests are updated.
- New types and functions:

  ```rust
  Kind::Login(Box<Login>)
  pub struct Login {
      pub session_id: Vec<u8>,
      pub user: String,
      pub algorithm: String,
      pub key_blob: Vec<u8>,
      pub host_key: ssh_key::PublicKey,
  }
  pub struct Target {
      pub destination: ssh_key::PublicKey,
      pub hops: Vec<ssh_key::PublicKey>, // the forwarding binds, first hop first
  }
  pub fn login_target(login: &Login, binds: &[Bound]) -> Result<Target, &'static str>
  ```

- Testkit:
  - `userauth(session_id, user, algorithm, key_blob, host_key_blob: Option<&[u8]>) -> Vec<u8>`.
    With `None` it builds plain `publickey`.
  - `session_bind_with(k, sid, sign_over, forwarding: bool)`. The existing `session_bind` is
    unchanged.
- The data must parse exactly:
  - string session id (1 to 128 bytes), then byte 50
  - string user (at most 256 bytes)
  - string `ssh-connection`
  - string `publickey-hostbound-v00@openssh.com`, then bool 1
  - string algorithm, string key blob, string host key
  - nothing after
  - The algorithm's key type must match the key blob's.
- Plain `publickey` and every near miss are refused, with reasons "SSH login without a host-bound
  key" and "SSH login data that does not parse".
- `login_target` follows `identity_permitted`:
  - binds are present
  - the last bind is not forwarding, otherwise "login on a forwarding hop"
  - every earlier bind is forwarding, otherwise "binds out of order"
  - the session id equals the last bind's, otherwise "session does not match"
  - `host_key` equals the last bind's key, otherwise "host key does not match the session"

- [ ] Write test `login_rules_match_openssh`, with one case per rule above, plus the forwarding
  bind as the last bind.
- [ ] Write tests `hostbound_logins_parse`, `plain_publickey_is_refused` and
  `login_with_trailing_bytes_or_wrong_service_is_refused`.
- [ ] Check that the existing `SSHSIG` and approval tests pass.
- [ ] Commit `feat(classify): recognize onward SSH logins`.

### Task 6: the proxy shows and signs login cards

**Files:** `crates/seat-agent-proxy/src/{conn.rs,card.rs}`, `crates/seat-agent-proxy/tests/proxy.rs`,
and `crates/classify/src/lib.rs` (module doc).

**Interfaces:**
- Consumes Task 5.
- `handle` keeps `binds: Vec<Bound>` and `bind_failed: Option<&'static str>`.
- Bind handling follows `process_ext_session_bind`:
  - A bind after a non-forwarding bind gets `FAILURE`.
  - The same session id with a different key or flag gets `FAILURE`.
  - An identical repeat gets `SUCCESS` without a slot.
  - A ninth distinct bind gets `FAILURE`.
  - A bind that fails to parse gets `FAILURE`, sets `bind_failed` and is logged with its reason.
- Approval cards use `binds.first()` only when it is a forwarding bind and nothing failed.
  Otherwise the host row is a Warning.
- `sign` works on `enum Request { Approval(Box<Challenge>), Login(Box<Login>, Target) }`, with
  `card::build(&Request, …)` and `card::label(&Request)`.
- A login is refused before any card in these cases:
  - `bind_failed` is set: "login on a connection with an unverified hop: <reason>"
  - `login_target` fails, with its reason
  - the sign request's key blob differs from `Login.key_blob`
- Otherwise a login runs the same path as an approval: lock, pending slot, queue, card, key,
  finish. Its deadline is `Limits.card_secs`.
- The login card:
  - title `Log in to <dest> as <user>`
  - subtitle `asked from <first hop>`
  - command `ssh <user>@<dest>`
  - `<dest>` and each hop are `known_hosts`' name for the key, else the key's fingerprint
- The card's rows:
  - Destination: Trusted when named, else a Warning with "unverified host key <fp>"
  - Destination key
  - User: Reported
  - Key: Reported, the key's fingerprint
  - Hops: Observed, `B → C` from `Target.hops`
  - Via

- [ ] Write the tests:
  - `an_onward_login_shows_a_login_card_and_signs_on_touch`: the title is `Log in to laptop as
    ntw` and the sign reaches the fake signer.
  - `a_login_without_a_bind_is_refused_without_a_card`
  - `escape_on_a_login_card_answers_28`
  - `a_login_to_an_unknown_host_warns`
  - `binds_past_eight_are_refused`
  - `a_bind_after_an_authentication_bind_is_refused`
  - `a_login_whose_sign_key_differs_from_its_data_is_refused`
  - `a_failed_bind_refuses_logins_and_says_why`: covers a non-ed25519 first hop and a
    non-ed25519 destination.
  - `a_login_while_locked_is_refused`
  - `an_approval_waits_out_a_login_holding_the_slot`
  - `a_two_hop_login_lists_both_hops`
- [ ] Commit `feat(seat-agent-proxy): cards for onward logins`.

### Task 7: spec, reinstall and live checks

**Files:**
- The spec:
  - module table: `race` built
  - step 5 and the race text
  - "Classifying signing requests": logins built, with this plan's three decisions
- `classify`'s module doc.
- Findings go to `/mnt/scratch/omarchy-auth-prompts/remote-approval-slice4/findings.md`.

- [ ] Run `just check-all`.
- [ ] Reinstall the seat on main and the target on the Legion. Follow the precautions in Global
  Constraints, and check that `/etc/pam.d/polkit-1`'s checksum matches doctor.
- [ ] Run the live checks from an SSH shell on main. Wait at least 35 s after each Escape or
  withdrawn check.
  1. `APPROVE-race-of-one`: touch to approve.
  2. `PRESS-ESCAPE-do-not-touch`: press Escape. It ends at once.
  3. `DONT-TOUCH-withdrawn` under `timeout 6`: main's card closes when pkexec ends. Record that
     this covers one hop only.
  4. Check that no `pkexec` is pending on either machine. Then read whether main accepts the key
     for logins from the Legion: main's `authorized_keys` and `ssh laptop 'ssh -G main'`.
  5. If it does, run `ssh laptop 'ssh -o BatchMode=yes main true'`. Touch once, and it succeeds.
     After 35 s, run it again and press Escape, and it fails.
- [ ] Record what could not be checked live: a two-seat race needs slice 8 or a second seat
  machine, and a two-hop withdrawal or login needs a host to hop through.
- [ ] Commit `docs(remote-approval): slices 7 and 10 built`.
