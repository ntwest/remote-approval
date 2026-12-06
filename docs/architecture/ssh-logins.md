---
kind: architecture
status: built
last_verified: 2026-12-05
---

# Local, forwarded, and relayed SSH logins

Forwarded logins must be bound to a verified destination. A local plain login can instead
display the destination reported by its caller. Only a verified local caller's host-bound
login can relay to another seat.

## Constrain forwarded logins with session binds

`classify` verifies `session-bind@openssh.com` signatures and matches host-bound user-authentication
data to the connection's verified binds. The proxy keeps at most eight binds per connection.
The requested key must permit login to that `user@host`. A host key may have several names
in `known_hosts`; any matching allowed name qualifies. Plain `publickey`, SSHSIG, and arbitrary
data on the forwarded socket are refused.

On `local.sock`, a plain login takes its destination from the peer's command line and maps
configured aliases through `[[host]]`. The card labels this text as reported. Host-bound local
logins still use verified binds. Local listings offer only login credentials; local approval
challenges are refused.

## Limit what a verified local caller means

The service checks `SO_PEERCRED`, UID, the `/usr/bin/ssh` executable, stable process start time,
and absence of `LD_` environment variables. It rejects verification for `-I` or command-line
overrides of `SecurityKeyProvider`, `PKCS11Provider`, `ProxyCommand`, `HostName`,
`CanonicalizeHostname`, `Include`, or `Match`.

Each `-F` file must pass the plain-config check; `-F none` is allowed. A plain file must be
absolute, private, regular, at most 64 KiB, and safely owned through its directories.
The allowlist permits comments, Host lines, includes of the normal user and system configs,
and the simple options enumerated in `local.rs`. It does not execute `ssh -G`.

This check has accepted same-user limits. Normal included SSH config can run or load code.
A connecting process can exec SSH while a child retains the socket. The same user can ptrace
SSH. “Verified” describes these process checks, not a complete boundary against the owner UID.
Unverified callers may request allowed touch credentials with a warning card, but cannot use
PIN credentials or relay.

## Relay only eligible host-bound logins

After the local key-purpose and destination checks pass, the service rechecks the caller's
PID/start time and applies live pane choice before global choice. A chosen seat receives
the request even if this seat could sign. If that seat is disconnected, the request fails
without signing locally.

With no choice, a locked seat relays to all connected seats before taking a turn. An unlocked
seat tries its ordinary local path. If the in-turn probe finds no credential, it releases
the turn and relays. Plain logins, unverified callers, and the forwarded front never relay.

![A forwarded login uses verified binds. A local login either signs here, refuses an unverified PIN caller, or relays an eligible host-bound request to a chosen or available remote seat.](../diagrams/sequence-login.svg)

[Editable login sequence](../diagrams/sequence-login.puml).

The relay resolves remote seats through the same checked socket resolver as `approve-pam`.
It replays raw verified binds in order, records duplicate binds once, and sends the original
sign payload unchanged. The remote service applies its own login rules and shows the hops.
The local caller's argv is not sent.

The first `SIGN_RESPONSE` or byte-28 refusal decides. Other replies drop that contender out.
The relay passes the signature to local SSH without running approval `trust::verify`; the
destination SSH server verifies authentication. This differs from the target approval race.

![The local service releases its turn before relay, replays binds and the unchanged sign request to remote seats, then returns the first signature or owner refusal and closes the remaining connections.](../diagrams/sequence-login-relay.svg)

[Editable relay sequence](../diagrams/sequence-login-relay.puml).

The relay deadline is the requested credential's configured card duration plus five seconds,
measured from relay start. Deadline or caller withdrawal shuts every connection. Relays hold
a local pending place, but no local auth turn or card. A relayed login does not refresh the
root-owned seat-choice usage clock. Logs identify the remote seat and outcome.

## Evidence

- Code: [classification](../../crates/classify/src/lib.rs),
  [login decoding](../../crates/classify/src/login.rs),
  [bind verification](../../crates/classify/src/session_bind.rs),
  [local caller](../../crates/seat-agent-proxy/src/local.rs),
  [relay](../../crates/seat-agent-proxy/src/relay.rs),
  [connection routing](../../crates/seat-agent-proxy/src/conn/mod.rs).
- Tests: [local and relay flow](../../crates/seat-agent-proxy/tests/local.rs), including
  `a_plain_publickey_login_is_not_relayed`, `a_choice_relays_even_when_this_seat_could_sign`,
  `an_unplugged_key_relays_after_the_turn_is_released`,
  `two_distinct_binds_arrive_in_order_before_the_sign_request`, and
  `the_first_answer_decides_and_the_slow_seat_is_shut`;
  [seat discovery](../../crates/seat-agent-proxy/tests/relay_seats.rs), including
  `a_caller_whose_process_changed_or_is_gone_cannot_be_placed`.
- Artifacts: login sequence above; no SSH client or live login run during this migration.
- Verified: 2026-12-05 by source and test inspection against master `5231eab`.
