---
kind: architecture
status: built
last_verified: 2026-12-07
---

# Seat key service and device lifetime

`seat-agent-proxy` classifies requests, shows cards, and signs through `libfido2` in the same
process. It holds one sign per device until the authenticator returns, even after cancellation.

## Separate local and forwarded callers

Systemd activates two mode-0600 sockets under `$XDG_RUNTIME_DIR/remote-approval/`:

| Socket | Callers and allowed requests | Default pending cap |
| --- | --- | --- |
| `seat.sock` | Forwarded callers; approvals and verified host-bound logins (relayed when a live `approval-seat` choice is set) | 1 |
| `local.sock` | Local callers; login keys only, never approvals | 8 |

Each front accepts at most 16 connections. A new connection has 30 seconds for its first
message; subsequent idle waits allow 3600 seconds. Listings remain available while a sign waits.
The limits bound pending work, not just visible cards. Relayed local logins consume a local pending place; relayed forwarded requests consume a forwarded pending place, and relayed identity listings allow one in flight (waiting up to 500 ms before refusing) to break choice cycles.

`machine-config` parses `seat.toml`. Each handle has purposes `approval`, `login`, or both.
Login credentials also name allowed `user@host` destinations. Optional `on` links a credential
to a named physical key for display. A PIN credential needs `found_by`, a non-PIN handle
on the same device, because the no-PIN credential probe cannot find the PIN credential itself.
Missing or PIN-requiring `found_by` handles fail loading.

## Classify and check before showing a card

`conn/request.rs` checks request structure, expiry, listed key, purpose, and destination
(relayed forwarded requests check structure and expiry locally and delegate key/purpose
checks to the chosen seat).
`classify` verifies session binds and host-bound logins; [SSH logins](ssh-logins.md) explains
local caller checks and relay routing. Unverified local callers cannot request PIN credentials.

![The connection module calls the turn queue, card builder, PIN channel, device operations, and relay. Relay contacts another checked forwarded agent; key operations alone use libfido2.](../diagrams/component-seat_agent_proxy.svg)

[Editable component picture](../diagrams/component-seat_agent_proxy.puml).

The service checks that the seat is unlocked before taking a turn, after taking it, and while
the card is open. Unknown state counts as locked. The credential probe runs inside the auth
turn. A missing device releases the turn before any card. Eligible local host-bound logins
may then relay to a remote seat.

![Allowed local host-bound logins can relay before a turn, or after a missing-key probe releases it. Local signing requires an unlocked seat, an auth turn, a device, and a card reported SHOWN.](../diagrams/activity-sign-request.svg)

[Editable request flow](../diagrams/activity-sign-request.puml).

## Hold the turn and device through cancellation

`queue` runs `auth-turn register --kind ssh --pid <pid> --label <text>`, then one
`wait <seq> --timeout <secs>`, and finally `release <seq>`. It does not repeat short waits.
Withdrawal kills the waiting command. The queue tool is supplied by `omarchy-auth-prompts`.

The card must report `SHOWN` before a sign reaches the key. `APPROVE` from the card never
substitutes for a key signature. `finish` emits `SIGN_RESPONSE` only when a stopped card wait
has an actual successful signature. Escape emits byte 28 except in the last 1.5 seconds;
lock, expiry, withdrawal, and late Escape emit byte 5.

`keyops` keeps one active operation per device. It avoids probing a device already held by
its sign. Device-node inode epochs invalidate cached probe results after unplug and replug.
Cancellation calls the authenticator's cancel operation but retains device ownership until
the signing call returns. A late signature is discarded.

After a 400 ms cancellation grace, a still-held device raises a “Security key still waiting”
notice. That notice closes when the key lets go. If a requester disappears after its card
was summoned, the service can instead report “Login gave up before the touch”.

## Reload and harden the process

`SIGHUP` reloads credentials, host aliases, and card waits. A failed reload keeps the previous
configuration. Touch wait defaults to 20 seconds and accepts 1 through 29 seconds. PIN wait
defaults to 45 seconds and must be positive. These are card waits, separate from the target's
25-second approval budget.

The user service unsets `SSH_ASKPASS` and `SSH_ASKPASS_REQUIRE`, restarts on failure, and sets
`NoNewPrivileges`, `LockPersonality`, and a zero core limit. The service and `card-pin` also
disable dumpability. `fido` is the workspace's unsafe FFI boundary; the proxy calls it through
`Authenticator`. Tests substitute a fake authenticator.

## Evidence

- Code: [service](../../crates/seat-agent-proxy/src/lib.rs),
  [connection flow](../../crates/seat-agent-proxy/src/conn/mod.rs),
  [key loading](../../crates/seat-agent-proxy/src/keys.rs),
  [device lifetime](../../crates/seat-agent-proxy/src/keyops.rs),
  [turn queue](../../crates/seat-agent-proxy/src/queue.rs),
  [FFI](../../crates/fido/src/lib.rs), [service unit](../../crates/remote-approval-install/assets/remote-approval-proxy.service).
- Tests: [proxy](../../crates/seat-agent-proxy/tests/proxy.rs), including
  `a_card_never_reported_on_screen_never_asks_the_key`;
  [device operations](../../crates/seat-agent-proxy/tests/keyops.rs), including
  `one_sign_per_device`, `a_key_that_ignores_cancel_is_held`, and `a_failed_reload_keeps_the_old_keys`;
  [queue](../../crates/seat-agent-proxy/tests/queue.rs), [hardening](../../crates/seat-agent-proxy/tests/harden.rs).
- Artifacts: component and activity SVGs above; no authenticator opened during this migration.
- Verified: 2026-12-05 by source and test inspection against master `5231eab`.
