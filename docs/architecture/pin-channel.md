---
kind: architecture
status: built
last_verified: 2026-12-05
---

# PIN entry and its limits

A PIN goes from the card's `card-pin` helper to the key service through a private socket.
The requester never carries it. A PIN check does not approve a root action; the target still
requires a signature with user presence.

## Authenticate the channel in both directions

Before summoning a PIN card, the service opens a mode-0600 socket in a mode-0700 runtime
directory. The summon names that socket, not a program supplied by the requester. The UI runs
the installed `card-pin` helper. `FETCH` returns service-authored card JSON. `PIN` followed by
one PIN line supplies input; the service removes the socket before returning `OK`.

The helper checks the peer's UID and the systemd service's `MainPID` through `SO_PEERCRED`.
The service accepts only a same-user peer whose process name is `card-pin` and whose parent
is the desktop shell at `/usr/bin/quickshell`. It pins that shell's PID and start time.
Another shell instance cannot submit to an old card. Process names are settable by processes;
this is a UID and parent check, not executable attestation.

Each channel accepts one PIN. A wrong PIN can open a fresh channel within the same deadline.
Lock, withdrawal, deadline, card closure, or shell restart removes the channel and discards
late input. The helper and service become non-dumpable before handling PIN input.

## Check the PIN before showing the touch state

The service first asks for the remaining retry count. An unknown first count opens no PIN
card. Zero retries produces the blocked message. A known positive count permits entry.

`libfido2` credential-management metadata validates the PIN without touch when supported.
A detected wrong PIN stays in the PIN state. An accepted PIN advances to Touch and signing.
When prechecking is unavailable, including a non-PIN transport or permission error, the
service lets the normal sign validate the PIN. It does not promise that every wrong PIN is
detected before the touch state on every authenticator.

![The service checks retry availability before opening the PIN channel. An accepted PIN or unavailable precheck proceeds to signing; a detected wrong PIN asks again within the same deadline.](../diagrams/sequence-pin.svg)

[Editable PIN sequence](../diagrams/sequence-pin.puml).

| Key response | Result |
| --- | --- |
| Wrong PIN, retries remain | Ask again; warn explicitly when one retry remains |
| Three wrong attempts in a row, `PIN_AUTH_BLOCKED` | Refuse and ask for unplug/replug |
| `PIN_BLOCKED` | Refuse; explain that a reset erases credentials |
| `PIN_NOT_SET` | Refuse; explain that no PIN is set |
| Retry query fails after a known count | Derive the previous count minus one; refuse if no usable count remains |

The service never retries a submitted PIN automatically. Escape and deadline handling match
the [seat key service](seat-key-service.md).

## Preserve the accepted same-user limits

`PinBuf` accepts 4 through 63 bytes, rejects NUL and oversized input, and wipes its fixed
buffer on drop. It attempts to lock its aligned memory page, but a lock failure is allowed.
The implementation therefore does not guarantee that PIN bytes never reach swap.

The QML string cannot be wiped reliably, and another owner process can read the shell-side
stdin pipe. Non-dumpability protects the helper and service, not the desktop shell's end.
The original build record accepted these same-user limits. The channel does not establish
isolation from malicious code already running as the owner. Logs record refusal reasons,
not submitted PIN contents.

## Evidence

- Code: [channel](../../crates/seat-agent-proxy/src/pin.rs),
  [peer checks](../../crates/seat-agent-proxy/src/pin/peer.rs),
  [PIN flow](../../crates/seat-agent-proxy/src/conn/pin_flow.rs),
  [helper](../../crates/card-pin/src/lib.rs), [PIN buffer](../../crates/fido/src/pin.rs).
- Tests: [PIN flow](../../crates/seat-agent-proxy/tests/pin.rs), including
  `an_unknown_pin_try_count_opens_no_pin_card`, `wrong_pin_never_shows_the_touch_state`,
  `check_error_other_than_pin_falls_back_to_sign`, and `a_new_shell_cannot_send_to_the_old_shells_card`;
  [real hardened helper](../../crates/seat-agent-proxy/tests/real_card_pin.rs),
  [helper trust checks](../../crates/card-pin/tests/card_pin.rs),
  and buffer unit tests in `fido/src/pin.rs`, including `pin_wiped_on_drop`.
- Artifacts: PIN sequence above; no PIN entered or key queried during this migration.
- Verified: 2026-12-05 by source and test inspection against master `5231eab`.
