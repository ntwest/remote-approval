---
kind: architecture
status: built
last_verified: 2026-12-05
---

# Remote approval architecture

Remote approval lets a trusted security key at a seat approve a root action on a target.
The target sends a challenge through an SSH-forwarded agent socket. The seat shows the request
and signs after a touch. The target checks the signature before approving the action.

These pages describe code on master at `5231eab`. They do not certify installed releases or
current machine state. A machine can run both roles.

![The owner reads the seat card and touches its key. OpenSSH carries the request from the target's polkit stack.](../diagrams/context.svg)

[Editable context picture](../diagrams/context.puml).

## Read by responsibility

| Page | Question it answers |
| --- | --- |
| [Target approval](target-approval.md) | How does a polkit request become an approval, refusal, or fallback? |
| [Challenge and trust](challenge-and-trust.md) | What bytes are signed, and what does the target verify? |
| [Seat selection](seat-selection.md) | Which connected seat receives a request? |
| [Seat key service](seat-key-service.md) | Which requests reach a key, and how are they queued and cancelled? |
| [PIN channel](pin-channel.md) | How does a PIN reach the service without passing through the requester? |
| [SSH logins](ssh-logins.md) | How do local, forwarded, and relayed logins differ? |
| [Installation and integration](installation-and-integration.md) | Who owns configuration, runtime files, and external contracts? |

The [picture index](../diagrams/README.md) lists sources and rendered SVGs.
The [operator guide](../../README.md) covers install, configuration, and rollback.
The [open-work list](../open-items.md) remains the work queue.

## Processes and libraries

`approval-record`, `approve-pam`, `session-agent`, and `approval-seat` serve the target.
`seat-agent-proxy` and `card-pin` serve the seat. `remote-approval-install` manages both roles.
The proxy signs in-process through `libfido2`; no dedicated `ssh-agent` signs behind it.

![The target records and checks the request. The seat proxy owns signing and cards, while card-pin carries PIN input.](../diagrams/container.svg)

[Editable container picture](../diagrams/container.puml).

Libraries own rules: `approval-msg` owns the challenge codec, `trust` owns approval signature
checks, `layout` owns shared paths, and `machine-config` owns configuration parsing.
The [workspace manifest](../../Cargo.toml) lists crates; module documentation supplies their detail.

## Boundaries and retained intent

OpenSSH supplies transport. `auth-cards` supplies the card UI. `omarchy-auth-prompts` supplies
the auth-turn queue and local fallback integration. Remote approval adds no network listener
of its own. Its agent and PIN listeners are Unix sockets.

The [decision log](../context/decisions.md) records the replaced signer design, the two sockets,
and source retirements. The [intent map](../context/intent-map.md) preserves deferred work,
including a phone seat and Herdr-client discovery. Those are not implemented features.

## Evidence

- Code: [workspace](../../Cargo.toml), [target orchestration](../../crates/approve-pam/src/lib.rs),
  [seat service](../../crates/seat-agent-proxy/src/lib.rs), [shared paths](../../crates/layout/src/lib.rs).
- Tests: [target flow](../../crates/approve-pam/tests/run.rs),
  [proxy behavior](../../crates/seat-agent-proxy/tests/proxy.rs),
  [socket activation](../../crates/seat-agent-proxy/tests/activation.rs).
- Artifacts: context and container SVGs above; no installed release inspected.
- Verified: 2026-12-05 by source and test inspection against master `5231eab`.
