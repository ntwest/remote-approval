---
kind: process
status: active
last_verified: 2026-12-05
---

# Decisions and documentation retirements

This log preserves design rationale and source dispositions. The architecture describes the
implementation; historical decisions here do not certify live deployment.

### 2026-11-22 — Use the existing SSH agent path for remote approval

- **Context:** The old broker accumulated protocol and rollout work. Stock PAM agent modules
  could not show the actual polkit action on a seat card.
- **Decision:** Use one challenge format and helpers over existing OpenSSH agent forwarding.
  Keep sudo outside scope and put each rule in one library.
- **Rationale:** The target can bind the approval to polkit's recorded action while the seat
  explains what it signs. No new network service or per-host release script is needed.
- **Evidence:** [target orchestration](../../crates/approve-pam/src/lib.rs),
  [codec](../../crates/approval-msg/src/lib.rs), [trust tests](../../crates/trust/tests/verify.rs),
  and the original design in Git at `5231eab`.
- **Remaining work:** Phone transport, Herdr attachment discovery, and later hardening stay in
  the [intent map](intent-map.md).

### 2026-11-23 — Bind freshness to issued bytes, not a nonce ledger

- **Context:** A persistent nonce ledger duplicated the exact-issued-challenge signature check.
- **Decision:** Keep a fresh 32-byte nonce inside each issued challenge and verify those exact
  bytes. Do not store a consumption ledger or require authenticator counter progression.
- **Rationale:** A signature for another run cannot validate the current challenge. Verification
  itself remains repeatable on one issued value; it is not a consume operation.
- **Evidence:** [trust](../../crates/trust/src/lib.rs), `rejects_signature_over_other_bytes` in
  [verification tests](../../crates/trust/tests/verify.rs).
- **Remaining work:** None for this decision.

### 2026-11-23 — Distinguish Escape from an unavailable seat

- **Context:** Falling through after Escape would ask the target's local key despite the refusal.
- **Decision:** Byte 28 records owner refusal; a following PAM line stops the stack. Lock,
  deadline, and withdrawal return byte 5. The current implementation treats Escape in the
  final 1.5 seconds as expiry.
- **Rationale:** An owner refusal and inability to answer have different fallback behavior.
- **Evidence:** [refusal handling](../../crates/approve-pam/src/refusal.rs),
  [card result handling](../../crates/seat-agent-proxy/src/conn/card_wait.rs),
  [refusal tests](../../crates/approve-pam/tests/refusal.rs).
- **Remaining work:** None for this decision.

### 2026-11-24 — Replace the dedicated signer with a key service

- **Context:** A forged askpass invocation could return a security-key PIN to its caller.
  A dedicated agent also could not own the full PIN, probe, cancel, and held-device lifetime.
- **Decision:** Sign in-process through `fido`; give local SSH and forwarded requests separate
  sockets. Use a checked `card-pin` channel and no PIN cache. The old dedicated-agent design
  is superseded; commit `7abb6b8` remains the historical rollback target in the operator guide.
- **Rationale:** The service controls device lifetime and keeps PIN input out of the requester.
  Local login capacity stays separate from the forwarded-request cap.
- **Evidence:** [seat service](../architecture/seat-key-service.md),
  [PIN channel](../architecture/pin-channel.md),
  [device tests](../../crates/seat-agent-proxy/tests/keyops.rs).
- **Remaining work:** Accepted same-user shell/pipe and caller-verification limits remain in
  architecture. They are not a claim of isolation from malicious owner processes.

### 2026-12-02 — Relay eligible local logins without changing the agent request

- **Context:** The plugged key may be at another connected seat, or the owner may explicitly
  choose that seat.
- **Decision:** Relay only a verified local caller's allowed host-bound login. Replay verified
  binds and the unchanged sign payload; keep a pending place but release the local auth turn.
- **Rationale:** The remote seat can apply its existing checks and show its own card. A chosen
  disconnected seat fails rather than silently signing locally.
- **Evidence:** [relay](../../crates/seat-agent-proxy/src/relay.rs),
  [local/relay tests](../../crates/seat-agent-proxy/tests/local.rs), implementation commits
  `859d477`, `1ca869e`, and `ed919e7`.
- **Remaining work:** A reported caller-text extension is deferred in the [intent map](intent-map.md).

### 2026-12-05 — Promote implemented sources and retain compatibility redirects

- **Context:** The monolithic architecture page and eleven design/plan sources mixed built
  behavior, superseded approaches, live transcripts, and future intent.
- **Decision:** Promote checked behavior to eight topic/index pages. Keep the operator guide,
  diagram index, open-work list, and packaged installer skills in their existing roles.
  Retire the eleven source bodies and retain short redirects at their paths.
- **Rationale:** AGENTS.md and sibling repositories refer to those paths. Redirects preserve
  those readers while the full originals remain in Git at `5231eab`. No archive copy is needed:
  durable rationale is captured here and unfinished intent in the intent map.
- **Evidence:** [architecture index](../architecture/README.md), its per-page Evidence blocks,
  and source/test analysis against master `5231eab` on 2026-12-05.
- **Remaining work:** Existing owner work stays in [open-items.md](../open-items.md).

## Retirement tombstones

All entries below have date **2026-12-05**, outcome **implemented, then retired**, and profile
`spec` or `plan` as named. The old paths retain metadata and redirects. Each replacement page's
Evidence block identifies source and tests. Full source bodies are recoverable at `5231eab`.
The retirement commit is the commit that adds this section, discoverable with
`git log --diff-filter=A -- docs/context/decisions.md`.

| Old path | Profile | Superseded by and rationale kept | Remaining work |
| --- | --- | --- | --- |
| [2026-11-22-remote-approval-design.md](../specs/2026-11-22-remote-approval-design.md) | spec | [Overview](../architecture/README.md), [target](../architecture/target-approval.md), [trust](../architecture/challenge-and-trust.md), and decisions above | [Deferred/blocked intent](intent-map.md) |
| [2026-11-24-seat-key-service-design.md](../specs/2026-11-24-seat-key-service-design.md) | spec | [Service](../architecture/seat-key-service.md), [PIN](../architecture/pin-channel.md), [SSH](../architecture/ssh-logins.md), and signer decision above | [Local PIN scope](intent-map.md) |
| [2026-11-22-remote-approval-spike-and-core.md](../plans/2026-11-22-remote-approval-spike-and-core.md) | plan | [Challenge and trust](../architecture/challenge-and-trust.md); nonce-ledger decision above | None; live transcript is historical |
| [2026-11-23-remote-approval-slice3.md](../plans/2026-11-23-remote-approval-slice3.md) | plan | [Target approval](../architecture/target-approval.md), [selection](../architecture/seat-selection.md) | None for built slice |
| [2026-11-23-remote-approval-slice4.md](../plans/2026-11-23-remote-approval-slice4.md) | plan | [Service](../architecture/seat-key-service.md), [integration](../architecture/installation-and-integration.md) | External UI history is not re-proved |
| [2026-11-23-remote-approval-slices-5-6.md](../plans/2026-11-23-remote-approval-slices-5-6.md) | plan | [Seat selection](../architecture/seat-selection.md) | Herdr client source remains blocked |
| [2026-11-23-remote-approval-slice-9.md](../plans/2026-11-23-remote-approval-slice-9.md) | plan | [Seat selection](../architecture/seat-selection.md); 750 ms total lock budget supersedes interim per-instance budget | No new live acceptance claimed |
| [2026-11-23-remote-approval-modularize.md](../plans/2026-11-23-remote-approval-modularize.md) | plan | [Overview](../architecture/README.md), [integration](../architecture/installation-and-integration.md); current ownership supersedes old signer split | Optional narrower dependency interface in intent map |
| [2026-11-24-remote-approval-slices-7-10.md](../plans/2026-11-24-remote-approval-slices-7-10.md) | plan | [Target race](../architecture/target-approval.md), [SSH logins](../architecture/ssh-logins.md) | No new multi-hop live acceptance claimed |
| [2026-11-24-seat-key-service.md](../plans/2026-11-24-seat-key-service.md) | plan | [Service](../architecture/seat-key-service.md), [PIN](../architecture/pin-channel.md), [installation](../architecture/installation-and-integration.md) | Existing live-coverage questions stay open |
| [2026-12-02-relay-logins-to-a-remote-seat.md](../plans/2026-12-02-relay-logins-to-a-remote-seat.md) | plan | [SSH relay](../architecture/ssh-logins.md) | Reported caller-text extension deferred |

The old [architecture.md](../architecture.md) is a built compatibility index, not an additional
retired design. Its obsolete PR checklist is replaced by topic evidence and the open-work list.
