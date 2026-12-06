---
kind: process
status: active
last_verified: 2026-12-05
---

# Remaining intent and scope

Current implementation is in the [architecture pages](../architecture/README.md).
The [open-work list](../open-items.md) remains the detailed queue, including owner decisions
and live checks. This map preserves intent from the retired designs without presenting it as built.

## Active bets

Maintain the existing approval, PIN, and SSH paths through their library-owned rules.
Keep code checks separate from deployment evidence. The migration changes docs only.
See [target approval](../architecture/target-approval.md) and
[seat service](../architecture/seat-key-service.md).

## Deferred work

- **Phone seat.** The original design considers NFC with an external YubiKey and a separately
  trusted phone or Bitwarden passkey. Synced passkeys weaken the claim that a key stays at one
  physical seat. Collie would notify only. A future WebAuthn credential kind and an untrusted
  courier from the local agent socket would need an explicit network-transport exception.
  None of these is implemented. Source history: `5231eab`, retired
  [remote approval design](../specs/2026-11-22-remote-approval-design.md).
- **Updater, hash pinning, and provenance.** The design defers these until the owner has used a
  working version. They are separate follow-up work, not part of installation today.
  Evidence: [installation](../architecture/installation-and-integration.md).
- **Doctor journal diagnosis.** Doctor checks installed files and configuration; it does not
  explain past authentication failures from journal records. Evidence:
  [doctor code](../../crates/remote-approval-install/src/doctor.rs).
- **Reported caller text on a relayed login.** A future agent extension could carry the original
  argv as reported text. Today the relay sends verified binds and the sign payload only.
  Evidence: [relay code](../../crates/seat-agent-proxy/src/relay.rs) and retired
  [relay plan](../plans/2026-12-02-relay-logins-to-a-remote-seat.md).
- **Local PAM PIN support.** If considered later, the seat design routes it through the key
  service. It is not built here and does not authorize a sudo change. Evidence:
  [PIN architecture](../architecture/pin-channel.md) and retired
  [seat design](../specs/2026-11-24-seat-key-service-design.md).
- **Additional bind host-key algorithms and narrower dependencies.** Bind verification currently
  accepts `ssh-ed25519`; expanding it is future work. The `seat` dependency on `trust` selects
  credentials rather than verifying signatures; a smaller type interface remains optional.
  Evidence: [bind verifier](../../crates/classify/src/session_bind.rs),
  [seat client](../../crates/seat/src/lib.rs).

## Rejected directions

The original design rejects a new remote-root broker, multiple simultaneous challenge versions,
handwritten per-host release scripts, and stock PAM agent authentication that cannot show the
actual action. The implemented service replaces the dedicated signer agent rather than keeping
both signers alive. See the [decision log](decisions.md).

The seat service does not enroll credentials, handle server passwords or key-file passphrases,
cache PINs, implement biometric authentication, or sign SSHSIG/git commits. A card's Enter reply
cannot approve a root action. These are scope boundaries, not a new backlog.
Evidence: [request classification](../../crates/seat-agent-proxy/src/conn/request.rs),
[PIN flow](../../crates/seat-agent-proxy/src/conn/pin_flow.rs),
[signature result](../../crates/seat-agent-proxy/src/conn/card_wait.rs).

## Blocked (waiting on)

**Herdr attached-client discovery** remains blocked on a reliable association between an attached
client machine and the requester's pane. The current locator deliberately does not infer it from
an enclosing SSH session. Explicit pane/global choices work now. Evidence:
[locator](../../crates/seat-locator/src/lib.rs) and
`inside_a_herdr_pane_the_ssh_session_is_not_used` in
[locator tests](../../crates/seat-locator/tests/locate.rs).

## Needs owner decision

The migration itself leaves no unclassified source. Existing owner decisions remain in
[open-items.md](../open-items.md), including the `seat-choice` dependency charter and whether
proxy boundaries should become separate crates. Live-seat coverage, keeper startup, push timing,
old-worktree cleanup, and cross-repository handoff follow-up require their existing evidence
or authorization. No live result was inferred during this migration.

## Legacy-unverified sweep

The initial checker identified nine inferred-live sources: eight November plans and the seat
key service spec. Read-only analyzers classified all nine as `can-retire` from source and named
tests. The declared `approved` remote approval spec and active relay plan also qualify after
normalizing metadata. All eleven retirements are recorded in [decisions](decisions.md).
The operator guide, diagram index, and open-work list stay active. Packaged installer skill
assets are product inputs and stay unchanged outside the documentation index.
