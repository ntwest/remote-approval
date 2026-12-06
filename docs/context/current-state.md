---
kind: process
status: active
last_verified: 2026-12-05
---

# Current repository state

The [architecture topic pages](../architecture/README.md) describe master `5231eab` from code
and tests. Remote approvals, in-process signing, PIN handling, local SSH, and login relay are
built. Old specs and plans are historical redirects; the [decision log](decisions.md) records
where their durable content moved.

## What matters now

Use [open-items.md](../open-items.md) for the work queue and
[intent-map.md](intent-map.md) for deferred or blocked intent. The migration does not establish
which release runs on any machine. The deployment picture is explicitly historical.

## In-flight work and verification

The owner requested this docs migration on `docs/architecture-20261205`, owned by Codex.
It changes no Rust behavior, service, installed config, or sibling repository.
Agent Practice Docs covers documentation only; existing build recipes remain unchanged.

`just check-all` passes with `TMPDIR` on scratch and `RUST_TEST_THREADS=1`.
Initial runs hit exhausted `/tmp` inodes and then thread-allocation limits. These were resource
failures on unchanged code. The normal gate leaves the real auth-turn contract test ignored;
see [integration limits](../architecture/installation-and-integration.md).

## Risks and stale areas

Historical live checks and branch snapshots in the open-work list keep their dates. Recheck
before acting on them. Same-user caller and PIN limits remain documented in
[SSH logins](../architecture/ssh-logins.md) and [PIN entry](../architecture/pin-channel.md).
No fresh hardware or PAM acceptance check belongs to this documentation-only change.
