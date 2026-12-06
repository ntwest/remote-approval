---
kind: process
status: active
last_verified: 2026-12-05
---

# remote-approval

Approve a `pkexec` on machine B by touching the security key plugged into machine A.
The design is `docs/specs/2026-11-22-remote-approval-design.md`; the seat key service design is
`docs/specs/2026-11-24-seat-key-service-design.md`.
Read them before changing anything here. Their implementation plans are in `docs/plans/`.

## Rules

- One crate, one job. Binaries hold no rules: every check lives in a library crate with tests.
- No crate touches a live system in its tests. Signatures in tests come from `trust`'s
  `testkit` software key, never a real security key.
- Never run a libfido2 tool (`ssh`, `ssh-keygen -K`, `fido2-*`, `ykman`) while a `pkexec`
  may be waiting on the same machine.
- Root commands use `pkexec-queued`, never `sudo`.
- No `unwrap()` in library code. Narrowing casts use `try_into()`.

## Gate

Run before every commit:

    just check <crate>     # cargo fmt --check, clippy pedantic -D warnings, cargo test -p <crate>
    just check-all         # full local gate, also available as just ci
    just ci                # Rust, config, shell, docs and non-updating sprawl checks

Sprawl stays in observe mode. Run `just deny` separately for the network-dependent
dependency audit. Use `.env.just` with `BUILD_SCRATCH_ROOT` to route build and temp output
to scratch; `just clean` removes completed temporary runs and retains compiler caches.

## Crates

- `approval-msg`: the challenge format. Encode and strict decode, one version, prefix `0xFF`.
- `trust`: the trusted credential list and every signature check (key type, touch flag,
  issued bytes, expiry, single-use nonce).
