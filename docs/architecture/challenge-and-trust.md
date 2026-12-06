---
kind: architecture
status: built
last_verified: 2026-12-05
---

# Challenge bytes and approval trust

The target accepts only a trusted security-key signature over the exact challenge it issued,
with user presence and before expiry. `approval-msg` owns encoding and strict decoding.
`trust` owns approval signature verification.

## Encode one version

The prefix is `b"\xFFremote-approval/1\0"`. Its first byte separates approval data from SSH
user-authentication data and SSHSIG. The challenge lifetime is 25 seconds.

Fields appear in this order: host-key fingerprint, user, UID, request hash, action ID, program,
argv, reported parent chain, nonce, and `expires_unix`. The request hash and nonce are each
32 bytes. Strings use SSH string framing. A string is limited to 4096 bytes and a list to
256 entries. Decode rejects bad UTF-8, truncation, trailing bytes, missing prefixes, and limits
exceeded. Encode rejects fields that decode would reject.

The target hashes the request record and includes polkit's program and command line in the
challenge. The `argv` list currently contains one element: the joined `command_line`, not
reconstructed argument boundaries. The parent chain is a display hint, marked reported; it is not trusted command
identity. The target reads a new nonce from `/dev/urandom` for each run.

## Verify the issued bytes

`trust::issue` retains the encoded bytes. `trust::verify` checks the listed credential type,
the exact bytes, the signature's user-presence flag, and expiry. Equality with the expiry second
already fails. The trust file accepts typed `ssh-sk <public key>` lines for
`sk-ssh-ed25519@openssh.com` credentials. The signature covers the application stored in that
public key; the list parser does not separately enforce an `ssh:` prefix. Ordinary software
keys and malformed entries are refused.

There is no nonce ledger or persistent counter. A signature from a previous challenge cannot
verify against a newly issued challenge. The target judges the returned presence flag; it does
not inspect the credential's enrollment flags.

![The seat signs the target's issued challenge after a touch. Trust accepts only the issued bytes, a trusted key, user presence, and a live expiry.](../diagrams/sequence-approval.svg)

[Editable approval sequence](../diagrams/sequence-approval.puml).

## Carry the request over the agent protocol

`agent-wire` frames a message as a big-endian `u32` length, type byte, and payload, with a
64 KiB cap. It owns the shared SSH string reader. Listing uses request 11 and response 12.
The session-bind extension uses type 27 and `session-bind@openssh.com`.

| Reply | Value | Meaning for a sign request |
| --- | --- | --- |
| `SIGN_RESPONSE` | 14 | Signature supplied; the target must still verify it |
| `REFUSED_BY_OWNER` | 28 | Owner refusal |
| `FAILURE` | 5 | Cannot answer |
| `SUCCESS` | 6 | A successful protocol operation such as a bind |

`seat::ask` maps sign outcomes to `Signed`, `Refused`, and `CannotAnswer`.
An agent's claim alone never grants approval. `approve-pam` is the production caller of
`trust::verify`; the proxy uses `trust` only through its testkit feature.

Any process that can open the forwarded socket can submit a forged, unexpired approval
challenge and cause a misleading card or a signature after a touch. The card does not attest
that the target issued its contents. Target verification prevents that signature from approving
different issued bytes; it does not prevent misleading-card requests or denial of service.
The forwarded front limits pending signs to one and connections to sixteen. See
[seat service limits](seat-key-service.md).

## Evidence

- Code: [codec](../../crates/approval-msg/src/lib.rs), [trust](../../crates/trust/src/lib.rs),
  [security-key signatures](../../crates/trust/src/sk.rs), [credential list](../../crates/trust/src/list.rs),
  [wire framing](../../crates/agent-wire/src/lib.rs), [seat client](../../crates/seat/src/lib.rs).
- Tests: [codec](../../crates/approval-msg/tests/roundtrip.rs), including
  `rejects_truncation_at_every_length` and `encode_rejects_fields_over_decode_limits`;
  [trust](../../crates/trust/tests/verify.rs), including `rejects_missing_user_presence`,
  `rejects_signature_over_other_bytes`, and `rejects_at_expiry_second`;
  [wire framing](../../crates/agent-wire/tests/wire.rs).
- Artifacts: approval sequence above. Tests use `trust`'s software-key testkit;
  `sk.rs` also contains a recorded hardware signature fixture, not a live device call.
- Verified: 2026-12-05 by source and test inspection against master `5231eab`.
