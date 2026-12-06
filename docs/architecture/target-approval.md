---
kind: architecture
status: built
last_verified: 2026-12-05
---

# Target approval and PAM outcomes

`approve-pam` approves a polkit action only after a selected seat returns a trusted touch signature.
An explicit owner refusal stops authentication. Missing evidence, unavailable seats, and timeouts
let later PAM modules handle the request.

## Record the request before asking the seat

The [polkit rule](../../polkit/90-remote-approval.rules) runs `approval-record` with polkit's action,
subject, program, and command line. The binary always exits zero so a recording failure cannot
make the rule fail. `session-agent` supplies a non-prompting polkit agent for SSH sessions;
it lets the request reach PAM, which makes the authentication decision.

The session agent registers for its logind session and uses a per-session lock to avoid a
second copy. It authenticates only its own UID and exits when that session closes. It sends
the user and polkit cookie to the helper, ignores informational messages, and hangs up on a
password prompt without sending an answer. It does not submit the empty password proposed
by the original slice plan. Cancellation closes the matching helper socket.

`requester` writes JSON by rename under `/run/remote-approval/requests/`.
The spool is owned by `polkitd`, with mode 0700. The name is
`<uid>-<subject_pid>-<subject_start>.json`. Fields are `action_id`, `subject_pid`,
`subject_start`, `uid`, `program`, `command_line`, and `written_unix`.
Before writing, the recorder prunes existing records to 256; the next write can bring it to 257.

The matcher requires exactly one fresh, live record across the spool, and that record must
belong to the PAM lookup UID. It ignores records older than 25 seconds and records whose PID's
start time changed. Two qualifying records, or a single record for another UID, are ambiguous.
It does not infer identity from a journal prompt count.

Ambiguity logs include the total and up to four subjects' UIDs, PIDs, ages, and process names.
Names are limited to 16 printable ASCII characters; a suffix counts additional records.
Action IDs are absent from that diagnostic. Historical unidentified records remain
[open work](../open-items.md).

## Race selected seats with one challenge

The helper reads one session snapshot, applies [seat selection](seat-selection.md), resolves
checked sockets, and encodes a [challenge](challenge-and-trust.md). Every contender receives
the same bytes. `race` accepts the first signature the caller's `trust` check approves.
Invalid signatures and seats that cannot answer drop out. A refusal ends the race.
Finishing closes other connections, which withdraws their cards.

The library's overall deadline and challenge life are 25 seconds. The binary watchdog adds
a one-second margin. After selecting a record, it tries to open a pidfd watch to stop the
helper when the requesting process exits. Opening that watch is best effort.
Standard output and standard error stay silent; diagnostics go through the journal writer.

![The target needs one matching record and a selected connected seat. A verified signature approves; an owner refusal stops PAM; other outcomes step aside.](../diagrams/activity-approve-pam.svg)

[Editable decision flow](../diagrams/activity-approve-pam.puml).

## Keep refusal distinct from fallback

The installer places these lines before other `auth` lines in `polkit-1`:

```text
auth [success=done default=ignore] pam_exec.so quiet /usr/local/lib/remote-approval/approve-pam
auth [success=die default=ignore] pam_exec.so quiet quiet_log /usr/local/lib/remote-approval/approve-pam --was-refused
```

| Outcome | Helper behavior | PAM result |
| --- | --- | --- |
| Trusted touch signature | Exit zero; try to consume the record | `success=done` finishes authentication |
| Agent byte 28 | Record a refusal, then exit one | The second line takes the note and `success=die` stops the stack |
| Agent byte 5, bad signature, no seat, timeout, or withdrawn requester | Exit one without a refusal note | Later modules may authenticate locally |

The refusal note is `/run/remote-approval/refused/<helper-pid>`. It is single-use and valid for
at most 60 seconds. Failure to unlink a successfully used request record leaves it subject to
the ordinary 25-second freshness window. There is no stored approval database.

At the seat, Escape normally returns byte 28. Escape with fewer than 1.5 seconds remaining is
treated as expiry and returns byte 5. Lock, expiry, and withdrawal also return byte 5.
A forged byte 28 can deny service; it cannot authorize a root action.

![Polkit records the action, PAM sends a challenge to the seat, and the seat returns a signature only after a touch. The target verifies it before completing PAM.](../diagrams/sequence-remote-approval-e2e.svg)

[Editable end-to-end sequence](../diagrams/sequence-remote-approval-e2e.puml).
The [local fallback sequence](../diagrams/sequence-local-pkexec.svg) illustrates the external
PAM integration; it is not proof of an installed sibling release.

## Evidence

- Code: [record writer](../../crates/approval-record/src/main.rs),
  [matching](../../crates/requester/src/record.rs), [orchestration](../../crates/approve-pam/src/lib.rs),
  [watchdog](../../crates/approve-pam/src/main.rs), [refusal](../../crates/approve-pam/src/refusal.rs),
  [race](../../crates/race/src/lib.rs), [polkit agent](../../crates/polkit-agent/src/lib.rs).
- Tests: [records](../../crates/requester/tests/record.rs), including
  `other_users_record_alone_steps_aside` and `live_record_of_another_user_makes_it_ambiguous`;
  [race](../../crates/race/tests/race.rs), including `first_valid_signature_wins_and_others_are_closed`;
  [flow](../../crates/approve-pam/tests/run.rs), including `record_is_consumed_only_on_success`;
  [refusal](../../crates/approve-pam/tests/refusal.rs), [silence](../../crates/approve-pam/tests/silent.rs).
- Session-agent protocol tests: [helper](../../crates/polkit-agent/tests/helper.rs), including
  `prompt_ends_in_failure_without_an_answer`; [session lock](../../crates/polkit-agent/tests/lock.rs).
- Artifacts: decision flow and sequence SVGs above; no live PAM request run.
- Verified: 2026-12-05 by source and test inspection against master `5231eab`.
