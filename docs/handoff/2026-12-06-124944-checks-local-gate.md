---
kind: handoff
status: "active"
created: "2026-12-06"
created_at: "2026-12-06T12:49:44Z"
last_verified: "2026-12-06"
owner: "agent:codex"
branch: "checks-20261205"
scope: "checks-20261205"
worktree: "/mnt/work/worktrees/remote-approval/checks-20261205"
base_commit: "ef7a73dab51e851e24b68eff4da87e53a55529e5"
supersedes: ""
handoff_reason: "user_requested"
host: "codex"
---

# Local checks work ready for owner review

## Goal

Complete the checks brief in the named worktree, commit the changes, and write its results
report. That work is complete. The owner then requested this committed session handoff.
Do not merge or push.

## Done

- Five commits from master `445798d` end at `ef7a73d`: separate formatting, rustdoc and retired
  plan repairs, pinned tools and unsafe lints, dependency auditing, and the composed local gate.
- Preserved `check <crate>` and `check-all`; added `ci`, strict Rust documentation, config,
  shell, docs governance, and non-updating sprawl checks. Added scratch scripts and cleanup.
- Fresh-checkout `just ci` passed: 482 tests passed, zero failed, two ignored. Scoped crate
  checks, negative probes, missing-tool checks, and scratch runtime checks also passed.
- Wrote the requested results report. Source and report reviews found no remaining action.
- Kept Cargo.lock and the sprawl baseline byte-identical. Sprawl settings changed only in
  formatting. No budget, charter, pending edge, or observe setting changed.

## Not yet done

- Owner decision: tests remain 10,880 lines against a 10,691-line sprawl budget, 189 over.
- `just deny` exits 1 on existing dependency advisories. Licenses, bans, and sources pass;
  eleven duplicate-version warnings remain. The report lists exact versions and advisory IDs.
- The worktree environment-copy hook is supplied but unregistered. Registration writes shared
  clone configuration and expects files in the main checkout, outside this task's limits.
- No merge, push, deployment, live authentication acceptance, or cleanup of old target
  directories is authorized. Additional review suggestions outside the brief remain deferred.

## Failed approaches

- An unpinned PATH mixed Rust releases and caused E0514 errors.
- A trial Rust 1.100.1 pin exposed the existing real_card_pin test's executable-layout
  assumption. The verified supported compiler is Rust 1.99.1 with matching Clippy and rustfmt.
- A long scratch root exceeded nested Unix socket pathname limits. The ignored local
  environment file now selects a short scratch path. No test was weakened.

## Key decisions

Keep the network-dependent `deny` audit separate from CI, as the review and strict Rust
skill prescribe. Do not upgrade dependencies or suppress advisories in this branch.
Keep sprawl in observe mode and always use `--no-update` for checks.

## Current state

The checks branch was clean at `ef7a73dab51e851e24b68eff4da87e53a55529e5` before this
handoff. Main remained at `445798d`. This handoff commit adds continuity documentation only.
There was no active predecessor in this worktree and scope, so no retirement is needed.
The create-handoff workflow still runs archive pruning with retention 20.

## Pointers

- `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/briefs/common.md`
- `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/briefs/remote-approval.md`
- `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/remote-approval.md`
- `/mnt/scratch/omarchy-auth-prompts/checks-review-20261205/results/remote-approval.md`
- `/mnt/scratch/remote-approval-checks/ci-fresh-checkout.log`
- `/mnt/scratch/remote-approval-checks/deny-committed.log`
- `justfile`
- `mise.toml`
- `rust-toolchain.toml`
- `deny.toml`
- `README.md`
- `AGENTS.md`
- `.env.just`

## Resume steps

1. After clearing Codex context, send: Pick up the agent-practice-docs handoff for scope
   "checks-20261205" in worktree "/mnt/work/worktrees/remote-approval/checks-20261205".
2. Read the briefs and results report before changing anything. Inspect branch status and
   changes since the handoff's base commit. A handoff-only commit is expected drift.
3. Present the branch for owner review. Further work needs new authorization; retain the
   existing prohibitions on merge, push, dependency upgrades, and sprawl acceptance.
4. If verification is needed, use the existing local scratch configuration and `just ci`.
   Treat `just deny` and sprawl findings as the documented outstanding limits.

## Setup & warnings

Use the pinned mise tools. The ignored `.env.just` controls `BUILD_SCRATCH_ROOT`;
`CARGO_TARGET_DIR` and `TMPDIR` are set by the scratch wrapper. Preserve a short scratch
root for Unix sockets. `just clean` removes completed marked temporary runs and retains
compiler caches and existing target directories.

Card protocol tests depend on the documented auth-cards checkout or `AUTH_CARDS_PROTOCOL`.
The existing real auth-turn test remains ignored unless explicitly selected with
`OMARCHY_AUTH_TURN`. Do not run it as part of this handoff.

The briefs prohibit root commands, SSH, security-key tools, project installation commands,
system-package installation, and shell restarts. They also forbid raising sprawl budgets, editing
its baseline, accepting pending edges, or deleting existing target directories.
