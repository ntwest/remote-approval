---
kind: spec
status: retired
owner: ntw
created: 2026-11-22
last_verified: 2026-12-05
---

# Approve a pkexec on another machine by touching the key at your seat

Retired on 2026-12-05 after promotion to [current architecture](../architecture/README.md).
This path stays for existing readers. The original source is preserved in Git at master
`5231eab`; it is not current implementation guidance.

## Goal

Preserve the source's disposition while directing readers to checked built behavior.

## Architecture

Read the [replacement page](../architecture/README.md) and its Evidence block.
The [retirement log](../context/decisions.md) records the outcome and rationale.
Remaining intent is in the [intent map](../context/intent-map.md); the
[open-work list](../open-items.md) stays the work queue.

## Tech Stack

The built implementation is a Rust workspace using OpenSSH agent transport and libfido2.

## Global Constraints

This historical source is retired. Follow current architecture and repository instructions;
do not execute its former build or live-check checklist.

## Adversarial Review

Stage: historical design/build record, normalized during the 2026-12-05 migration.
Source: the original design's review and accepted-limit discussion, preserved in Git at `5231eab`.
The introduction records security, feasibility, and modularity reviews on 2026-11-22 with findings folded into the design.
Accepted findings and residual limits are preserved in the replacement architecture and decision log.
This section records historical evidence; no new security review or live check is claimed.
