# PLAY-03 — Build, test, rescan and rollback

Fictional training document. Synthetic guidance for the SecureFix demo only.

SecureFix AI fictional training organization · Authored 2026-12-17

Synthetic scenarios · V2-001, V2-002, V2-003, V2-004, V2-005, V2-006, V2-007, V2-008, V2-009, V2-010, V2-011, V2-012, V2-013, V2-014, V2-015, V2-016, V2-017, V2-018, V2-019, V2-020

## Preparation

Record the reviewed revision, artifact identifier, previous known-good release, configuration and recovery owner. Verify that data migrations can be reversed or restored before deployment.

## Procedure

Build in isolation. Stop on failure and mark later stages skipped. Run unit, integration and regression tests, then rescan the same artifact. Attach logs with sensitive fields removed and obtain release approval.

## Verification and escalation

If verification fails after rollout, pause promotion, restore the approved artifact and compatible configuration, and check service health. Reopen any reintroduced vulnerability and record compensating controls. The local simulator performs none of these operational actions.
