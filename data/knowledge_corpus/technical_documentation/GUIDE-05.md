# GUIDE-05 — npm dependency audit and lockfile review

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [npm](https://docs.npmjs.com/cli/v11/commands/npm-audit/) · Retrieved 2026-12-17

Synthetic scenarios · V2-014, V2-015, V2-016

Scenario context · JavaScript, Node.js, TypeScript, npm, Express, NestJS

## Mechanism

An npm audit reports dependency advisories with information from the configured registry. Automatic remediation can perform a full installation and may leave findings requiring review.

## Implementation review

Use only an authorized registry and review what dependency metadata leaves the environment. Compare proposed version changes and identify major upgrades before accepting a lockfile update.

## Compatibility and checks

Review lifecycle scripts and dependency changes in an isolated environment. Verify with the project npm version and repeat the audit. A reporting threshold affects exit status and does not resolve a finding.
