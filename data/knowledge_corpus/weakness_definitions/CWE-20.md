# CWE-20 — Improper input validation

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [MITRE CWE](https://cwe.mitre.org/data/definitions/20.html) · Retrieved 2026-12-17

Synthetic scenarios · V2-006

Scenario context · Node.js, TypeScript, npm, Express

## Definition

A component relies on input properties that it has not checked. For example, a numeric field may accept values outside the business domain even after parsing succeeds.

## Controls

Validate type, length, allowed range and relationships at the server boundary. Define behavior for repeated or missing fields. Reject inconsistent values before calling pricing or persistence services.

## Review questions

Check values at, below and above each limit. Confirm controlled errors without partial writes. Use a more specific weakness identifier when evidence supports one.
