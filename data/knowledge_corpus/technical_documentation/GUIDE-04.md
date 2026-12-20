# GUIDE-04 — Node.js and Express input and redirect review

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [Express project](https://expressjs.com/en/advanced/best-practice-security.html) · Retrieved 2026-12-17

Synthetic scenarios · V2-005, V2-006, V2-007, V2-015

Scenario context · JavaScript, Node.js, TypeScript, npm, Express, NestJS

## Mechanism

Express applications must treat request values as untrusted. Redirect helpers need application-level destination checks. Security middleware complements these checks.

## Implementation review

Parse a destination once and compare its origin with an approved set. Validate quantity fields before business logic. Render user text through a context-aware template. Apply equivalent checks in NestJS when using the Express adapter.

## Compatibility and checks

Test the deployed adapter and middleware order. Inspect response headers and browser rendering. A header policy alone cannot validate a URL or encode user-supplied HTML.
