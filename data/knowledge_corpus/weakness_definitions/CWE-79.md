# CWE-79 — Cross-site scripting

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [MITRE CWE](https://cwe.mitre.org/data/definitions/79.html) · Retrieved 2026-12-17

Synthetic scenarios · V2-005, V2-007, V2-009

Scenario context · Node.js, PyPI, Python, TypeScript, npm, Django, Express, NestJS

## Definition

Untrusted content enters a browser response in a form the browser can interpret as active markup or script. The rendering context determines the required protection.

## Controls

Use escaping appropriate to the final HTML, attribute, script or URL context. Prefer template autoescaping and text-only rendering. If rich text is essential, use a maintained sanitizer configured for that use.

## Review questions

Trace data through storage and display. Test that user text stays text in the browser. Review helpers that mark content safe and ensure ordinary content is not encoded twice.
