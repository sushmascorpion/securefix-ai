# GUIDE-06 — Python Django template and query boundaries

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [Django Software Foundation](https://docs.djangoproject.com/en/5.2/topics/security/) · Retrieved 2026-12-17

Synthetic scenarios · V2-008, V2-009, V2-018

Scenario context · PyPI, Python, Django

## Mechanism

Django templates escape many HTML characters automatically. Custom filters and helpers that mark output safe can bypass that protection. Query parameters and HTML encoding solve separate problems.

## Implementation review

Keep submitted headlines as ordinary strings, quote attributes and review custom tag output. Scope payslip queries to authorized records before rendering. Check numeric formatting limits independently.

## Compatibility and checks

Render representative pages through the real template engine and compare access across demo users. This reference is for Django 5.2. Check version-specific behavior before applying it to the 4.2 example.
