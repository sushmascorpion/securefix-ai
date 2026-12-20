# GUIDE-07 — Python pip artifact integrity

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [Python Packaging Authority](https://pip.pypa.io/en/stable/topics/secure-installs/) · Retrieved 2026-12-17

Synthetic scenarios · V2-017, V2-018, V2-020

Scenario context · PyPI, Python, AWS SDK, Django, FastAPI

## Mechanism

Hash-checking mode requires a complete set of approved hashes, including dependencies. Restricting installation to binary distributions can avoid unreviewed source builds.

## Implementation review

Prepare a reviewed dependency set for the target interpreter. Pin direct and indirect requirements and record hashes obtained through an approved channel. Include artifacts for each supported platform.

## Compatibility and checks

Validate the locked set in isolation. Missing wheels can prevent installation on some platforms. A matching hash establishes artifact identity while advisory review determines vulnerability status.
