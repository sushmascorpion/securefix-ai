# GUIDE-09 — AWS Encryption SDK data key caching for Python

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [Amazon Web Services](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/data-caching-details.html) · Retrieved 2026-12-17

Synthetic scenarios · V2-020

Scenario context · PyPI, Python, AWS SDK, FastAPI

## Mechanism

A caching cryptographic materials manager uses several attributes including a partition name to identify reusable materials. Reuse changes the lifetime of sensitive material.

## Implementation review

Inventory the policies of every client sharing a cache. Separate partitions by security requirement and evaluate whether caching is needed. Limit reuse by age and workload.

## Compatibility and checks

Check both cache misses and hits with synthetic records. Confirm compatibility with the installed SDK and commitment policy. Never include plaintext data keys or customer payloads in traces.
