# GUIDE-08 — AWS SDK for Java migration boundaries

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [Amazon Web Services](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/migration-whats-different.html) · Retrieved 2026-12-17

Synthetic scenarios · V2-019

Scenario context · JVM, Java, Maven, AWS SDK, Spring Boot

## Mechanism

SDK 1.x uses the com.amazonaws namespace and SDK 2.x uses software.amazon.awssdk. A service name containing v2 inside a legacy namespace does not establish SDK generation.

## Implementation review

Inventory imports and build coordinates, including indirect v1 clients. Plan changes to client construction and transfer code separately from the historical S3 patch.

## Compatibility and checks

Verify credentials resolution with a test identity, region selection, transfer completion and error cleanup. Check the packaged artifact for residual v1 libraries.
