# GUIDE-03 — Maven dependency mediation and upgrade review

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [Apache Maven](https://maven.apache.org/guides/introduction/introduction-to-dependency-mechanism.html) · Retrieved 2026-12-17

Synthetic scenarios · V2-010, V2-011, V2-012, V2-013, V2-019

Scenario context · JVM, Java, Maven, AWS SDK, Spring Boot

## Mechanism

Multiple dependency paths can request different versions. Maven generally favors the nearest declaration, with declaration order breaking equal-depth ties. Dependency management can control selected versions.

## Implementation review

Identify the introducing dependency and managed version before changing a POM. Prefer a compatible platform update for related modules and document any temporary override.

## Compatibility and checks

Compare the effective dependency graph and packaged runtime artifacts before and after the change. Check test-only scope, shaded copies and the distinction between management and actual inclusion.
