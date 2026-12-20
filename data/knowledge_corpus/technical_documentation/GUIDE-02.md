# GUIDE-02 — Spring Boot service authorization

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [Spring Security](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html) · Retrieved 2026-12-17

Synthetic scenarios · V2-003

Scenario context · JVM, Java, Maven, Spring Boot

## Mechanism

Spring Security supports authorization decisions on method calls. Confirm method security is enabled in the configuration used by the running application.

## Implementation review

Place the refund permission check before the write. Evaluate both the operator permission and the target account. Ensure calls pass through the secured Spring bean.

## Compatibility and checks

Exercise authorized, unauthorized and same-class call paths. A direct unit test of an unproxied object can miss security interception. Match annotations to the installed Spring Security generation.
