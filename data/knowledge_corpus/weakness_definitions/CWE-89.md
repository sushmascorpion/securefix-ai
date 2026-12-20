# CWE-89 — SQL injection

Original summary of public material with SecureFix review guidance. No verbatim extract.

Source [MITRE CWE](https://cwe.mitre.org/data/definitions/89.html) · Retrieved 2026-12-17

Synthetic scenarios · V2-001, V2-002, V2-004

Scenario context · JVM, Java, Maven, Spring Boot

## Definition

Data intended as a value becomes part of SQL syntax when an application constructs statements by joining text. The database can then interpret more than the intended operation.

## Controls

Bind every externally influenced value through the database interface. For identifiers such as sort columns, select from a fixed mapping. Apply the same review to native queries behind an ORM.

## Review questions

Trace each search and export parameter. Check prepared statements, permission scope and ordinary values containing punctuation. Validation alone cannot keep data separate from SQL syntax.
