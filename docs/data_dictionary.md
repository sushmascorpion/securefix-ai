# Data dictionary

## CSV

The template in data/upload_template.csv contains required columns. Use comma-separated UTF-8 with optional BOM, one header row, at most 5 MiB and 10,000 records. Headers must be unique and exact. Order is flexible. Values are trimmed. Cells over 1,000 characters, NUL and leading formula markers (= + - @) are rejected. The preview shows up to ten rows. Fix the first reported error and retry. No uploaded path is opened.

| Required field | Accepted input |
| --- | --- |
| finding_id | Unique uppercase letters, digits, underscores and hyphens, starting with a letter or digit, up to 50 characters |
| application_id | APP-001 through APP-010 |
| scan_type | SAST or SCA |
| title | Fictional summary |
| category | Exact rule name in remediation.py or manual review fallback |
| severity | Critical, High, Medium or Low |
| cvss_score | Finite numeric value 0–10 |
| discovered_at | YYYY-MM-DD through today |

Optional fields are description, file_path, line_number (positive integer up to nine digits), component_name, current_version, fixed_version and cwe_id. CSV imports always start Open.

Application IDs in ascending order correspond to NovaPay, OrbitBank, CloudCart, PulseHR, AtlasCRM, Medisphere, QuantumLedger, SwiftShip, InsightHub and VertexPortal. Team names derive from application names.

## SQLite

- scans holds the import ID, UTC time, synthetic source and record count.
- findings links ID and scan to a JSON Finding payload, status, revision and JSON Recommendation. Recommendations contain guidance, rule_id, supporting_evidence, source_type, reference_documents, citations, generated_at, optional model_id and human_review_status. Empty references and null model IDs reflect local rules.
- approvals records the finding, timestamp, reviewer, decision and comment.
- validations records simulated stage results and before/after totals for outstanding, outstanding critical and validated findings.
- events records time, finding, execution mode, actor, action, previous state and outcome. Timestamps use UTC.
