# Architecture and scoring

The app.py entry point loads a consistent SQLite snapshot and dispatches to five Streamlit views in securefix/ui.py. Pandas builds the portfolio in analytics.py. Plotly renders filtered charts. Session state holds navigation and UI choices. SQLite owns workflow state.

## Ingestion and storage

scanners.py implements the ScannerAdapter contract for synthetic and CSV input. Synthetic generation uses a fixed seed and relative discovery dates, so dates shift on reset. The CSV snapshot captures one generation. models.py holds the fixed application catalog and typed records. workflow.py imports the batch and records deterministic recommendations from remediation.py. Duplicate IDs abort the batch.

storage.py opens a short BEGIN IMMEDIATE transaction for each operation, including consistent snapshots. This favors simplicity for one local user and serializes concurrent access. Workflow writes check a revision before changing a finding. A decision, recommendation review status, finding revision and event commit together. Validation records include portfolio counts captured within that same transaction. The application does not edit previous events during normal transitions. Reset recreates the history.

## Risk

Each page run calculates the following sum, rounded half up to an integer after rounding the CVSS contribution to two decimals.

| Factor | Points |
| --- | --- |
| CVSS | 4 × synthetic score from 0 through 10 |
| Application criticality | Critical 30, High 22, Medium 14, Low 6 |
| Internet exposure | Exposed 20, internal 0 |
| Age in local calendar days | 0–6 gives 0, 7–29 gives 2, 30–59 gives 5, 60–89 gives 8, 90+ gives 10 |

P0 covers 85–100, P1 covers 70–84, P2 covers 45–69 and P3 covers 0–44. Severity is an independent report label. For example, CVSS 9.2 on a critical exposed application at age 45 days yields 36.8 + 30 + 20 + 5 = 91.8, rounded to 92 (P0).

These illustrative weights and thresholds are uncalibrated. They omit exploitability evidence, compensating controls and dependency reachability. Age changes on rerun. Scores are derived, with no historical score snapshots. Application risk sums outstanding points, so larger portfolios may rank higher. Validated rate divides simulated validated findings by all filtered records. Risk acceptance removes a finding from outstanding risk and never counts as validation.

## Workflow

Open → In Review → Pending Approval → Approved → Remediated → Validated (simulation only). Rejection requires a note and returns to review. Reviewers may accept risk with justification during review. Both closed states can reopen. validation.py offers three failure scenarios and one success. Failure returns to review and requires fresh approval. A failed stage skips remaining steps. Seeded events are produced during initialization and carry initialization times.

## Week 2 assistant

For a matching V2 finding the Workbench can invoke [LangGraph](../securefix/graph.py) on request. The graph reads a separate retrieval index and checks evidence applicability. OpenRouter selects evidence IDs. Python resolves cited text locally and requires human review. Only the rule-based recommendation participates in the SQLite approval workflow. See the [release architecture](../README.md#architecture-and-guardrails) and [evaluation methodology](evaluation.md).

## Future work

agents.py contains protocols for recommendations, retrieval, generation, tools, agent proposals and orchestration. No implementations are registered. Future Bandit, pip-audit and Checkmarx report adapters can normalize approved reports into Finding objects. Future AI proposals should carry references, evidence and review state through the same human decision service. Add identity, authorization and independent review before shared deployment.
