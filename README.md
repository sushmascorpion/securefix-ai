# SecureFix AI v0.1.0

Agentic Vulnerability Remediation Factory • Week 1 local demo

Engineering teams often track vulnerability reports, remediation decisions and validation results in separate systems. SecureFix AI brings these steps together in a local workspace where a reviewer can follow a finding from intake to closure and inspect the decisions along the way.

**Week 1 uses deterministic rules and human decisions.** All build, test and rescan results in the Validation Center are simulated. The application does not run AI agents, call external APIs, scan repositories or modify source code.

## Current features

| Workspace | What you can do |
| --- | --- |
| Command Center | Filter findings, compare application risk and track remediation progress with interactive charts. |
| Scan Center | Explore 100 synthetic findings across 10 fictional applications (60 SAST and 40 SCA). Preview and import schema-checked CSV reports. |
| Remediation Workbench | Inspect risk factors, review rule-based guidance, record approval or rejection, document risk acceptance and reopen findings. |
| Validation Center | Choose a simulated success or failure scenario and compare portfolio counts before and after the run. |
| Agent Activity Center | Trace seeded events, rule executions, manual decisions and simulations by finding ID. AI agents are disabled. |

Risk scores combine CVSS (40 points), application criticality (30), internet exposure (20) and finding age (10). Severity stays separate. See the [scoring thresholds and limitations](docs/architecture.md).

## Technology stack

Python 3.12 runs the application. Streamlit provides the interface, Pandas handles portfolio analysis and Plotly renders the charts. SQLite stores findings and workflow history locally. The [requirements file](requirements.txt) pins the three third-party packages. Python includes SQLite support and the unittest framework.

## Fresh installation

Install Python 3.12 with pip and virtual environment support. Download and extract the project or clone it, then open a terminal in the directory containing `app.py`. These commands use the virtual environment's Python directly, so activation is optional. If you already have a configured `.venv`, skip to [Launch](#launch).

### Windows (PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### macOS and Linux (Terminal)

```sh
python3.12 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
```

On Linux, some distributions package Python's `venv` support separately. If environment creation fails because `ensurepip` is unavailable, install the matching Python 3.12 venv package for your distribution and retry.

## Launch

**Windows**

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

**macOS and Linux**

```sh
./.venv/bin/python -m streamlit run app.py
```

Open [the local dashboard](http://127.0.0.1:8501) in your browser or use the port printed by Streamlit. Stop with Ctrl+C. The first page load seeds `data/securefix.db`. Changes persist across sessions. **Resetting the sample data in Scan Center discards imports and history** after confirmation.

## Five-minute demonstration

1. Show the 100 records, then select Critical to see 12. Reset filters.
2. In Scan Center inspect import history. Optionally download and re-upload the template, attest that it is synthetic and import two extra records. The sample_findings.csv snapshot uses the same IDs as the seed and will be rejected as duplicates.
3. In Remediation Workbench search for SF-0001 (NovaPay). Inspect the risk factors and recommendation evidence.
4. Enter a fictional reviewer name, start review, request approval, approve and record remediation. This only records a human assertion in the demo.
5. Open simulated validation and choose Successful remediation. The outstanding count falls by one. Compare the portfolio totals before and after.
6. Filter Agent Activity Center by SF-0001. The Seed entries represent generated history. Try Test failure on another remediated finding to see the rescan skipped and the finding returned for review.

## Tests

**Windows**

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

**macOS and Linux**

```sh
./.venv/bin/python -m unittest discover -s tests -v
```

Run from the project root. Tests create isolated temporary SQLite databases inside the project. Streamlit AppTest exercises page navigation, filters and the approval path without a browser. These automated tests exercise the demo software independently of the simulated results shown in Validation Center.

## Synthetic data and local use

The bundled findings, source paths, component versions, reviewer identities and application records are fictional examples for education. Any resemblance to real organizations, products or incidents is coincidental.

Use fictional data and demo identities only. CSV validation cannot detect confidential information. Local SQLite stores plaintext. There is no authentication, independent reviewer enforcement, tamper protection or production deployment configuration. Anyone with local access can change the demo. Do not use these results for security assurance.

## Future roadmap

These proposals have no active integrations in v0.1.0. The current code provides interface definitions and recommendation metadata for future work.

1. **LangChain** — Explore orchestration of structured recommendation steps with explicit human review checkpoints.
2. **Retrieval-augmented generation (RAG)** — Retrieve approved engineering guidance and attach source references, citations and supporting evidence to recommendations.
3. **RAG evaluation** — Build a synthetic benchmark to measure retrieval relevance, citation accuracy and whether retrieved evidence supports each claim. Compare results with the Week 1 rules.
4. **Tool calling** — Introduce narrowly scoped tools with permission checks, validated inputs and logged outcomes.
5. **Agentic remediation** — Coordinate triage, proposed changes and independent review. Require human authorization before applying changes and record actual verification evidence separately from simulations.

## Documentation

See [architecture and scoring](docs/architecture.md), [CSV and storage fields](docs/data_dictionary.md) and [prompt history](docs/prompt_history.md).
