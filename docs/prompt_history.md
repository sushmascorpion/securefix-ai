# Vibe coding assignment · Prompt history

These entries summarize the prompts and resulting decisions. They are not verbatim transcripts.

## 1. Environment inspection

The initial request limited work to checking the project and existing virtual environment. The root held .venv. Python 3.12.10 imported Streamlit, Pandas and Plotly successfully.

## 2. Architecture prompt

The user requested a senior architecture, application security, UX and Python development perspective for SecureFix AI, an agentic vulnerability remediation factory. The assignment called for an architecture proposal before implementation, five pages, 100 synthetic findings across ten fictional applications, CSV intake, human review, simulated validation and transparent activity history.

The approved proposal used a local modular Python application, SQLite persistence, typed models, deterministic rules, Plotly charts and future agent interfaces. The design reserved real integrations for later work.

## 3. Implementation refinement

The submission deadline converted five planned days into sequential milestones. The user removed severity from scoring to avoid counting CVSS twice. The revised maxima are 40 for CVSS, 30 for application criticality, 20 for exposure and 10 for age. The request added provenance fields for future retrieval, atomic workflow writes, installed-version checks, automated tests and this prompt history.

## 4. Implementation decisions and feedback

1. Verified dependency versions and built typed synthetic and CSV adapters.
2. Added the dashboard, filtered analytics, import preview and local persistence.
3. Implemented human approval, versioned rules and revision checks.
4. Connected deterministic validation scenarios and activity history.
5. Added rollback tests and a Streamlit walkthrough. The first walkthrough resolved app.py relative to tests. Using the absolute workspace entry point fixed the harness.

The implementation grouped related modules under securefix and used JSON payloads inside relational records to keep the local MVP small. The application catalog is fixed in Python. The initial data includes generated workflow history. All identities and validation outcomes are demonstrations.

## 5. Future iterations

Evaluate authenticated approval roles, report adapters, evidence-backed retrieval with document citations, structured AI proposals, controlled tool permissions and authorized CI validation. Keep provenance visible and compare future recommendations against deterministic baselines. These capabilities remain future work.
