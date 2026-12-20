# SecureFix AI project handover

**19 December 2026 · Week 2 v0.2.0 submission candidate · Phase 9 offline and live results recorded**

SecureFix AI is a local educational application for investigating synthetic software vulnerabilities, reviewing remediation advice and recording human decisions. The Week 2 goal is a technology-aware, evidence-backed Agentic RAG assistant. The sidebar displays v0.2.0. Deterministic rules remain available without credentials. The standalone Phase 6.1 and Phase 7 CLIs use the existing hybrid index and OpenRouter. Streamlit keeps the offline rule-based workflow and offers the graph on demand for matching V2 findings.

**Start here in a new Codex session.** Work from the existing project root. Inspect the working tree before editing. At handover, the branch was `main` tracking `origin/main`. Week 2 includes unstaged edits to `securefix/storage.py`, `securefix/ui.py` and `tests/test_ui.py`, plus untracked technology, dataset, corpus, script and test files. A fresh checkout may lack this work. Preserve these files and the local database. Do not reset, clean, stage, commit or push without authorization. Phase 9 was the last approved implementation scope. Confirm the next scope with the user before starting development.

## Run and verify

Use the existing Windows PowerShell environment from the project root. Python 3.12.10 was used for development. See [requirements.txt](../requirements.txt) for pinned packages. The dashboard needs no AI provider. Phase 6 live queries use OpenAI embeddings and OpenRouter.

```powershell
.\.venv\Scripts\python.exe -B scripts/build_corpus.py --check
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open [the local dashboard](http://127.0.0.1:8501) or the port Streamlit prints. Stop with Ctrl+C. If Git is absent from PATH on this machine, use `& 'C:\Program Files\Git\cmd\git.exe' --no-optional-locks status --short --branch`. See the [README](../README.md) for fresh setup and macOS/Linux commands. The README and earlier [architecture](architecture.md), [data dictionary](data_dictionary.md) and [prompt history](prompt_history.md) describe the Week 1 baseline. Use this handover for subsequent changes.

**Protect existing state.** The current local database contains 120 findings. A fresh database starts with 100. Scan Center reset discards imports and workflow history. Never reset to reproduce a test. On a fresh database only, use Scan Center to import `data/sample_findings_v2.csv` once after checking that V2 IDs are absent. Repeated imports are rejected. The original CSV duplicates the seed IDs. The two-row upload template is an optional demo and adds two more findings.

## Delivery history

| Milestone | Implemented and verified |
| --- | --- |
| Week 1 · v0.1.0 | Five Streamlit pages, 100 seeded findings across ten fictional apps, validated CSV intake, deterministic risk and recommendations, human decisions, simulated validation and event history. 11 tests. |
| Phase 1 · Technology | Immutable profiles, context resolution, Workbench display and SQLite migration from version 0 to 1. Rehearsed on an isolated copy. All 540 legacy rows preserved. 18 tests. |
| Phase 2 · Enrichment | Added 20 findings and a public source manifest. Tested import on a copy before importing through the existing workflow. Preserved 550 prior rows and added one scan, 20 findings and 40 events. 21 tests. |
| Phase 3 · Corpus | Created 30 Markdown documents, a metadata manifest, reproducible offline builder and five additional tests. No application integration or database migration in this phase. 26 tests. |

## Code and file map

| Path | Responsibility |
| --- | --- |
| `app.py`, `.streamlit/config.toml` | Initialize SQLite, read a snapshot, compute the portfolio and dispatch the selected page. Localhost settings and theme. |
| `securefix/ui.py` | Command Center filters and charts, Scan Center, Remediation Workbench, Validation Center and Agent Activity Center. Streamlit session state holds temporary selections. |
| `securefix/models.py`, `technology.py` | Stable application IDs, criticality, exposure, Finding and Recommendation dataclasses, profile catalog and finding context resolver. |
| `securefix/scanners.py` | ScannerAdapter protocol, deterministic synthetic generator, CSV parser and validation. |
| `securefix/risk.py`, `analytics.py` | Score and priority calculations, Pandas portfolio and status metrics. |
| `securefix/remediation.py`, `agents.py` | Category-to-rule mapping and manual fallback. Future provider, retriever, agent, tool and orchestration protocols only. |
| `securefix/workflow.py`, `storage.py`, `validation.py` | Seed/import, status transitions, persistence, migration, backups and deterministic validation scenarios. |
| `data/sample_findings.csv`, `upload_template.csv` | Original snapshot and minimal upload example. Seed dates are relative to the initialization date. |
| `data/sample_findings_v2.csv`, `vulnerability_sources.json` | Curated rows and structured evidence keyed by finding ID. |
| `scripts/corpus_sources.json`, `scripts/build_corpus.py` | Reviewed editorial inputs and offline generation/checking logic. |
| `data/knowledge_corpus/` | Generated Markdown, `corpus_manifest.json` and LF rules in `.gitattributes` for stable checksums. |
| `tests/` | Core, technology, enrichment, corpus and Streamlit UI regression tests. |

## Architecture and invariants

Keep the modular Python application usable offline. SQLite is authoritative for workflow state. Local retrieval indexes are rebuildable. Preserve the published version during development. Keep provider calls outside database transactions. Streamlit reruns must not duplicate imports, decisions, generation or billable calls.

- **Scoring.** CVSS × 4, plus application criticality (30/22/14/6 from critical to low), internet exposure (20 or 0) and age (0/2/5/8/10 at 0/7/30/60/90 days). Round half up. P0 starts at 85, P1 at 70, P2 at 45 and P3 below 45. Severity is displayed separately. Scores change with local calendar age. Validated and risk-accepted findings are excluded from outstanding counts.
- **Workflow.** Open → In Review → Pending Approval → Approved → Remediated → Validated. Rejection and failed simulations return to In Review. Risk acceptance from review and rejection require a reason. Validated and Risk Accepted can reopen. Recording remediation is a human assertion. Build, tests and rescan are selectable simulations. Failure skips later stages. No source modification or real security verification occurs.
- **Integrity.** Use the workflow service and expected revision for changes. SQLite transactions enable foreign keys and use BEGIN IMMEDIATE. Status, recommendation review state, decisions, simulated metrics and activity events commit together. Seed history is labeled separately. Reviewer identities are self-entered. There is no authentication, enforced reviewer separation or tamper-proof audit log.
- **CSV.** CsvAdapter accepts UTF-8 with optional BOM, up to 5 MiB and 10,000 rows. Headers derive from Finding fields and the first eight are required. Changing field order can silently change the contract. Preserve legacy uploads. Treat uploaded paths, URLs and document text as untrusted data. Never execute them or fetch arbitrary report URLs.
- **Recommendations.** Existing rules use category alone. Unknown categories receive manual review guidance. Each finding stores one JSON recommendation with rule ID, provenance, evidence, references, citations, generation time, optional model ID and human review status. There is no version history or approval binding to a specific generated answer.

## SQLite snapshot and recovery

Local file `data/securefix.db`, `PRAGMA user_version = 1`. Counts below were read on the handover date and can change with use. All tables use `id` as primary key except `technology_profiles`, keyed by `application_id`. Finding IDs are text. Other history IDs are integers.

| Table | Rows | Columns after primary key |
| --- | ---: | --- |
| scans | 2 | time, source, records |
| findings | 120 | scan → scans.id, payload (JSON text), status, recommendation (JSON text), revision (integer) |
| approvals | 37 | time, finding → findings.id, reviewer, decision, comment |
| validations | 17 | time, finding → findings.id, scenario, build, tests, rescan, before_count, after_count, critical_before, critical_after, validated_before, validated_after |
| events | 425 | time, finding → findings.id, mode, actor, action, previous, outcome |
| technology_profiles | 10 | language, runtime, framework, ecosystem, aws_sdk (nullable) |

The application ID is inside the finding payload. Resolve it against the persisted profiles using `technology.resolve`. Criticality and exposure remain in `models.APPS`. Updating the Python seed catalog alone will not update an existing version 1 profile table.

The portfolio contains 69 SAST and 51 SCA findings. Status counts are 58 Open, 15 In Review, 10 Pending Approval, 5 Approved, 10 Remediated, 17 Validated and 5 Risk Accepted. Older ignored recovery files match `data/securefix.db.pre-v1-*.db` and `data/securefix.db.pre-phase2-*.db`. They predate later work. Before any new schema change, create a fresh verified backup, rehearse on a copy, compare every existing row and verify repeat startup, rollback, integrity and foreign keys. Existing inserts include positional SQL. Review these and the reset deletion order before altering tables.

## Technology and evidence boundaries

| Application IDs | Stack | AWS integration |
| --- | --- | --- |
| 001 NovaPay, 002 OrbitBank, 007 QuantumLedger | Java, Spring Boot, Maven | AWS SDK for Java on 001 and 007 |
| 003 CloudCart, 005 AtlasCRM, 008 SwiftShip | Node.js, npm, Express on 003/005 and NestJS on 008. TypeScript on 003/008 and JavaScript on 005. | AWS SDK for JavaScript on 003 and 008 |
| 004 PulseHR, 006 Medisphere, 009 InsightHub, 010 VertexPortal | Python, PyPI, Django on 004/010 and FastAPI on 006/009 | Boto3 on 006 and 009 |

IDs use the `APP-` prefix. Profiles describe applications. Confirm finding-specific technology independently. The 36 original SAST language mismatches come from legacy Python paths. The UI flags them. Legacy fictional dependencies do not support verified CVE claims.

The 20 V2 records use the existing 15-column CSV. CVEs appear in titles, with references in descriptions. Join the [Phase 2 manifest](../data/vulnerability_sources.json) by finding ID for typed evidence. Verify package and scenario identity before trusting a match, especially for user-supplied IDs. V2-001 through V2-009 use official CWE classifications and inherited synthetic scores. V2-010 through V2-020 cover 11 distinct advisories. V2-019 is Java S3. V2-020 concerns the Python AWS Encryption SDK alongside Boto3. The advisory disagrees at 4.0.4. Keep that boundary unresolved. The selected 4.0.0 example and 4.0.5 patch are documented.

The [corpus manifest](../data/knowledge_corpus/corpus_manifest.json) indexes 11 security advisories, 4 weakness definitions, 9 technical guides, 3 fictional enterprise policies and 3 fictional playbooks. All 20 curated findings have primary evidence and technical guidance. Each entry records document ID, category, source, dates, technology and framework tags, identifiers, package applicability, finding links, relative path and SHA-256. Resolve paths relative to the corpus directory. Public Markdown is original summary material. Fictional policies are training examples with no enforcement. Advisory patches are historical. Current upgrade targets are intentionally null. Check later advisories before recommending a release.

The corpus builder reads a reviewed local catalog. It does not refresh the web. Recheck public sources and update the reviewed catalog and relevant Phase 2 evidence before changing dates or versions. Run `scripts/build_corpus.py` without `--check` only for an intentional rebuild. Direct edits to generated Markdown will be overwritten. The builder validates normalized duplicates, allowed hosts, paths and source links. Keep the source catalog separate from retrieval inputs to avoid indexing duplicate text.

## Phases 3.1 through 6.1

- Phase 3.1 added GitHub snapshot ingestion in `securefix/advisories.py`. Raw JSON, ETags, checksums, EPSS snapshot metadata and staged Markdown remain local.
- Phase 4 added `active_corpus.py` and `chunking.py`. The active inventory uses 11 staged advisories and 19 curated documents. The initial output has 118 chunks, including 39 package records.
- Phase 5 added OpenAI embeddings, cosine ChromaDB, BM25 and reciprocal rank fusion. A 118-chunk published index existed at Phase 6 review. See [retrieval operations](retrieval.md). The CLI reads this index without refreshing it. Ignored snapshots and indexes will be absent on a clean checkout.
- Phase 6 added `securefix/applicability.py`, `securefix/openrouter.py`, `securefix/rag.py` and `tests/test_rag.py`. Phase 8 adds a separate Workbench entry point. Generated responses are transient suggestions requiring human review.

- Phase 6.1 replaced verbatim passage generation with selection by evidence ID. The first live Phase 6 SQL test returned a generic rejection. The old fallback hid guide citations, and the original failed rule cannot be recovered. Offline diagnostics now show the evidence lifecycle. No paid request was made during this correction.

### Phase 6.1 operation

Start with a free local preview. It uses sparse retrieval and prints the eligible sources without contacting either provider. It does not test dense retrieval or model quality.

```powershell
.\.venv\Scripts\python.exe -B -m securefix.rag V2-001 "How should we address and validate this SQL injection finding?" --diagnostics
.\.venv\Scripts\python.exe -B -m securefix.rag V2-014 "What does the evidence support for lodash 4.17.20?"
.\.venv\Scripts\python.exe -B -m securefix.rag V2-020 "Is the reported version affected?"
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_rag.py -v
```

Only use live mode with explicit approval for paid requests and provider disclosure. Use synthetic data only. OpenAI receives the retrieval query. OpenRouter and its model provider receive the question, technology profile, synthetic finding details and filtered evidence. Inject credentials through the environment or masked prompts. Never put keys in commands, files or logs.

```powershell
$env:OPENAI_API_KEY = (New-Object System.Net.NetworkCredential('', (Read-Host 'OpenAI key' -AsSecureString))).Password
$env:OPENROUTER_API_KEY = (New-Object System.Net.NetworkCredential('', (Read-Host 'OpenRouter key' -AsSecureString))).Password
$env:OPENROUTER_MODEL = 'openai/gpt-4.1-mini'
.\.venv\Scripts\python.exe -B -m securefix.rag V2-001 "How should we address and validate this SQL injection finding?" --live --diagnostics
.\.venv\Scripts\python.exe -B -m securefix.rag V2-014 "What does the evidence support for lodash 4.17.20?" --live --diagnostics
Remove-Item Env:OPENAI_API_KEY, Env:OPENROUTER_API_KEY
```

The default model is [GPT-4.1 Mini](https://openrouter.ai/openai/gpt-4.1-mini). Check [provider capabilities](https://openrouter.ai/api/v1/models/openai/gpt-4.1-mini/endpoints) before changing models. The chat adapter requires JSON schema support, disables redirects and makes up to three attempts with 8-second connection and 60-second read timeouts.

### Generation and verification boundaries

The CLI accepts IDs from the synthetic V2 CSV. Hybrid retrieval requests 30 candidates before filtering. SCA checks exact package, CVE, ecosystem and simple three-component numeric ranges with comma-separated bounds. Unsupported ranges, missing primary evidence, contradictory or withdrawn records fail closed. SAST checks CWE, language hints and a local guide mapping. Revisit that mapping when adding documents. Policies and playbooks are fictional context.

The chat request includes untrusted evidence and a per-request JSON schema. The model returns only status, applicability_id, recommendation_ids, validation_ids and human_review_required. Local checks reject invented, duplicate or ineligible IDs, model-supplied versions, free text and disabled review. The primary ID must identify the matching weakness or package. Each ID is usable once. A model abstention requires a null primary and empty arrays. The application resolves passages from integrity-checked curated sections, links citations to selected chunks and takes any historical patch from validated package metadata. No current secure release is verified. Pending review or missing validation forces conditional status. Human review is mandatory.

### Diagnostics

Use `--diagnostics` for console-only details. The sparse preview shows retrieval rank, document IDs, applicable request-local evidence IDs, roles and allowed purposes. Live results add the selected citation IDs. Do not reuse IDs across runs or infer live rank from the sparse preview. A failed selection has no cited recommendations, even when GUIDE-01 was available. Diagnostic output excludes prompt text, model payloads, credentials and exception strings. The ordinary recommendation fields still contain evidence passages and source links.

For compatibility, an unsuccessful plan retains `status=insufficient_evidence`. Inspect `failure_kind` to distinguish evidence insufficiency (including model abstention), `invalid_model_output`, `api_failure` and `internal_error`. The optional diagnostics include stage, outcome, generation_attempted, code, and when relevant the failed field and zero-based step index. For example, UNKNOWN_EVIDENCE_ID means the returned ID was outside the supplied set. INVALID_EVIDENCE_PURPOSE means a known ID was used in the wrong list. Rejected input values are never echoed by diagnostics. Provider configuration failures can exit before generation.

The offline tests use mocked chat responses. Obtain approval before any further paid evaluation. Evaluate the held-out questions and compare with the deterministic baseline. Any later workflow integration must bind approvals to specific recommendation versions. External tracing remains out of scope.

## Phase 7 — LangGraph orchestration

[securefix/graph.py](../securefix/graph.py) compiles a single LangGraph 1.3.5 StateGraph. Typed state lives for one invocation. No checkpointer, scheduler, external tracing, UI changes or workflow writes are involved. The existing `securefix.rag` CLI remains available. Keep the full graph state private because it contains the question, queries, candidates and selected evidence.

```mermaid
flowchart TD
    Start([Start]) --> Load[Load finding and profile]
    Load --> Retrieve[Retrieve candidates]
    Retrieve --> Evaluate[Check applicability and evidence]
    Evaluate -->|Recoverable gap and retries left| Refine[Refine query]
    Refine --> Retrieve
    Evaluate -->|Conflict, unsupported or exhausted| Final[Finalize response or abstain]
    Evaluate -->|Offline preview| Final
    Evaluate -->|Sufficient or applicable partial evidence, live| Generate[Select evidence IDs]
    Generate --> Validate[Validate and resolve passages]
    Validate -->|Accepted, rejected or abstained| Final
    Retrieve -->|Provider failure| Final
    Generate -->|Provider failure| Final
    Final --> Done([End])
```

Run the local preview and offline graph tests from the project root.

```powershell
.\.venv\Scripts\python.exe -B -m securefix.graph V2-001 "How should we validate the JDBC change?"
.\.venv\Scripts\python.exe -B -m securefix.graph V2-020 "Does the advisory apply?"
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_graph.py -v
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

Sparse preview stops before generation. For authorized paid testing only, use the credential setup in Phase 6.1 and run the following commands.

```powershell
.\.venv\Scripts\python.exe -B -m securefix.graph V2-001 "How should we validate the JDBC change?" --live
.\.venv\Scripts\python.exe -B -m securefix.graph V2-014 "Which remediation and validation steps are supported?" --live
```

Live mode uses the existing published hybrid index. A missing primary record or eligible step can trigger up to two deterministic refinements. Queries retain exact identifiers. Candidate counts are cumulative across attempts, deduplicated by chunk ID. The graph stops on index version changes. Conflicts, unsupported comparisons, provider errors and invalid selections never trigger a graph retry. Up to three logical query embeddings and one logical generation request are possible. Transport retries still apply.

The CLI prints the result, sufficiency, failure code, retry count and local trace. Events contain node, destination, elapsed milliseconds, retry count and evidence counts. Partial guidance remains conditional under Phase 6.1 rules. All recommendations require human review. Offline tests exercise the production graph with mocked providers. See the [recorded evaluation](../README.md#recorded-week-2-results) for observed latency and coverage. Human semantic review and cost measurement remain open.

## Phase 8 — Remediation Workbench

[assistant_ui.py](../securefix/assistant_ui.py) renders the AI Remediation Assistant for records matching the canonical V2 CSV. The graph reloads that CSV by ID, so an unrelated imported record with the same ID must never enable the assistant. Existing rule-based actions remain independent of AI results.

Start Streamlit with `.\.venv\Scripts\python.exe -m streamlit run app.py`. Open Remediation Workbench, search for V2-001 or V2-014 and choose the finding. A fresh seed has no V2 records. Follow the existing import instructions only if those IDs are absent.

Set OPENAI_API_KEY and OPENROUTER_API_KEY in the server environment before starting Streamlit for authorized live use. Clicking **Generate AI Recommendation** initiates live hybrid retrieval and generation and can incur provider charges. Use only synthetic questions. Selecting a suggestion, editing the question, navigating or rerunning the app does not submit a request.

The last answer, submitted question, safe node trace, elapsed time and retry information are stored per finding for the Streamlit session. No graph state is persisted to SQLite. The trace shows routing, node timings and candidate counts without displaying raw queries or prompts. Human decisions still apply to rule-based recommendations. The UI tests in [test_assistant_ui.py](../tests/test_assistant_ui.py) exercise the graph with mocked retrieval and generation in an isolated database.

## Phase 9 — Evaluation

Run `.\.venv\Scripts\python.exe -B -m securefix.evaluation` for the offline benchmark. The [evaluation guide](evaluation.md) documents the [golden dataset](../data/evaluations/golden_dataset.json), case selection, scoring assumptions, initial results and paid-mode precautions. The graph has an optional observation hook for candidate lists and the evidence sent to generation. The normal CLI and Workbench do not enable it. Keep reports local. Offline previews do not measure generated answer quality.

## Week 2 submission checks

The [README](../README.md) consolidates clone setup and the 18 December evaluations. The live run rejected EV-003 for a duplicate evidence ID. Ten of 19 scored statuses matched. Citation checks passed on the 15 cited answers, with no citations on the four abstentions or the rejection. Human semantic review is pending. The product target is 10 seconds and the benchmark still uses 30 seconds. Keep the golden dataset unchanged and local reports out of Git.
