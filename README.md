# SecureFix AI v0.2.0

**Week 2 submission · Evidence-backed vulnerability remediation**

A scanner can identify a vulnerable dependency or a risky code pattern. The engineer still has to determine whether the finding applies to this application, which guidance to trust and how to validate a change. Those decisions are difficult to review when scanner reports, advisory links and approval history live in different systems.

SecureFix AI brings triage, evidence review and human decisions into one local Streamlit workspace. For example, open **V2-014** to distinguish an advisory's historical Lodash patch from a currently verified upgrade target. The Workbench shows the package, installed version, supporting passages, citations and remaining uncertainty.

**Use synthetic data only.** The demo never edits application code, executes fixes or performs a real security scan. Build, test and rescan outcomes in the Validation Center are simulations. Every AI suggestion requires human review.

## Week 1 and Week 2

| Capability | Week 1 baseline | Week 2 release |
| --- | --- | --- |
| Portfolio | 100 seeded findings across 10 fictional applications | 20 additional V2 scenarios, technology profiles and source metadata |
| Triage | CSV validation, risk scoring and portfolio filters | Language and framework context, source-language mismatch warnings and package applicability checks |
| Guidance | Deterministic category rules | Rules remain available offline. Matching V2 records also support a question-driven AI assistant |
| Evidence | Rule provenance | Versioned advisory snapshots, source citations, review warnings and a local retrieval index |
| Workflow | Review, approval, rejection, risk acceptance and simulated validation | Existing decisions still apply to rule-based guidance. AI results stay in the Streamlit session |
| Evaluation | Application regression tests | 20 golden cases, offline replay, opt-in live evaluation and per-stage evidence capture |

Risk combines CVSS, criticality, internet exposure and age. Severity remains separate. See [scoring and workflow](docs/architecture.md) and the [data dictionary](docs/data_dictionary.md).

## Fresh GitHub clone

Use Git and Python 3.12 with pip and venv. Development used Python 3.12.10 on Windows. Run commands from the folder containing `app.py`. The repository includes curated documents and synthetic fixtures. Runtime databases, original API responses, generated chunks, vector indexes, credentials and evaluation reports are excluded.

```sh
git clone https://github.com/sushmascorpion/securefix-ai.git
cd securefix-ai
```

**Windows PowerShell**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS or Linux with Bash**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
```

All remaining Python commands assume this environment is active. If activation is unavailable, replace `python` with `.\.venv\Scripts\python.exe` on Windows or `./.venv/bin/python` on macOS and Linux.

### 1. Install and launch the local dashboard

```sh
python -m pip install -r requirements.txt
python -m pip check
python -B scripts/build_corpus.py --check
python -m streamlit run app.py
```

Open [the dashboard](http://127.0.0.1:8501) or the port Streamlit prints. The first load creates `data/securefix.db` and seeds 100 findings. The dashboard and rule-based workflow require no provider keys.

1. In **Command Center**, verify the seed count. Filter by application, severity or workflow status.
2. In **Scan Center**, upload [sample_findings_v2.csv](data/sample_findings_v2.csv), inspect the preview, confirm the data is synthetic and import the 20 records once. A fresh seed plus V2 gives **120 findings**. Skip the import if V2 IDs already exist. `sample_findings.csv` repeats seed IDs.
3. In **Remediation Workbench**, inspect V2-001 or V2-014. Reviewer decisions are separate from the optional AI assistant. The **Validation Center** simulates outcomes, and **Agent Activity Center** displays workflow history.

Stop Streamlit with Ctrl+C before continuing in the same shell. **Reset to sample data deletes imports and workflow history.** Setup and evaluation never require a reset.

### 2. Fetch advisories and build local chunks

```sh
python -B -m securefix.advisories
python -B -m securefix.chunking
python -B -m securefix.retrieval search "CVE-2021-23337" --mode sparse
python -B -m securefix.graph V2-001 "How should we validate the JDBC change?"
```

The first two commands require network access for public GitHub advisories and the initial tokenizer vocabulary download. Neither requires a paid model. The reference build had 11 GitHub responses, 30 active documents and 118 chunks. Upstream revisions can change counts. If retrieval fails or GitHub rate-limits the request, resolve the error and rerun ingestion before chunking. Use `python -B -m securefix.advisories --refresh` to recheck cached sources with ETags.

The graph command above previews sparse retrieval and applicability. It stops before generation. The CLI uses the synthetic V2 CSV directly. The Workbench requires the matching database import from step 1.

### 3. Configure optional paid providers

Only proceed with authorization for external processing and charges. Obtain a key from [OpenAI](https://platform.openai.com/api-keys) for embeddings and a key from [OpenRouter](https://openrouter.ai/settings/keys) for generation. Use a secret manager or the following masked prompts in a trusted terminal. The application reads process environment variables directly. Keep real keys out of command history, source files, screenshots and Git.

**PowerShell**

```powershell
$env:OPENAI_API_KEY = (New-Object System.Net.NetworkCredential('', (Read-Host 'OpenAI key' -AsSecureString))).Password
$env:OPENROUTER_API_KEY = (New-Object System.Net.NetworkCredential('', (Read-Host 'OpenRouter key' -AsSecureString))).Password
$env:OPENROUTER_MODEL = 'openai/gpt-4.1-mini'
```

**Bash**

```bash
read -rs -p "OpenAI key: " OPENAI_API_KEY && echo
read -rs -p "OpenRouter key: " OPENROUTER_API_KEY && echo
export OPENAI_API_KEY OPENROUTER_API_KEY
export OPENROUTER_MODEL='openai/gpt-4.1-mini'
```

### 4. Index and use the assistant

```sh
python -B -m securefix.retrieval index
python -m streamlit run app.py
```

Indexing sends chunk text to OpenAI. Launch Streamlit from the configured shell. Select **Remediation Workbench → V2-001 → Generate AI Recommendation** to run hybrid retrieval and generation. Live use sends the query to OpenAI and synthetic finding context, question and filtered evidence to OpenRouter and its model provider. Review the selected sources, validation steps and LangGraph trace before acting. Reruns do not resubmit questions.

For CLI testing or a later manual source and index refresh, stop the app or use another configured shell. These commands can incur charges.

```sh
python -B -m securefix.retrieval search "lodash 4.17.20" --mode hybrid --top-k 5
python -B -m securefix.graph V2-014 "Which patch is historical and what still needs verification?" --live
python -B -m securefix.retrieval refresh
```

After live testing, stop the app and close the shell or clear the keys with `Remove-Item Env:OPENAI_API_KEY, Env:OPENROUTER_API_KEY` in PowerShell or `unset OPENAI_API_KEY OPENROUTER_API_KEY` in Bash.

## Architecture and guardrails

| Stage | Implementation |
| --- | --- |
| Application | Streamlit, Pandas and Plotly over a local SQLite workflow. Risk and approval logic stay independent of model calls. |
| Knowledge | The [curated corpus](data/knowledge_corpus/corpus_manifest.json) contains 11 advisory summaries, 4 CWE definitions, 9 technical guides, 3 fictional policies and 3 fictional playbooks. |
| Ingestion | [GitHub ingestion](securefix/advisories.py) preserves raw response bytes, SHA-256 checksums, ETags, dates and optional EPSS provenance. It stages source-derived Markdown separately. |
| Chunking | The [active corpus](securefix/active_corpus.py) selects 11 validated staged advisories and 19 other curated documents. [Chunking](securefix/chunking.py) separates package branches, preserves headings and uses tiktoken with a 500-token budget and up to 50 tokens of overlap for split prose. |
| Indexing | OpenAI `text-embedding-3-small` provides 1,536-dimensional vectors for local ChromaDB cosine search. A separate BM25 index preserves technical identifiers. Content-addressed caching and validated version publication support incremental refresh. |
| Retrieval | Reciprocal rank fusion combines dense and lexical rankings. Standalone search defaults to five hits. The graph requests 30 candidates per round and can refine twice while retaining exact identifiers. |
| Orchestration | [LangGraph](securefix/graph.py) checks applicability and sufficiency, routes missing evidence to refinement and blocks conflicting or unsupported claims. |
| Generation | OpenRouter defaults to `openai/gpt-4.1-mini`. The model selects eligible evidence IDs. Python rejects invalid selections, resolves original passages and citations, derives patch metadata and requires human review. Retrieved text is untrusted reference material. |

See [pinned dependencies](requirements.txt), [retrieval operations](docs/retrieval.md) and the [project handover](docs/project_handover.md).

## Tests and evaluation

After step 2, run the automated tests and the offline benchmark without paid requests.

```sh
python -B -m unittest discover -s tests -v
python -B -m securefix.evaluation
python -B -m securefix.evaluation --case EV-001 --case EV-014
```

The tests use isolated databases and mocked providers. Two local-corpus checks skip if chunks are absent. Offline evaluation replays the sparse graph twice to check determinism. With authorized credentials and a published index, choose **one** paid command for a single case or the full suite.

```sh
python -B -m securefix.evaluation --live --case EV-001
python -B -m securefix.evaluation --live
```

Each run writes a summary and per-case evidence records under `data/evaluations/reports/`. Keep those reports local. See the [golden dataset](data/evaluations/golden_dataset.json) and [scoring methodology](docs/evaluation.md).

### Recorded Week 2 results

Both runs used the same 20-case dataset on 18 December 2026. The offline run started at 20:46:35 UTC. The live run started at 20:52:32 UTC using hybrid retrieval and `openai/gpt-4.1-mini`. These figures come from saved reports. A fresh fetch can retrieve newer advisory revisions.

| Measure | Offline | Live |
| --- | ---: | ---: |
| Cases run / execution errors | 20 / 0 | 20 / 1 |
| Document recall@5 | 97.37% (19 cases) | 100% (19 cases) |
| Document precision@5 | 38.95% (19 cases) | 40.00% (19 cases) |
| Mean reciprocal rank | 0.9737 (19 cases) | 1.0000 (19 cases) |
| Applicable document coverage | 84.21% (19 cases) | 84.21% (19 cases) |
| Applicable package match | 8/11 | 8/11 |
| Proceed or abstain route matched | 13/20 | 12/19 |
| Evidence tier matched | 11/20 | 10/19 |
| Generation attempts | 0/20 | 16/20 |
| Final status matched | 1/4 abstentions scored | 10/19 scored (52.63%) |
| Historical patch field matched | 1/4 | 14/19 |
| Current target field correctly null | 4/4 | 19/19 |
| Human review flag correct | 4/4 | 19/19 |
| Citation linkage checks passed | No cited answers | 15/15 cited answers |
| Primary package match | No package answers | 7/7 scored package answers |
| Median / p95 / maximum elapsed | 0.124 / 0.245 / 0.297 s | 2.785 / 5.123 / 5.315 s |
| Within 10-second target / 30-second runner threshold | 20/20 for both | 20/20 for both |

EV-004 has no relevant source, leaving 19 retrieval cases. Each labeled case has two relevant documents, so precision@5 tops out at 40%. Offline outputs repeated identically on 20/20 cases. Sixteen previews had no final answer to score. Four abstained, and only EV-020 matched the expected abstention.

The live run returned five available and ten conditional recommendations, plus four scored abstentions. EV-003 selected a duplicate evidence ID and was rejected. The runner excluded that failure from status and routing scores. Counting it as a miss gives **10/20** status matches. The 19/19 null targets reflect a corpus with no verified current targets.

## Known limitations and release boundaries

- **Question intent.** EV-002, EV-004, EV-012 and EV-016 received recommendations despite expected abstention. A matching finding can still lack evidence for the specific question.
- **Version ranges.** Simple three-component numeric comparisons cannot cover all ecosystems. EV-010, EV-013 and EV-018 blocked on `2.13.4.2`, `1.5` and `4.2` respectively. EV-020 retains the disputed `4.0.4` boundary.
- **Upgrade safety.** Historical patches describe specific advisory branches. No current secure upgrade target has been independently verified.
- **Answer quality.** Human semantic evaluation is pending. Citation linkage checks verify source and passage correspondence. They cannot establish completeness or technical appropriateness. The four live abstentions and one rejection contained no citations, limiting review of those decisions.
- **Latency.** The product target is **10 seconds**. The unchanged benchmark allows **30 seconds**. Provider response times, retries and retrieval refinements vary. A single 20-case run cannot guarantee future latency.
- **Local demo.** No authentication, enforced reviewer separation or tamper-proof audit trail. SQLite stores plaintext. Use fictional reviewer identities and synthetic inputs only. AI suggestions are session-scoped and approval records cover the rule-based workflow.
