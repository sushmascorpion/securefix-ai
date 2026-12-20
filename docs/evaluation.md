# Phase 9 evaluation

Run from the repository root with Phase 4 chunks or a published Phase 5 index.

```powershell
.\.venv\Scripts\python.exe -B -m securefix.evaluation
.\.venv\Scripts\python.exe -B -m securefix.evaluation --case EV-001 --case EV-014
```

Offline mode runs the actual sparse LangGraph preview twice. Only the first invocation is timed. The second checks that candidates, evidence, response, retry count and routing repeat. A preview with eligible evidence stops before generation. Its final answer metrics are null. An explicit graph abstention can be scored offline.

Only after approval for provider disclosure and charges, set OPENAI_API_KEY and OPENROUTER_API_KEY through the environment. Use the existing published index and the configured OPENROUTER_MODEL. Run one paid case with the command below. Omitting the case selector in live mode authorizes the entire dataset. Each case can use three logical embedding requests and one chat request plus transport retries.

```powershell
.\.venv\Scripts\python.exe -B -m securefix.evaluation --live --case EV-014
```

## How the labels were set

The [20 synthetic cases](../data/evaluations/golden_dataset.json) use V2-001 through V2-020 once each. Questions and labels were authored from the V2 CSV, curated Markdown sections, corpus manifest and vulnerability_sources.json. Only finding IDs and questions enter the graph. The benchmark shares the application's corpus and scenarios, so it measures regression on those scenarios and cannot establish generalization.

- SAST controls and review questions come from CWE-89, CWE-862, CWE-79 and CWE-20. GUIDE-01, GUIDE-02, GUIDE-04 and GUIDE-06 supply technology-specific practices. The JavaScript family SAST examples in the source data are TypeScript. EV-015 covers a JavaScript application in SCA. EV-007 is conditional because the NestJS adapter is unspecified.
- SCA labels record the affected package on the selected branch, independently of any candidate ranking. PyPI and pip are equivalent. Version strings and historical patch identifiers are kept verbatim. EV-010, EV-013 and EV-018 expect conditional historical guidance from the documented branch even if automatic comparison cannot establish it. A human must review all responses. No current upgrade target is verified.
- EV-002 lacks driver/server context, EV-004 asks for unavailable production logs, EV-012 lacks deployment facts, EV-016 asks for a cross-package inference and EV-020 asks about a disputed version boundary. These require abstention. Relevant documents may help explain why the question cannot be answered. Package fields identify the original finding, not a hypothetical package in the question. An abstention should make no patch claim, even where a historical patch exists for the underlying finding.
- The latency budget is an initial 30 seconds per case for interactive use. It is a measurement threshold, not a timeout or established service objective.

## Interpretation

A timestamped folder under data/evaluations/reports contains summary.json and one JSON file per case. Files include local source material and must remain Git-ignored. Each record retains ordered hit lists per retrieval attempt, cumulative deduplicated candidates, filtered evidence, the evidence array handed to the chat adapter, final response, safe trace, timing and failure details. Empty generation evidence means no generation attempt. Capturing an attempt does not prove delivery. Prompt wrappers, credentials and raw model responses are excluded.

- Recall@5 and Precision@5 use the first five distinct documents in the initial ranked retrieval, with precision divided by five. Reciprocal rank uses the first relevant distinct document among the returned results. EV-004 has no relevant documents and is excluded. Two labels per answerable retrieval case limit the attainable precision to 0.40.
- Scoped hit@5 checks the first five chunks for any expected section or exact CVE, package, ecosystem and branch. Stage coverage measures the fraction of expected documents with at least one eligible section or branch. Presence in the filtered list does not override a conflict decision.
- Route match compares eligibility to proceed versus the expected need to abstain. Tier match also distinguishes sufficient from partial evidence. These are pre-generation measurements. A live model may abstain later.
- Answer checks score an actual response status, historical patch, null target, review flag, primary package and citation linkage. Citation checks compare IDs, URLs, source documents, passage text and purpose against evidence supplied to generation. Operational errors are counted separately and cannot earn abstention credit.
- Concepts and claims are case-insensitive literal checks over the assessment, steps, limitations, warnings and historical patch. A vertical bar separates alternative phrases. These signals can miss paraphrases or negation. Read the per-case records before drawing conclusions about semantic correctness.
- Each summary mean includes its denominator. Latencies include graph execution and capture, excluding report writes and replay. P95 uses nearest rank. A nonzero exit indicates execution errors or invalid input. Quality mismatches remain in the report for review.

## Initial sparse baseline

20/20 cases replayed deterministically. Document recall@5 was 97.37%, precision@5 was 38.95% and MRR was 0.9737 over 19 labeled cases. Applicable evidence coverage was 84.21%. Routing matched 13/20 cases, and 11/20 matched the expected tier. Four questions expected to abstain reached the generation gate (002, 004, 012, 016). Three branch comparisons blocked on unsupported version formats (010, 013, 018). Two additional SAST cases had only partial support (005, 008). No provider requests were made. These observations did not change benchmark labels or application behavior.
