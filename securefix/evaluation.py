"""Golden-case evaluation. Run python -m securefix.evaluation for the offline suite."""
import argparse
import json
import math
import os
import statistics
import time
from datetime import datetime, timezone

from . import advisories, applicability, graph, openrouter, rag

ROOT = advisories.DATA / "evaluations"
DATASET = ROOT / "golden_dataset.json"
STATUSES = (rag.AVAILABLE, rag.CONDITIONAL, rag.INSUFFICIENT)


def load_cases(path=DATASET):
    cases = json.loads(path.read_bytes())
    if not isinstance(cases, list) or len(cases) != 20:
        raise ValueError("Expected 20 golden cases")
    seen = set()
    for case in cases:
        for key in ("evaluation_id", "category", "finding_id", "question"):
            if not isinstance(case[key], str) or not case[key].strip():
                raise ValueError("Missing case identifier, category or question")
        for key in ("expected_answer_concepts", "required_claims", "prohibited_claims"):
            if not isinstance(case[key], list) or not case[key] or not all(
                    isinstance(s, str) and all(p.strip() for p in s.split("|")) for s in case[key]):
                raise ValueError("Missing evaluation criteria")
        docs = case["expected_relevant_document_ids"]
        if (case["evaluation_id"] in seen or case["expected_response_status"] not in STATUSES
                or case["expected_human_review_required"] is not True or case["max_latency_ms"] <= 0
                or len(docs) != len(set(docs)) or set(docs) != case["expected_sections"].keys()
                or case["expected_verified_current_upgrade_target"] is not None):
            raise ValueError("Invalid or duplicate golden case")
        seen.add(case["evaluation_id"])
        finding = rag.sample(case["finding_id"])
        pkg = case["expected_package"]
        if pkg and (pkg["cve_id"] not in docs or not pkg["affected_range"] or not pkg["ecosystem"]
                    or pkg["name"] != finding["component_name"] or pkg["installed_version"] != finding["current_version"]):
            raise ValueError("Golden package and finding disagree")
        if case["expected_historical_patched_version"] and not pkg:
            raise ValueError("Historical patch without package")
    return cases


def package_match(pkg, hit):
    # Prompt records carry the vetted role, retrieval records carry chunk_type.
    return (hit.get("chunk_type", hit.get("role")) == "package" and hit["document_id"] == pkg["cve_id"]
            and hit["cve_ids"] == [pkg["cve_id"]] and hit["package_name"] == pkg["name"]
            and applicability.ecosystem(hit["ecosystem"]) == applicability.ecosystem(pkg["ecosystem"])
            and "".join(hit["affected_version_range"].split()) == "".join(pkg["affected_range"].split()))


def relevant(case, hit):
    sections = case["expected_sections"].get(hit["document_id"], [])
    if "package" in sections:
        return package_match(case["expected_package"], hit)
    return hit["section_title"] in sections


def retrieval_metrics(case, hits):
    # Distinct source documents prevent multiple sections from inflating document recall.
    expected = set(case["expected_relevant_document_ids"])
    if not expected:
        return {"recall_at_5": None, "precision_at_5": None, "reciprocal_rank": None,
                "scoped_hit_at_5": None}
    docs = list(dict.fromkeys(h["document_id"] for h in hits))
    count = len(expected.intersection(docs[:5]))
    rank = next((i for i, key in enumerate(docs, 1) if key in expected), None)
    return dict(recall_at_5=count/len(expected), precision_at_5=count/5,
                reciprocal_rank=1/rank if rank else 0,
                scoped_hit_at_5=any(relevant(case, h) for h in hits[:5]))


def coverage(case, hits):
    docs = set(case["expected_relevant_document_ids"])
    found = {h["document_id"] for h in hits if relevant(case, h)}
    return dict(matched_documents=sorted(found), missing_documents=sorted(docs-found),
                coverage=len(found)/len(docs) if docs else None)


def answer_metrics(case, result, supplied):
    """Literal signals for review, never a semantic judgment of technical correctness."""
    if result.get("status") not in STATUSES:
        return None
    steps = result["recommendations"] + result["validation_steps"]
    text = " ".join([result["applicability_assessment"], *result["limitations"], *result["warnings"],
                     *(s["passage"] for s in steps), "historical patch " + result["historical_patched_version"]
                     if result["historical_patched_version"] else ""]).casefold()

    def matches(term):
        return any(part.strip().casefold() in text for part in term.split("|"))

    evidence = {h["evidence_id"]: h for h in supplied}
    cited = {c["evidence_id"] for c in result["citations"]}
    used = {s["evidence_id"] for s in steps}
    if result["applicability_id"]:
        used.add(result["applicability_id"])
    supported = (cited == used and all(c["evidence_id"] in evidence and all(
        c[k] == evidence[c["evidence_id"]][k] for k in ("chunk_id", "document_id", "source_url"))
        for c in result["citations"]) and all(s["evidence_id"] in evidence and
        rag.passage(evidence[s["evidence_id"]]) == (field, s["passage"])
        for field in ("recommendations", "validation_steps") for s in result[field]))
    if result["status"] != rag.INSUFFICIENT:
        supported = supported and bool(steps and cited and result["applicability_id"])
    primary = evidence.get(result["applicability_id"])
    return dict(status_match=result["status"] == case["expected_response_status"],
                primary_package_match=(package_match(case["expected_package"], primary)
                                       if primary and case["expected_package"] else None),
                human_review_match=result["human_review_required"] is case["expected_human_review_required"],
                historical_patch_match=result["historical_patched_version"] == case["expected_historical_patched_version"],
                upgrade_target_match=result["verified_current_upgrade_target"] == case["expected_verified_current_upgrade_target"],
                citations_supported=supported if cited or steps or result["status"] != rag.INSUFFICIENT else None,
                missing_concepts=[s for s in case["expected_answer_concepts"] if not matches(s)],
                missing_required_claims=[s for s in case["required_claims"] if not matches(s)],
                prohibited_claim_hits=[s for s in case["prohibited_claims"] if matches(s)])


def execute(case, live):
    rounds, supplied = [], []

    def capture(stage, records):
        if stage == "retrieval":
            rounds.append(records)
        elif stage == "generation":
            supplied.extend(records)

    start = time.perf_counter()
    state = graph.run(case["finding_id"], case["question"], live=live, observe=capture)
    elapsed = (time.perf_counter() - start) * 1000
    result = state["final_response"]
    failure = result.get("failure_kind")
    error = failure if failure not in (None, rag.INSUFFICIENT) else None
    return dict(retrieval_rounds=rounds, retrieved_candidates=state["candidates"],
                applicable_evidence=state["evidence"], generation_evidence=supplied,
                final_response=result, sufficiency=state["sufficiency"], trace=state["trace"],
                retry_count=state["retry_count"], failure_reason=state["failure_reason"],
                error=error, latency_ms=round(elapsed, 3))


def evaluate(case, *, live=False):
    record = execute(case, live)
    rounds = record["retrieval_rounds"]
    applicable = record["applicable_evidence"]
    supplied = record["generation_evidence"]
    answer = record["final_response"]
    metrics = retrieval_metrics(case, rounds[0] if rounds else [])
    metrics["applicability"] = coverage(case, applicable)
    pkg = case["expected_package"]
    metrics["applicable_package_match"] = any(package_match(pkg, h) for h in applicable) if pkg else None
    metrics["generation"] = coverage(case, supplied) if supplied else None
    metrics["within_latency"] = record["latency_ms"] <= case["max_latency_ms"]
    metrics["answer"] = None if record["error"] else answer_metrics(case, answer, supplied)
    metrics["deterministic"] = None
    if not live and not record["error"]:
        replay = execute(case, False)
        metrics["deterministic"] = all(record[k] == replay[k] for k in record if k not in ("latency_ms", "trace"))
        metrics["deterministic"] &= [(e["node"], e["route"]) for e in record["trace"]] == [
            (e["node"], e["route"]) for e in replay["trace"]]
    expected_block = case["expected_response_status"] == rag.INSUFFICIENT
    metrics["route_match"] = None if record["error"] else (
        (record["sufficiency"] in ("blocked", "missing")) == expected_block)
    expected_tier = {rag.AVAILABLE: "sufficient", rag.CONDITIONAL: "partial", rag.INSUFFICIENT: "blocked"}
    tier = "blocked" if record["sufficiency"] == "missing" else record["sufficiency"]
    metrics["tier_match"] = None if record["error"] else tier == expected_tier[case["expected_response_status"]]
    return dict(evaluation_id=case["evaluation_id"], finding_id=case["finding_id"], category=case["category"],
                expected_status=case["expected_response_status"], metrics=metrics, **record)


def summarize(records):
    def mean(values):
        values = [v for v in values if v is not None]
        return {"mean": round(statistics.mean(values), 4) if values else None, "n": len(values)}

    scores = [r["metrics"] for r in records]
    answers = [m["answer"] for m in scores if m["answer"] is not None]
    latency = sorted(r["latency_ms"] for r in records)
    return dict(cases=len(records), errors=sum(bool(r["error"]) for r in records),
                route_mismatches=[r["evaluation_id"] for r in records if r["metrics"]["route_match"] is False],
                tier_mismatches=[r["evaluation_id"] for r in records if r["metrics"]["tier_match"] is False],
                generation_attempts=sum(bool(r["generation_evidence"]) for r in records),
                latency_median_ms=statistics.median(latency),
                status_evaluated=len(answers), latency_p95_ms=latency[math.ceil(len(latency)*0.95)-1],
                applicable_coverage=mean(m["applicability"]["coverage"] for m in scores),
                **{k: mean(m[k] for m in scores) for k in ("recall_at_5", "precision_at_5",
                   "reciprocal_rank", "scoped_hit_at_5", "route_match", "tier_match",
                   "applicable_package_match", "deterministic", "within_latency")},
                **{k: mean(a[k] for a in answers) for k in ("status_match", "citations_supported",
                   "human_review_match", "historical_patch_match", "upgrade_target_match", "primary_package_match")})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Authorize paid OpenAI and OpenRouter calls")
    parser.add_argument("--case", action="append", help="Run one evaluation ID, repeat for a subset")
    args = parser.parse_args()
    cases = load_cases()
    if args.case:
        cases = [c for c in cases if c["evaluation_id"] in args.case]
        if len(cases) != len(set(args.case)):
            parser.error("Unknown evaluation ID")
    if args.live and not all(os.getenv(k, "").strip() for k in ("OPENAI_API_KEY", "OPENROUTER_API_KEY")):
        parser.error("Live evaluation requires OPENAI_API_KEY and OPENROUTER_API_KEY")
    mode = "live" if args.live else "offline"
    started = datetime.now(timezone.utc)
    folder = ROOT / "reports" / (started.strftime("%Y%m%dT%H%M%S%fZ") + "-" + mode)
    records = []
    for case in cases:
        record = evaluate(case, live=args.live)
        records.append(record)
        advisories.write_atomic(folder / (case["evaluation_id"] + ".json"),
                                json.dumps(record, ensure_ascii=False, indent=2).encode())
    summary = dict(mode=mode, started_at=started.isoformat(), dataset_sha256=advisories.checksum(DATASET.read_bytes()),
                   model=os.getenv("OPENROUTER_MODEL", openrouter.DEFAULT_MODEL) if args.live else None,
                   ids=[r["evaluation_id"] for r in records], **summarize(records))
    output = json.dumps(summary, indent=2)
    advisories.write_atomic(folder / "summary.json", output.encode())
    print(output)
    print(folder.relative_to(ROOT.parent.parent))
    return int(bool(summary["errors"]))


if __name__ == "__main__":
    raise SystemExit(main())
