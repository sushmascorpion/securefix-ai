"""In-memory LangGraph orchestration. The CLI defaults to a local sparse preview."""
import argparse
import json
import os
from collections.abc import Callable
from time import perf_counter
from typing import Literal, TypedDict

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context

from . import applicability, openrouter, rag, retrieval

MAX_REFINEMENTS = 2


class Event(TypedDict):
    node: str
    route: str
    elapsed_ms: float
    retries: int
    candidates: int
    applicable: int


class State(TypedDict, total=False):
    observe: Callable[[str, list[dict]], None]
    finding_id: str
    question: str
    live: bool
    context: dict
    original_query: str
    refined_queries: list[str]
    candidates: list[dict]
    evidence: list[dict]
    sufficiency: Literal["unchecked", "sufficient", "partial", "missing", "blocked"]
    retry_count: int
    generation_result: dict | None
    validation_result: dict | None
    final_response: dict
    trace: list[Event]
    route: str
    failure_reason: str | None
    failure_kind: str
    message: str


def load_context(state):
    ctx = applicability.context(rag.sample(state["finding_id"]))
    return {"context": ctx, "original_query": rag.retrieval_query(ctx, state["question"])}, "retrieve"


def retrieve(state):
    query = (state["refined_queries"] or [state["original_query"]])[-1]
    hits = retrieval.retrieve(query, mode="hybrid" if state["live"] else "sparse", k=30)
    if observe := state.get("observe"):
        observe("retrieval", hits)
    # Keep primary evidence across retries, without mixing published versions.
    combined = state["candidates"] + hits
    if len({h.get("index_version") for h in combined}) > 1:
        raise ValueError("Index changed during retrieval")
    candidates = {h["chunk_id"]: h for h in combined}
    return {"candidates": list(candidates.values())}, "evaluate"


def evaluate(state):
    ctx = state["context"]
    evidence, reason = applicability.evaluate(ctx, state["candidates"])
    update = dict(evidence=evidence)
    if reason and not isinstance(reason, applicability.RetrievalGap):
        update.update(sufficiency="blocked", failure_reason="APPLICABILITY_FAILED", message=reason)
        return update, "finalize"
    if reason or not rag.has_guidance(ctx, evidence):
        update.update(sufficiency="missing")
        if state["retry_count"] < MAX_REFINEMENTS:
            return update, "refine"
        update.update(failure_reason="RETRIEVAL_EXHAUSTED",
                      message=reason or "Obtain applicable remediation guidance for this technology.")
        return update, "finalize"
    partial = (ctx["finding"]["scan_type"] == "SCA"
               or not any(h["role"] == "guide" for h in evidence)
               or not any("validation_ids" in rag.eligible(h) for h in evidence))
    update.update(sufficiency="partial" if partial else "sufficient")
    return update, "generate" if state["live"] else "finalize"


def refine(state):
    ctx = state["context"]
    f, profile = ctx["finding"], ctx["profile"]
    identifiers = [f[k] for k in ("cve_id", "cwe_id", "component_name", "ecosystem", "current_version")]
    if f["scan_type"] == "SCA":
        focus = ("affected range historical first patch package",
                 "dependency implementation review compatibility checks " + profile["runtime"])
    else:
        focus = ("weakness definition controls review questions",
                 "implementation review compatibility checks " + profile["framework"])
    query = " ".join(filter(None, [*identifiers, f["title"], profile["language"], focus[state["retry_count"]]]))
    return dict(refined_queries=state["refined_queries"] + [query],
                retry_count=state["retry_count"] + 1), "retrieve"


def generate(state):
    evidence = state["evidence"]
    messages = rag.messages(state["context"], state["question"], evidence)
    contract = rag.schema(evidence)
    if observe := state.get("observe"):
        observe("generation", json.loads(messages[1]["content"])["evidence"])
    plan = openrouter.complete(messages, contract)
    return {"generation_result": plan}, "validate"


def validate(state):
    result = rag.validate(state["generation_result"], state["context"], state["evidence"])
    update = dict(validation_result=result)
    if result["status"] == rag.INSUFFICIENT:
        update["failure_reason"] = "MODEL_ABSTAINED"
    return update, "finalize"


def finalize(state):
    if state.get("validation_result"):
        result = dict(state["validation_result"])
    elif state.get("failure_reason"):
        result = rag.response(state.get("context", {"finding": {}}), state["evidence"], state["message"])
    else:
        # A preview makes no assertion that a recommendation was generated.
        result = dict(mode="offline_sparse_preview", human_review_required=True,
                      evidence=[dict(document_id=h["document_id"], evidence_id=h["evidence_id"],
                                     eligible_for=rag.eligible(h)) for h in state["evidence"]])
    if state["failure_reason"]:
        result["failure_kind"] = state.get("failure_kind", rag.INSUFFICIENT)
    return {"final_response": result}, END


def traced(node):
    def execute(state):
        start = perf_counter()
        try:
            update, route = node(state)
        except Exception as exc:
            kind, code, message = rag.failure(exc)
            update = dict(failure_reason=code, failure_kind=kind, message=message, generation_result=None)
            route = "finalize"
        after = {**state, **update}
        event = Event(node=node.__name__, route=route, elapsed_ms=round((perf_counter()-start)*1000, 3),
                      retries=after["retry_count"], candidates=len(after["candidates"]),
                      applicable=len(after["evidence"]))
        return dict(update, trace=state["trace"] + [event], route=route)
    return execute


def compile_graph():
    builder = StateGraph(State)
    for node in (load_context, retrieve, evaluate, refine, generate, validate, finalize):
        builder.add_node(node.__name__, traced(node))
    builder.add_edge(START, "load_context")
    for name, routes in {
        "load_context": ["retrieve", "finalize"], "retrieve": ["evaluate", "finalize"],
        "evaluate": ["generate", "refine", "finalize"], "refine": ["retrieve", "finalize"],
        "generate": ["validate", "finalize"], "validate": ["finalize"],
    }.items():
        builder.add_conditional_edges(name, lambda state: state["route"], routes)
    builder.add_edge("finalize", END)
    return builder.compile()


_WORKFLOW = compile_graph()


def run(finding_id: str, question: str, *, live: bool = False, observe=None) -> State:
    """Return transient application state. Only final_response and trace are for display."""
    initial = State(finding_id=finding_id, question=question, live=live, retry_count=0,
                    candidates=[], refined_queries=[], evidence=[], trace=[], sufficiency="unchecked",
                    failure_reason=None, validation_result=None, generation_result=None)
    if observe is not None:
        initial["observe"] = observe
    with tracing_context(enabled=False):
        return _WORKFLOW.invoke(initial)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("finding_id")
    parser.add_argument("question")
    parser.add_argument("--live", action="store_true", help="Authorize paid hybrid queries and generation")
    args = parser.parse_args()
    if args.live and not all(os.getenv(k, "").strip() for k in ("OPENAI_API_KEY", "OPENROUTER_API_KEY")):
        parser.error("Live mode requires OPENAI_API_KEY and OPENROUTER_API_KEY.")
    state = run(args.finding_id, args.question, live=args.live)
    print(json.dumps({k: state[k] for k in ("final_response", "sufficiency", "retry_count",
                                           "failure_reason", "trace")}, indent=2))


if __name__ == "__main__":
    main()
