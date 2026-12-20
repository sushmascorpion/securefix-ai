"""Read-only Streamlit view of the LangGraph assistant for curated findings."""
import os
from time import perf_counter
from urllib.parse import urlsplit

import streamlit as st

from . import applicability, rag


STATUS = {
    rag.AVAILABLE: ("Recommendation available", "green", ":material/check_circle:"),
    rag.CONDITIONAL: ("Conditional recommendation", "orange", ":material/info:"),
    rag.INSUFFICIENT: ("Insufficient evidence", "red", ":material/block:"),
}
ERRORS = {
    "api_failure": "Provider unavailable. Check the API configuration and service availability before retrying.",
    "invalid_model_output": "The response failed evidence validation. No recommendation was accepted.",
    "internal_error": "The assistant could not complete this request. Check the local index and source files.",
}
NODES = {"load_context": "Load context", "retrieve": "Retrieve", "evaluate": "Check evidence",
         "refine": "Refine query", "generate": "Generate", "validate": "Validate",
         "finalize": "Finalize", "__end__": "End"}

STYLE = """<style>
.st-key-remediation_assistant {
    background: linear-gradient(115deg, #edf4ff, #fff 65%) no-repeat, #fff;
    background-size: 100% 8.5rem;
    border: 1px solid #cbdaf1; border-top: 3px solid #245bd6;
    border-radius: 14px; padding: 1.25rem;
    box-shadow: 0 4px 14px #16376208;
}
.st-key-remediation_assistant [data-testid="stText"] {
    font-family: inherit; font-size: .96rem; line-height: 1.55; color: #243d5e;
}
.st-key-remediation_assistant textarea {
    background: white; border: 1px solid #cbdaf1; border-radius: 8px;
}
.st-key-remediation_assistant hr { margin: .25rem 0; border-color: #dde7f5; }
.st-key-remediation_assistant [data-testid="stBaseButton-tertiary"] {
    border-radius: 18px; color: #204d9c; background: #eff5ff; padding: .3rem .8rem;
}
.st-key-remediation_assistant [data-testid="stBaseButton-tertiary"]:hover {
    background: #dceaff;
}
</style>"""


def supported_context(item):
    # The graph reloads the CSV by ID. Never let an unrelated import borrow its identity.
    try:
        row = rag.sample(item["finding_id"])
        row["cvss_score"] = float(row["cvss_score"])
        if all(item.get(k) == v for k, v in row.items()):
            return applicability.context(row)
    except (OSError, KeyError, ValueError):
        pass
    return None


def questions(ctx):
    f, profile = ctx["finding"], ctx["profile"]
    if f["scan_type"] == "SCA":
        package = f"{f['component_name']} {f['current_version']}"
        return {
            "Assess exposure": f"Does {f['cve_id']} apply to {package} in {f['ecosystem']}?",
            "Review patches": f"What historical patch is documented for {package}? Is a current target verified?",
            "Plan validation": f"How should we validate a dependency change for {package}?",
        }
    subject = f"{f['title']} ({f['cwe_id']})"
    return {
        "Remediation steps": f"How should we address {subject} in {profile['language']} with {profile['framework']}?",
        "Review controls": f"Which controls apply to {subject} in this {profile['framework']} application?",
        "Plan validation": f"How should we validate the fix for {subject} in {profile['language']}?",
    }


def show_context(item, ctx):
    f, p = ctx["finding"], ctx["profile"]
    with st.container(horizontal=True, vertical_alignment="center"):
        st.badge(item["finding_id"], color="blue")
        st.badge(f["scan_type"], color="gray")
        for identifier in (f["cve_id"], f["cwe_id"]):
            if identifier:
                st.badge(identifier, color="violet")
        title = f["title"].removeprefix(f["cve_id"] + " - ")
        st.markdown(f"**{item['application']}** · {title}")
    details = [p["language"], p["framework"], f["ecosystem"]]
    if f["component_name"]:
        details += [f"Package {f['component_name']}", f"Installed {f['current_version']}"]
    st.caption("   /   ".join(details))


def trace_panel(saved):
    events = saved["trace"]
    with st.expander("LangGraph execution trace", icon=":material/account_tree:"):
        st.caption(f"Total elapsed {saved['elapsed']:.2f} s   ·   {saved['retry_count']} retrieval refinements"
                   f"   ·   {len(events)} nodes executed   ·   Counts are cumulative across searches.")
        if events:
            st.dataframe([{
                "Step": i, "Node": NODES[event["node"]], "Next": NODES[event["route"]],
                "Refinements": event["retries"], "Retrieved": event["candidates"],
                "Applicable": event["applicable"], "Time (ms)": round(event["elapsed_ms"], 2),
            } for i, event in enumerate(events, 1)], hide_index=True, width="stretch")
        if saved["failure_reason"]:
            st.text(saved["failure_reason"])


def show_steps(title, steps):
    st.markdown(f"**{title}**")
    if not steps:
        st.caption("No supported steps were returned.")
    for i, step in enumerate(steps, 1):
        st.text(f"{i}.  {step['passage']}  [{step['evidence_id']}]")


def show_source(citation):
    label = f"{citation['evidence_id']} · {citation['document_id']} · {citation['section_title']}"
    url = citation["source_url"]
    try:
        parsed = urlsplit(url or "")
        valid = parsed.scheme == "https" and parsed.hostname and not parsed.username
    except ValueError:
        valid = False
    if valid:
        st.link_button(label, url, icon=":material/open_in_new:", key="source-" + citation["chunk_id"])
    else:
        st.text(label)


def show_result(saved, question, sca):
    st.divider()
    if saved["question"] != question:
        st.caption("Showing the previous result. Generate again to answer the edited question.")
        st.text(saved["question"])
    result = saved["final_response"]
    error = ERRORS.get(result.get("failure_kind"))
    if error:
        st.error(error, icon=":material/error:")
        trace_panel(saved)
        return
    label, color, icon = STATUS[result["status"]]
    with st.container(horizontal=True, vertical_alignment="center"):
        st.badge(label, color=color, icon=icon)
        st.caption(f"{len(result['citations'])} citations · {saved['elapsed']:.2f} s")
    st.text(result["vulnerability_summary"])
    st.markdown("**Applicability assessment**")
    st.text(result["applicability_assessment"])
    if sca:
        historical, target = st.columns(2)
        historical.caption("Historical patched version")
        historical.text(result["historical_patched_version"] or "Not established")
        target.caption("Verified current upgrade target")
        target.text(result["verified_current_upgrade_target"] or "Not verified")
    if result["status"] != rag.INSUFFICIENT:
        left, right = st.columns(2, gap="large")
        with left:
            show_steps("Remediation recommendations", result["recommendations"])
        with right:
            show_steps("Validation steps", result["validation_steps"])
    notes = dict.fromkeys(result["limitations"] + result["warnings"])
    notes.pop(result["applicability_assessment"], None)
    if notes:
        st.markdown("**Limitations and warnings**")
        for note in notes:
            st.text("• " + note)
    if result["citations"]:
        st.markdown("**Cited evidence**")
        with st.container(horizontal=True):
            for citation in result["citations"]:
                show_source(citation)
    trace_panel(saved)


def execute(fid, question):
    from . import graph

    start = perf_counter()
    state = graph.run(fid, question, live=True)
    # Never retain the full graph state, prompts or raw model selections in Streamlit.
    return dict(question=question, elapsed=perf_counter()-start,
                **{k: state[k] for k in ("final_response", "trace", "retry_count", "failure_reason")})


def assistant(item):
    ctx = supported_context(item)
    if not ctx:
        st.caption("The AI assistant is available only for matching SecureFix V2 sample records.")
        return
    fid = item["finding_id"]
    results = st.session_state.setdefault("assistant_results", {})
    key = f"assistant_question_{fid}"
    options = questions(ctx)
    st.html(STYLE)
    with st.container(key="remediation_assistant"):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.subheader("AI Remediation Assistant", width="content")
            st.badge("Human review required", icon=":material/verified_user:", color="orange")
        show_context(item, ctx)
        st.divider()
        with st.container(horizontal=True, vertical_alignment="center"):
            st.caption("Suggested questions", width="content")
            for label, text in options.items():
                if st.button(label, key=f"{fid}-{label}", help=text, type="tertiary"):
                    st.session_state[key] = text
        if key not in st.session_state:
            st.session_state[key] = results.get(fid, {}).get("question", next(iter(options.values())))
        question = st.text_area("Question for the assistant", key=key, max_chars=800, height=92).strip()
        missing = [name for name in ("OPENAI_API_KEY", "OPENROUTER_API_KEY") if not os.getenv(name, "").strip()]
        if missing:
            st.info("Generation unavailable. Set " + " and ".join(missing) +
                    " in the Streamlit environment and restart the app. Rule-based guidance remains available.")
        action, disclosure = st.columns([2, 3], vertical_alignment="center")
        disclosure.caption("Uses OpenAI and OpenRouter on request. API charges may apply. "
                           "Use synthetic data only. No code or workflow changes are made.")
        if action.button("Generate AI Recommendation", type="primary", icon=":material/auto_awesome:",
                         key=f"generate-{fid}", disabled=bool(missing) or not question, width="stretch"):
            try:
                with st.spinner("Checking evidence and preparing a recommendation…", show_time=True):
                    results[fid] = execute(fid, question)
            except Exception:
                results.pop(fid, None)
                st.error("The assistant is unavailable. Check the local installation and provider settings.")
                return
        if fid in results:
            show_result(results[fid], question, item["scan_type"] == "SCA")
