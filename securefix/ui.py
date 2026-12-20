import csv
from dataclasses import asdict
from datetime import date
import pandas as pd
import plotly.express as px
import streamlit as st
from . import workflow
from .analytics import summary
from .models import LEVELS, APPS
from .risk import breakdown
from .scanners import CsvAdapter
from .storage import DB, technology_profiles
from .technology import resolve

PAGES = ["Command Center", "Scan Center", "Remediation Workbench",
         "Validation Center", "Agent Activity Center"]
COLORS = dict(zip(LEVELS, ["#C62F4C", "#EB792D", "#E8BA42", "#3675D6"]))
FIELDS = ["finding_id","application","title","severity","risk","priority","status","scan_type"]


def navigation():
    st.markdown("""<style>
    .block-container{padding-top:3.6rem;max-width:1550px}
    [data-testid=stMetric],[data-testid=stVerticalBlockBorderWrapper]{
    background:white;border:1px solid #DFE6F0;border-radius:14px;padding:14px}
    [data-testid=stMetricValue]{font-weight:650;font-size:1.7rem}
    h1,h2,h3{letter-spacing:-.035em}
    </style>""", unsafe_allow_html=True)
    with st.sidebar:
        st.header("◈  SecureFix AI")
        st.caption("REMEDIATION FACTORY   /   v0.2.0")
        st.divider()
        if dest := st.session_state.pop("dest", None):
            st.session_state.page = dest
        page = st.radio("Workspace", PAGES, key="page")
        st.divider()
        st.write("●  Local demo")
        st.caption("Synthetic data only · AI on request for V2 findings\n\nAll validation is simulated.")
    st.caption("SECUREFIX AI    /    SYNTHETIC PORTFOLIO")
    st.title(page)
    return page


def refresh(message, dest=None, fid=None):
    st.session_state.notice = message
    if dest:
        st.session_state.dest = dest
        st.session_state.focus_id = fid
    st.rerun()


def metrics(values):
    for col, (key, value) in zip(st.columns(len(values)), values.items()):
        col.metric(key, value)


def chart(fig):
    fig.update_layout(height=320, margin=dict(l=8,r=8,t=12,b=8),
                      legend=dict(orientation="h", y=-.2), paper_bgcolor="white",
                      plot_bgcolor="white", font_color="#253E60")
    st.plotly_chart(fig, width="stretch", config={"displayModeBar":False})


def dashboard(frame):
    st.caption("Severity counts include all matching records. Outstanding risk excludes validated and accepted findings.")
    filters = ["application","severity","scan_type","status","priority","team"]
    if st.button("Reset filters"):
        for key in filters:
            st.session_state.pop("filter_"+key, None)
    subset = frame
    for col, key in zip(st.columns(6), filters):
        choices = col.multiselect(key.replace("_"," ").title(), sorted(frame[key].unique()),
                                  key="filter_"+key, placeholder="All")
        if choices:
            subset = subset[subset[key].isin(choices)]
    metrics({"Total":len(subset), **{l:int((subset.severity==l).sum()) for l in LEVELS}})
    if subset.empty:
        st.info("No matching findings. Clear a filter to expand the selection.")
        return
    active = subset[subset.outstanding]
    left, right = st.columns([2,3])
    with left.container(border=True):
        st.subheader("Severity distribution")
        chart(px.pie(subset, names="severity", color="severity", color_discrete_map=COLORS,
                     hole=.63).update_traces(textinfo="label+percent", showlegend=False))
    with right.container(border=True):
        st.subheader("Outstanding risk by application")
        if active.empty:
            st.info("No outstanding risk in this selection.")
        else:
            grouped = active.groupby(["application","severity"]).agg(
                points=("risk","sum"), findings=("risk","size")).reset_index()
            chart(px.bar(grouped, x="points", y="application", color="severity",
                         hover_data=["findings"], color_discrete_map=COLORS,
                         category_orders={"severity":list(LEVELS)}, orientation="h")
                  .update_yaxes(title=None, categoryorder="total ascending"))
    stats = summary(subset)
    metrics({**stats,"Mean open risk":round(active.risk.mean(),1) if len(active) else "—"})
    rate = stats["Validated"]/len(subset)
    st.progress(rate, text=f"{rate:.1%} validated in simulation")
    a,b = st.columns(2)
    with a:
        st.subheader("Workflow status")
        chart(px.histogram(subset, y="status", color_discrete_sequence=["#2465CF"]))
    with b:
        st.subheader("Scan coverage")
        chart(px.histogram(subset, x="scan_type", color_discrete_sequence=["#148780"]))
    st.subheader("Findings by priority")
    selected = st.dataframe(subset[FIELDS], hide_index=True, on_select="rerun",
                            selection_mode="single-row", width="stretch").selection.rows
    if selected and st.button("Investigate selected finding", type="primary"):
        refresh("Finding selected", PAGES[2], subset.iloc[selected[0]].finding_id)


def scans(frame, history):
    a,b = st.columns([2,3])
    with a.container(border=True):
        st.subheader("Synthetic portfolio")
        st.write("100 findings · 10 applications · 60 SAST / 40 SCA")
        st.caption("Reset replaces all imports, decisions and activity with the sample dataset.")
        confirm = st.checkbox("Discard current demo data")
        if st.button("Reset to sample data", disabled=not confirm):
            workflow.initialize(reset=True)
            st.session_state.clear()
            refresh("Sample restored", PAGES[1])
        st.caption("Bandit, pip-audit and Checkmarx integrations are planned.")
    with b.container(border=True):
        st.subheader("Import synthetic findings")
        st.download_button("Download CSV template", (DB.parent/"upload_template.csv").read_bytes(),
                           "template.csv", "text/csv")
        upload = st.file_uploader("UTF-8 CSV · up to 5 MB", type="csv", key=f"file{len(frame)}")
        if upload:
            try:
                items = CsvAdapter(upload.getvalue()).read()
                if set(frame.finding_id).intersection(x.finding_id for x in items):
                    raise ValueError("IDs already exist. Use unique finding IDs.")
                st.dataframe([asdict(x) for x in items[:10]], hide_index=True)
                ok = st.checkbox("I confirm all records are synthetic", key=f"confirm{len(frame)}")
                if st.button(f"Import {len(items)} records", disabled=not ok, type="primary"):
                    workflow.ingest(items)
                    refresh("Import complete")
            except (ValueError, csv.Error) as error:
                st.error(str(error))
    st.subheader("Import history")
    st.dataframe(history["scans"], hide_index=True)


def choose(frame, key):
    options = {r.finding_id:f"{r.finding_id}  ·  {r.application}  ·  {r.title}  ·  {r.status}"
               for r in frame.itertuples()}
    focus = st.session_state.pop("focus_id", None)
    if focus in options:
        st.session_state[key] = focus
    fid = st.selectbox("Finding", list(options), format_func=options.get, key=key)
    return frame[frame.finding_id == fid].iloc[0].to_dict()


def workbench(frame, recommendations, history):
    a,b,c = st.columns([2,1,1])
    query = a.text_input("Search by ID, application or title")
    if st.session_state.pop("clear_state_filter", False):
        st.session_state.work_state = "All"
    state = b.selectbox("Workflow", ["All", *workflow.STATES], key="work_state")
    level = c.selectbox("Severity", ["All", *LEVELS])
    if query:
        frame = frame[(frame.finding_id+" "+frame.application+" "+frame.title)
                      .str.contains(query, case=False, regex=False)]
    if state != "All":
        frame = frame[frame.status == state]
    if level != "All":
        frame = frame[frame.severity == level]
    if frame.empty:
        st.info("No matches. Adjust search or workflow filters.")
        return
    item = choose(frame, "investigate")
    fid, status = item["finding_id"], item["status"]
    rec = recommendations[fid]
    metrics({"Severity":item["severity"], "Priority":item["priority"],
             "Risk":f"{item['risk']}/100", "Status":status})
    if fid.startswith("V2-"):
        from .assistant_ui import assistant
        assistant(item)
    left,right = st.columns([3,2])
    with left.container(border=True):
        st.subheader("Technology context")
        context = resolve(item, technology_profiles())
        profile = context.profile
        if profile:
            st.caption("Synthetic application profile")
            st.write(f"**{profile.language}** · {profile.runtime} · {profile.framework} · {profile.ecosystem}")
            st.write("AWS integration · " + (profile.aws_sdk or "None recorded"))
            if context.mismatch:
                st.info(f"The sample path suggests {context.source_hint}. The application profile "
                        "describes the overall stack. Confirm the module language before remediation.")
            if item["scan_type"] == "SCA":
                st.caption("Package ecosystem and SDK applicability to this dependency are unverified.")
        else:
            st.caption("No application profile available.")
        st.divider()
        st.subheader("Investigation")
        st.text(item["title"])
        st.text(item["description"] or item["category"])
        st.caption(f"{item['team']} · {item['scan_type']} · Discovered {item['discovered_at']}")
        info = {k:item[k] for k in ["file_path","line_number","component_name","current_version",
                                    "fixed_version","cwe_id"] if item[k]}
        if info:
            st.json(info)
        st.divider()
        st.subheader("Recommended action")
        st.caption(f"{rec['source_type']} · {rec['rule_id']} · {rec['human_review_status']}")
        st.write(rec["guidance"])
        with st.expander("Evidence and provenance"):
            st.json(rec)
    with right.container(border=True):
        st.subheader("Risk breakdown")
        st.caption(f"CVSS {item['cvss_score']} · {item['criticality']} application · "
                   + ("Internet exposed" if item["exposed"] else "Internal"))
        st.table(pd.Series(breakdown(item, date.today()), name="Points").to_frame())
        st.caption("Rounded sum · Severity is displayed separately.")
        st.subheader("Human decision")
        if fid.startswith("V2-"):
            st.caption("Decisions apply to the rule-based recommendation. AI suggestions are for review only.")
        actions = workflow.ACTIONS[status]
        if actions:
            reviewer = st.text_input("Demo reviewer", max_chars=60)
            comment = st.text_input("Decision note (required for rejection or risk acceptance)",
                                    key=f"note-{fid}-{item['revision']}", max_chars=500) if any(
                                        x in workflow.DECISIONS for x in actions) else ""
            for i,action in enumerate(actions):
                if st.button(action, type="secondary" if i else "primary",
                             key=f"{fid}-{item['revision']}-{action}"):
                    try:
                        workflow.change(fid, item["revision"], action, reviewer, comment)
                        st.session_state.clear_state_filter = True
                        st.session_state.focus_id = fid
                        refresh("Updated to "+actions[action])
                    except ValueError as exc:
                        st.error(str(exc))
        elif st.button("Open simulated validation", type="primary"):
            refresh("Ready for simulation", PAGES[3], fid)
    for table in ["approvals","validations","events"]:
        with st.expander("Simulated validations" if table=="validations" else table.title()):
            st.dataframe([r for r in history[table] if r["finding"]==fid], hide_index=True)


def validation(frame, history):
    st.warning("Simulation only. No build, test suite or scanner runs. These results provide no security verification.")
    eligible = frame[frame.status=="Remediated"]
    runs = history["validations"]
    passed = sum(r["rescan"]=="Pass" for r in runs)
    metrics({"Awaiting simulation":len(eligible), "Simulated passes":passed,
             "Simulated failures":len(runs)-passed})
    if len(eligible):
        item = choose(eligible, "simulate")
        scenario = st.radio("Scenario", list(workflow.SCENARIOS), horizontal=True)
        if st.button("Run simulated validation", type="primary",
                     key=f"run-{item['finding_id']}-{item['revision']}"):
            try:
                workflow.change(item["finding_id"], item["revision"], scenario)
                refresh("Simulation recorded for "+item["finding_id"])
            except ValueError as exc:
                st.error(str(exc))
    else:
        st.info("Record remediation in the workbench to enable a simulation.")
    if runs:
        r = runs[0]
        st.subheader("Latest simulation · "+r["finding"])
        metrics({k.title():r[k] for k in ["build","tests","rescan"]})
        st.caption("Portfolio changes for this simulated run")
        st.table(pd.DataFrame({"Before":[r["before_count"],r["critical_before"],r["validated_before"]],
                               "After":[r["after_count"],r["critical_after"],r["validated_after"]]},
                              index=["Outstanding","Outstanding critical","Validated in simulation"]))
        st.subheader("Simulation history")
        st.dataframe(runs, hide_index=True)


def activity(history):
    st.info("This history records local services, human decisions and simulations. AI suggestions stay in the Workbench session. Seed entries are sample history.")
    events = pd.DataFrame(history["events"])
    metrics({"Events":len(events), "Rule recommendations":int(events["mode"].str.endswith("Rules").sum()),
             "Review decisions":len(history["approvals"]), "Simulation runs":len(history["validations"])})
    a,b = st.columns(2)
    mode = a.multiselect("Execution mode", sorted(events["mode"].unique()))
    query = b.text_input("Filter by finding ID")
    if mode:
        events = events[events["mode"].isin(mode)]
    st.dataframe(events[events.finding.str.contains(query, case=False, regex=False)],
                 hide_index=True, width="stretch", height=500)
