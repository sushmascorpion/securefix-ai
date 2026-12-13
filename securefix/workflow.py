import json
from dataclasses import asdict
from .models import STATES, now
from .storage import transaction, schema, event, DB, TABLES
from .scanners import SyntheticAdapter
from .remediation import recommend
from .validation import SCENARIOS, counts, record

ACTIONS = {
    "Open": {"Start review":"In Review"},
    "In Review": {"Request approval":"Pending Approval", "Accept risk":"Risk Accepted"},
    "Pending Approval": {"Approve":"Approved", "Reject":"In Review"},
    "Approved": {"Record remediation":"Remediated"},
    "Remediated": {},
    "Validated": {"Reopen":"Open"},
    "Risk Accepted": {"Reopen":"Open"}
}
DECISIONS = {"Approve":"Approved", "Reject":"Rejected", "Accept risk":"Risk accepted"}


def _change(db, fid, revision, action, reviewer, comment, seeded=False):
    row = db.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if not row or row["revision"] != revision:
        raise ValueError("Finding changed. Refresh the page.")
    old = row["status"]
    rec = json.loads(row["recommendation"])
    simulation = action in SCENARIOS
    reviewer, comment = reviewer.strip(), comment.strip()
    if simulation and old == "Remediated":
        before = counts(db)
        target = "Validated" if SCENARIOS[action][-1] == "Pass" else "In Review"
        reviewer = "Simulator"
    else:
        if action not in ACTIONS[old]:
            raise ValueError("Invalid transition")
        target = ACTIONS[old][action]
        if not reviewer:
            raise ValueError("Enter a demo reviewer name.")
    stamp = now()
    if action in DECISIONS:
        if action != "Approve" and not comment:
            raise ValueError("A reason is required.")
        rec["human_review_status"] = DECISIONS[action]
        db.execute("INSERT INTO approvals VALUES(NULL,?,?,?,?,?)",
                   (stamp, fid, reviewer, action, comment))
    elif target in ("Open","In Review","Pending Approval"):
        rec["human_review_status"] = "Pending" if target == "Pending Approval" else "Unreviewed"
    db.execute("UPDATE findings SET status=?, recommendation=?, revision=revision+1 WHERE id=?",
               (target, json.dumps(rec), fid))
    mode = ("Seed · " if seeded else "") + ("Simulation" if simulation else "Manual")
    if simulation:
        record(db, stamp, fid, action, before)
    event(db, fid, mode, reviewer, action, old, target)


def change(fid, revision, action, reviewer="", comment="", path=DB):
    with transaction(path) as db:
        _change(db, fid, revision, action, reviewer, comment)


def _load(db, items, seeded):
    source = "Synthetic seed" if seeded else "Synthetic CSV"
    scan = db.execute("INSERT INTO scans VALUES(NULL,?,?,?)", (now(), source, len(items))).lastrowid
    for item in items:
        fid = item.finding_id
        if db.execute("SELECT 1 FROM findings WHERE id=?", (fid,)).fetchone():
            raise ValueError("Duplicate finding ID")
        db.execute("INSERT INTO findings VALUES(?,?,?,?,?,0)",
                   (fid, scan, json.dumps(asdict(item)), "Open", json.dumps(asdict(recommend(item)))))
        event(db, fid, source, "Ingestion", "Imported", None, "Open")
        event(db, fid, "Seed · Rules" if seeded else "Rules", "Rule engine",
              "Recommendation generated", "Open", "Open")


def ingest(items, path=DB):
    with transaction(path) as db:
        _load(db, items, False)


def initialize(path=DB, reset=False):
    with transaction(path) as db:
        schema(db)
        if reset:
            for table in TABLES:
                db.execute("DELETE FROM " + table)
        if db.execute("SELECT 1 FROM scans LIMIT 1").fetchone():
            return
        items = SyntheticAdapter().read()
        _load(db, items, True)
        steps = ["Start review", "Request approval", "Approve", "Record remediation",
                 "Successful remediation"]
        for i, item in enumerate(items):
            depth = sum(i >= threshold for threshold in [40,55,65,70,80])
            actions = steps[:depth] if i < 95 else ["Start review","Accept risk"]
            for revision, action in enumerate(actions):
                _change(db, item.finding_id, revision, action, "Demo reviewer",
                        "Synthetic training decision", True)
