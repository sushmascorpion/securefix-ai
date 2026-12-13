import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .models import now

DB = Path(__file__).resolve().parents[1] / "data" / "securefix.db"
TABLES = ("events", "validations", "approvals", "findings", "scans")


@contextmanager
def transaction(path=DB):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        with db:
            db.execute("BEGIN IMMEDIATE")
            yield db
    finally:
        db.close()


def schema(db):
    for declaration in [
        "scans(id INTEGER PRIMARY KEY, time TEXT, source TEXT, records INTEGER)",
        """findings(id TEXT PRIMARY KEY, scan INTEGER REFERENCES scans(id),
           payload TEXT, status TEXT, recommendation TEXT, revision INTEGER DEFAULT 0)""",
        """approvals(id INTEGER PRIMARY KEY, time TEXT, finding TEXT REFERENCES findings(id),
           reviewer TEXT, decision TEXT, comment TEXT)""",
        """validations(id INTEGER PRIMARY KEY, time TEXT, finding TEXT REFERENCES findings(id),
           scenario TEXT, build TEXT, tests TEXT, rescan TEXT, before_count INTEGER,
           after_count INTEGER, critical_before INTEGER, critical_after INTEGER,
           validated_before INTEGER, validated_after INTEGER)""",
        """events(id INTEGER PRIMARY KEY, time TEXT, finding TEXT REFERENCES findings(id),
           mode TEXT, actor TEXT, action TEXT, previous TEXT, outcome TEXT)"""
    ]:
        db.execute("CREATE TABLE IF NOT EXISTS " + declaration)


def event(db, fid, mode, actor, action, previous, outcome):
    db.execute("INSERT INTO events VALUES(NULL,?,?,?,?,?,?,?)",
               (now(), fid, mode, actor, action, previous, outcome))


def snapshot(path=DB):
    with transaction(path) as db:
        history = {t: [dict(r) for r in db.execute(f"SELECT * FROM {t} ORDER BY id DESC")]
                   for t in TABLES if t != "findings"}
        rows, recommendations = [], {}
        for r in db.execute("SELECT * FROM findings"):
            rows.append(dict(json.loads(r["payload"]), status=r["status"],
                             revision=r["revision"], scan=r["scan"]))
            recommendations[r["id"]] = json.loads(r["recommendation"])
        return rows, recommendations, history
