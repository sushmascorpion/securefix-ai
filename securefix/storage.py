import json
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import astuple
from datetime import datetime, timezone
from pathlib import Path
from .models import now
from .technology import PROFILES, TechnologyProfile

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


def _backup_v0(db):
    # The caller holds BEGIN IMMEDIATE. A separate reader backs up committed
    # data while the writer lock prevents changes between backup and migration.
    filename = db.execute("PRAGMA database_list").fetchone()[2]
    if not filename:
        return  # In-memory test database
    path = Path(filename)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = path.with_name(f"{path.name}.pre-v1-{stamp}.db")
    backup.touch(exist_ok=False)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as source, \
            closing(sqlite3.connect(backup)) as copy:
        source.backup(copy)
        if (copy.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
                or copy.execute("PRAGMA foreign_key_check").fetchone()
                or list(source.iterdump()) != list(copy.iterdump())):
            raise RuntimeError("Backup verification failed. Migration cancelled.")


def schema(db):
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version == 1:
        return
    if version != 0:
        raise RuntimeError(f"Unsupported database schema version {version}")
    existing = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if existing:
        if not set(TABLES).issubset(existing):
            raise RuntimeError("Incomplete Week 1 schema. Migration cancelled.")
        _backup_v0(db)
    _week_one_tables(db)
    db.execute("""CREATE TABLE technology_profiles(
        application_id TEXT PRIMARY KEY, language TEXT NOT NULL, runtime TEXT NOT NULL,
        framework TEXT NOT NULL, ecosystem TEXT NOT NULL, aws_sdk TEXT)""")
    db.executemany("INSERT INTO technology_profiles VALUES(?,?,?,?,?,?)",
                   [(key, *astuple(profile)) for key, profile in PROFILES.items()])
    db.execute("PRAGMA user_version=1")


def _week_one_tables(db):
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


def technology_profiles(path=DB):
    with transaction(path) as db:
        return {r[0]: TechnologyProfile(*r[1:]) for r in db.execute(
            "SELECT application_id, language, runtime, framework, ecosystem, aws_sdk FROM technology_profiles"
        )}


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
