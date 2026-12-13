import sqlite3
import unittest
from collections import Counter
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory

from securefix import workflow as w
from securefix.storage import snapshot, transaction
from securefix.scanners import CsvAdapter, SyntheticAdapter
from securefix.risk import score, priority
from securefix.analytics import portfolio, summary
from securefix.remediation import recommend

TEMPLATE = Path("data/upload_template.csv").read_bytes()


class Core(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(dir=".")
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/"test.db"
        w.initialize(self.path)

    def change(self, rev, action, comment=""):
        w.change("SF-0001", rev, action, "Demo", comment, self.path)

    def test_seed(self):
        w.initialize(self.path)
        rows, recs, h = snapshot(self.path)
        self.assertEqual(len(rows),100)
        self.assertEqual(len(set(r["application_id"] for r in rows)),10)
        self.assertEqual(Counter(r["scan_type"] for r in rows),{"SAST":60,"SCA":40})
        self.assertEqual(Counter(r["severity"] for r in rows),
                         dict(Critical=12,High=28,Medium=40,Low=20))
        self.assertEqual(Counter(r["status"] for r in rows),dict(zip(w.STATES,[40,15,10,5,10,15,5])))
        self.assertEqual(len(h["scans"]),1)
        self.assertEqual(SyntheticAdapter().read(),SyntheticAdapter().read())

    def test_metrics(self):
        df = portfolio(snapshot(self.path)[0])
        self.assertEqual(summary(df)["Outstanding"],80)
        self.assertEqual(summary(df[df.status=="Validated"])["Validated"],15)
        self.assertEqual(summary(df.iloc[:0])["Outstanding"],0)

    def test_risk(self):
        item = dict(application_id="APP-001",cvss_score=10,discovered_at="2026-01-01")
        self.assertEqual(score(item,date(2026,4,1)),100)
        self.assertEqual(score(dict(item,severity="Low"),date(2026,1,1)),90)
        self.assertEqual(list(map(priority,[44,45,69,70,84,85])),["P3","P2","P2","P1","P1","P0"])

    def test_import_reset(self):
        items = CsvAdapter(TEMPLATE).read()
        self.assertEqual(recommend(items[0]).rule_id,"REM-05 v1")
        self.assertIsNone(recommend(items[0]).model_id)
        w.ingest(items,self.path)
        self.assertEqual(len(snapshot(self.path)[0]),102)
        w.initialize(self.path,reset=True)
        self.assertEqual(len(snapshot(self.path)[0]),100)

    def test_csv_errors(self):
        for a,b in [(b"High",b"Bad"),(b"7.4",b"nan"),(b"7.4",b"11"),(b"SAST",b"XYZ"),
                    (b"APP-001",b"APP-999"),(b"DEMO-101",b"DEMO-102"),(b"title",b"name"),
                    (b"Review",b"=Review"),(b"2026-01-01",b"bad")]:
            with self.subTest(b=b), self.assertRaises(ValueError):
                CsvAdapter(TEMPLATE.replace(a,b)).read()

    def test_duplicate_batch_rolls_back(self):
        before = snapshot(self.path)
        with self.assertRaises(ValueError):
            w.ingest(CsvAdapter(TEMPLATE.replace(b"DEMO-102",b"SF-0001")).read(),self.path)
        self.assertEqual(before,snapshot(self.path))

    def test_invalid_and_stale(self):
        for action in ["Approve","Record remediation","Successful remediation"]:
            with self.assertRaises(ValueError):
                self.change(0,action)
        self.change(0,"Start review")
        with self.assertRaises(ValueError):
            self.change(0,"Request approval")
        with self.assertRaises(ValueError):
            self.change(1,"Accept risk")
        self.change(1,"Accept risk","Demo exception")
        self.change(2,"Reopen")

    def test_atomic_approval(self):
        self.change(0,"Start review")
        self.change(1,"Request approval")
        with transaction(self.path) as db:
            db.execute("""CREATE TRIGGER stop_event BEFORE INSERT ON events
                        BEGIN SELECT RAISE(ABORT,'test'); END""")
        before = snapshot(self.path)
        with self.assertRaises(sqlite3.IntegrityError):
            self.change(2,"Approve")
        self.assertEqual(before,snapshot(self.path))

    def test_rejection(self):
        self.change(0,"Start review")
        self.change(1,"Request approval")
        self.change(2,"Reject","Revise")
        self.assertEqual(snapshot(self.path)[2]["events"][0]["outcome"],"In Review")

    def test_simulations(self):
        for scenario, stages in w.SCENARIOS.items():
            w.initialize(self.path,reset=True)
            for i, action in enumerate(["Start review","Request approval","Approve",
                                        "Record remediation",scenario]):
                self.change(i,action)
            run = snapshot(self.path)[2]["validations"][0]
            self.assertEqual(tuple(run[k] for k in ("build","tests","rescan")),stages)
            self.assertEqual(run["after_count"],79 if stages[-1]=="Pass" else 80)
            with self.assertRaises(ValueError):
                self.change(5,scenario)
