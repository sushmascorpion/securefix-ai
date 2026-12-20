"""Offline consistency checks for the curated dataset and its public source manifest."""
import json
import unittest
from collections import Counter
from tempfile import TemporaryDirectory
from pathlib import Path

from securefix import storage, workflow
from securefix.scanners import CsvAdapter
from securefix.technology import PROFILES, resolve


class EnrichmentTests(unittest.TestCase):
    def setUp(self):
        data = Path(__file__).resolve().parents[1] / "data"
        self.items = CsvAdapter((data / "sample_findings_v2.csv").read_bytes()).read()
        self.legacy = {x.finding_id: x for x in
                       CsvAdapter((data / "sample_findings.csv").read_bytes()).read()}
        self.refs = json.loads((data / "vulnerability_sources.json").read_text("utf8"))["findings"]

    def test_inventory(self):
        self.assertEqual(len(self.items), 20)
        self.assertFalse(set(self.legacy).intersection(x.finding_id for x in self.items))
        self.assertEqual(Counter((r["group"], r["scan_type"]) for r in self.refs), {
            ("Java", "SAST"): 4, ("Java", "SCA"): 4,
            ("Node.js", "SAST"): 3, ("Node.js", "SCA"): 3,
            ("Python", "SAST"): 2, ("Python", "SCA"): 2, ("AWS SDK", "SCA"): 2})

    def test_sources_and_profiles(self):
        for item, ref in zip(self.items, self.refs, strict=True):
            context = resolve(item, PROFILES)
            self.assertEqual(vars(context.profile), ref["technology"])
            for key in ("finding_id", "application_id", "scan_type", "severity"):
                self.assertEqual(getattr(item, key), ref[key])
            self.assertEqual(item.cvss_score, float(ref["cvss_score"]))
            self.assertIn(ref["source_url"], item.description)
            self.assertIn(ref["verified_on"], item.description)
            if item.scan_type == "SAST":
                self.assertEqual(context.source_hint, context.profile.language)
                old = self.legacy[ref["legacy_id"]]
                for key in ("category", "application_id", "severity", "cvss_score"):
                    self.assertEqual(getattr(old, key), getattr(item, key))
                self.assertEqual(item.cwe_id, ref["cwe_id"])
                self.assertEqual(ref["source_url"],
                                 f"https://cwe.mitre.org/data/definitions/{item.cwe_id[4:]}.html")
            else:
                self.assertRegex(ref["cve_id"], r"^CVE-[0-9]{4}-[0-9]{4,}$")
                self.assertIn(ref["cve_id"], item.title)
                self.assertEqual(ref["source_url"], "https://github.com/advisories/"+ref["advisory_id"])
                for key in ("component_name", "current_version", "fixed_version"):
                    self.assertTrue(ref[key])
                    self.assertEqual(getattr(item, key), ref[key])
                if ref["group"] == "AWS SDK":
                    self.assertTrue(context.profile.aws_sdk)

    def test_ingestion_and_duplicate_rollback(self):
        with TemporaryDirectory(dir=".") as tmp:
            db = Path(tmp) / "demo.db"
            workflow.initialize(db)
            before, recommendations, history = storage.snapshot(db)
            workflow.ingest(self.items, db)
            after = storage.snapshot(db)
            rows, recs, logs = after
            self.assertEqual(len(rows), 120)
            self.assertEqual(rows[:100], before)
            self.assertEqual({k: recs[k] for k in recommendations}, recommendations)
            for table in history:
                self.assertEqual(logs[table][-len(history[table]):], history[table])
            with self.assertRaises(ValueError):
                workflow.ingest(self.items, db)
            self.assertEqual(storage.snapshot(db), after)
