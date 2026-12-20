import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from securefix import storage, workflow
from securefix.models import APPS
from securefix.scanners import SyntheticAdapter
from securefix.technology import PROFILES, resolve


class MigrationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=".")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "legacy.db"
        # Run the actual seed and workflow with only the legacy DDL.
        with patch.object(workflow, "schema", storage._week_one_tables):
            workflow.initialize(self.path)
        workflow.change("SF-0001", 0, "Start review", "Demo", path=self.path)
        self.before = storage.snapshot(self.path)

    def version(self):
        with storage.transaction(self.path) as db:
            return db.execute("PRAGMA user_version").fetchone()[0]

    def test_migration_and_backup(self):
        self.assertEqual(self.version(), 0)
        workflow.initialize(self.path)
        backup, = self.path.parent.glob("legacy.db.pre-v1-*.db")
        self.assertEqual(storage.snapshot(backup), self.before)
        self.assertEqual(storage.snapshot(self.path), self.before)
        self.assertEqual(self.version(), 1)
        self.assertEqual(storage.technology_profiles(self.path), PROFILES)

    def test_repeated_startup(self):
        workflow.initialize(self.path)
        workflow.initialize(self.path)
        self.assertEqual(len(list(self.path.parent.glob("*.pre-v1-*.db"))), 1)
        self.assertEqual(storage.snapshot(self.path), self.before)
        self.assertEqual(storage.technology_profiles(self.path), PROFILES)

    def test_failed_backup_blocks_migration(self):
        with patch.object(storage, "_backup_v0", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                workflow.initialize(self.path)
        self.assertEqual(self.version(), 0)
        self.assertEqual(storage.snapshot(self.path), self.before)

    def test_failed_profile_insert_rolls_back_schema(self):
        with patch.object(storage, "PROFILES", {"test": PROFILES["APP-001"]}), \
                patch.object(storage, "astuple", return_value=(None,) * 5):
            with self.assertRaises(sqlite3.IntegrityError):
                workflow.initialize(self.path)
        self.assertEqual(self.version(), 0)
        self.assertEqual(storage.snapshot(self.path), self.before)
        workflow.initialize(self.path)
        self.assertEqual(self.version(), 1)

    def test_future_schema_rejected(self):
        with storage.transaction(self.path) as db:
            db.execute("PRAGMA user_version=2")
        with self.assertRaises(RuntimeError):
            workflow.initialize(self.path)
        self.assertEqual(self.version(), 2)


class TechnologyTests(unittest.TestCase):
    def test_catalog_and_all_findings(self):
        self.assertEqual(set(PROFILES), set(APPS))
        self.assertEqual(sum(bool(p.aws_sdk) for p in PROFILES.values()), 6)
        self.assertEqual({p.runtime for p in PROFILES.values()}, {"JVM", "Node.js", "Python"})
        for finding in SyntheticAdapter().read():
            self.assertEqual(resolve(finding, PROFILES).profile, PROFILES[finding.application_id])

    def test_legacy_hint_and_unknown_application(self):
        item = dict(application_id="APP-001", scan_type="SAST", file_path="demo/module.py")
        context = resolve(item, PROFILES)
        self.assertTrue(context.mismatch)
        self.assertEqual(context.profile.language, "Java")
        self.assertEqual(context.source_hint, "Python")
        self.assertIsNone(resolve(item, {}).profile)
        self.assertIsNone(resolve(dict(item, scan_type="SCA"), PROFILES).source_hint)
        self.assertFalse(resolve(dict(item, file_path="demo/Main.java"), PROFILES).mismatch)
