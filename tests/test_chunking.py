"""Offline tests. Synthetic snapshots stand in for Git-ignored GitHub files."""
import json
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from securefix import active_corpus, advisories, chunking as c


def snapshot(aid, cve, selected):
    metric = dict(score=5.5, vector_string="CVSS:3.1/example")
    row = dict(package=dict(name=selected["name"], ecosystem=selected["ecosystem"].lower()
                            if selected["ecosystem"] != "PyPI" else "pip"),
               vulnerable_version_range=selected["affected_branch"],
               first_patched_version=selected["advisory_patch"])
    return c.encode(dict(ghsa_id=aid, cve_id=cve, summary="Synthetic example",
                         published_at="2025-01-01T00:00:00Z", updated_at="2025-01-02T00:00:00Z",
                         description="Review the advisory.\n~~~python\nprint(1)\n~~~",
                         severity="medium", cwes=[dict(cwe_id="CWE-123")],
                         cvss=metric, cvss_severities=dict(cvss_v3=metric, cvss_v4=dict(score=0)),
                         epss=dict(percentage=0, percentile=0.2),
                         references=["https://example.org/test"],
                         vulnerabilities=[row, row, dict(row, vulnerable_version_range="< 0.1",
                                                        first_patched_version=None)]))


class ChunkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory(dir=".")
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        original = advisories.DATA
        for relative in ("knowledge_corpus/corpus_manifest.json", "vulnerability_sources.json"):
            advisories.write_atomic(cls.root / relative, (original / relative).read_bytes())
        entries = json.loads((cls.root / "knowledge_corpus/corpus_manifest.json").read_bytes())
        for d in entries["documents"]:
            if d["package"]:
                aid = d["package"]["advisory_id"]
                cve = d["document_id"]
                raw = snapshot(aid, cve, d["package"])
                advisories.ingest(aid, cve, cls.root, download=lambda *_: (raw, None))
            else:
                path = Path("knowledge_corpus") / d["local_path"]
                advisories.write_atomic(cls.root / path, (original / path).read_bytes())
        cls.docs = active_corpus.load(cls.root)
        cls.out = cls.root / "result"
        cls.stats, _ = c.build(cls.docs, cls.out)
        cls.rows = [json.loads(r) for r in (cls.out / "chunks.jsonl").read_bytes().splitlines()]

    def test_coverage_and_final_sections(self):
        self.assertEqual(len(self.docs), 30)
        self.assertEqual({r["document_id"] for r in self.rows}, self.docs.keys())
        for key, (doc, source) in self.docs.items():
            rows = [r for r in self.rows if r["document_id"] == key]
            if doc["category"] == "security_advisories":
                self.assertTrue(doc["local_path"].startswith("staging/"))
                self.assertEqual([r["chunk_type"] for r in rows], ["overview", "package", "package"])
            else:
                parts = re.split(r"^## .+\n", source, flags=re.M)[1:]
                self.assertEqual(len(rows), len(parts))
                for body, row in zip(parts, rows):
                    self.assertIn(body.strip(), row["content"])

    def test_token_counts_metadata_and_uniqueness(self):
        for field in ("chunk_id", "content_checksum"):
            self.assertEqual(len(self.rows), len({r[field] for r in self.rows}))
        for r in self.rows:
            doc = self.docs[r["document_id"]][0]
            for key in ("source_url", "document_version", "source_updated_at", "classification",
                        "cve_ids", "cwe_ids", "technologies", "frameworks", "review_status"):
                self.assertEqual(r[key], doc[key])
            self.assertEqual(c.count(r["content"]), r["token_count"])
            self.assertLessEqual(r["token_count"], 500)
            self.assertEqual(advisories.checksum(r["content"].encode()), r["content_checksum"])
            self.assertIsNone(r["current_upgrade_target"])

    def test_package_integrity_and_missing_patch(self):
        for r in self.rows:
            if r["chunk_type"] == "package":
                packages = self.docs[r["document_id"]][1]["packages"]
                expected = packages[r["chunk_index"] - 1]
                for field, key in (("package_name", "name"), ("ecosystem", "ecosystem"),
                                   ("affected_version_range", "affected"), ("historical_patched_version", "patch")):
                    self.assertEqual(r[field], expected[key])
                    self.assertIn(r[field] or "Not supplied", r["content"])
                self.assertIn(r["document_id"], r["content"])
                self.assertNotIn("https://example.org/test", r["content"])
                if r["document_id"] == "CVE-2026-6550":
                    self.assertIn("disagree at 4.0.4", r["content"])

    def test_metrics_provenance_and_fences(self):
        doc, item = self.docs["CVE-2021-23337"]
        body = advisories.markdown(item).decode()
        self.assertEqual(body.count("CVSS:3.1/example"), 1)
        self.assertIn("cvss_v4 · Score: Unavailable", body)
        self.assertIn("~~~python\nprint(1)\n~~~", body)
        self.assertNotIn("~~~text", body)
        self.assertEqual(doc["epss"]["percentage"], 0)
        self.assertEqual(doc["epss"]["sha256"], doc["raw_checksum"])
        self.assertEqual(doc["epss"]["retrieved_at"], doc["retrieved_at"])
        self.assertIsNone(advisories.epss_metadata({"epss": None}, None, None))

    def test_stale_or_invalid_input_rejected(self):
        doc = self.docs["CVE-2021-23337"][0]
        for path in (doc["local_path"], doc["raw_path"], self.docs["GUIDE-01"][0]["local_path"]):
            target = self.root / path
            saved = target.read_bytes()
            try:
                target.write_bytes(saved + b"!")
                with self.assertRaisesRegex(ValueError, "Checksum"):
                    active_corpus.load(self.root)
            finally:
                target.write_bytes(saved)
        pointer = (self.root / doc["local_path"]).parent / "metadata.json"
        saved = pointer.read_bytes()
        try:
            pointer.write_bytes(c.encode(dict(json.loads(saved), cve_id="wrong")))
            with self.assertRaisesRegex(ValueError, "cve_id"):
                active_corpus.load(self.root)
        finally:
            pointer.write_bytes(saved)

    def test_determinism_and_incremental_removal(self):
        out = self.root / "second"
        c.build(dict(reversed(list(self.docs.items()))), out)
        for path in self.out.iterdir():
            self.assertEqual(path.read_bytes(), (out / path.name).read_bytes())
        with patch.object(c, "chunk_document", side_effect=AssertionError):
            _, changes = c.build(self.docs, out)
        self.assertEqual(len(changes["unchanged"]), 30)
        docs = self.docs.copy()
        del docs["PLAY-01"]
        key = "GUIDE-01"
        doc, text = docs[key]
        modified = text + "\nNew detail."
        docs[key] = dict(doc, document_version=advisories.checksum(modified.encode())), modified
        _, changes = c.build(docs, out)
        self.assertEqual(changes["changed"], [key])
        self.assertEqual(changes["removed"], ["PLAY-01"])
        current = [json.loads(r) for r in (out / "chunks.jsonl").read_bytes().splitlines()]
        old_ids = [r["chunk_id"] for r in self.rows if r["document_id"] == key]
        ids = {r["chunk_id"] for r in current}
        self.assertTrue(set(old_ids[:-1]) <= ids)
        self.assertNotIn(old_ids[-1], ids)
        self.assertNotIn("PLAY-01", {r["document_id"] for r in current})
        changed, _ = c.chunk_document(doc, text, dict(c.CONFIG, overlap=25))
        self.assertNotEqual(changed[0]["chunk_id"], old_ids[0])

    def test_recursive_overlap_and_unicode(self):
        issues = []
        text = " ".join(f"word{i}" for i in range(800)) + " 終了"
        pieces = list(c.split("", text, 500, 50, issues))
        self.assertGreater(len(pieces), 1)
        self.assertEqual(issues[0]["unit"], "section")
        reconstructed = pieces[0]
        for before, after in zip(pieces, pieces[1:]):
            overlap = c.tokenizer().decode(c.tokenizer().encode_ordinary(before)[-50:])
            self.assertTrue(after.startswith(overlap))
            reconstructed += after[len(overlap):]
        self.assertEqual(reconstructed, text)
        self.assertTrue(all(c.count(p) <= 500 for p in pieces))

    def test_structured_blocks_and_large_package(self):
        code = "~~~python\n## code heading\nprint(1)\n~~~\n"
        table = "| A | B |\n|---|---|\n| 1 | 2 |\n"
        text = "## Real\n" + "text " * 120 + "\n" + code + table
        self.assertEqual(len(list(c.sections(text))), 1)
        parts = list(c.split("", text, 50, 5, []))
        for unit in (code, table):
            self.assertTrue(any(unit in part for part in parts))
        doc, item = self.docs["CVE-2021-23337"]
        huge = dict(item, packages=[dict(item["packages"][0], affected="version " * 600)])
        with self.assertRaisesRegex(ValueError, "package exceeds"):
            c.chunk_document(doc, huge)
