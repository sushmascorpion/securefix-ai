import hashlib
import json
import unittest
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import build_corpus as corpus


class CorpusTests(unittest.TestCase):
    def setUp(self):
        self.catalog, self.index = corpus.collect()
        self.docs = json.loads((corpus.OUT / "corpus_manifest.json").read_text("utf8"))["documents"]

    def test_manifest_and_files(self):
        self.assertEqual(Counter(d["category"] for d in self.docs), {
            "security_advisories": 11, "weakness_definitions": 4, "technical_documentation": 9,
            "enterprise_policies": 3, "remediation_playbooks": 3})
        for key in ("document_id", "local_path", "sha256"):
            self.assertEqual(len({d[key] for d in self.docs}), 30)
        for d in self.docs:
            path = corpus.OUT / d["local_path"]
            self.assertEqual(path.parent.name, d["category"])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), d["sha256"])
            body = path.read_text("utf8")
            self.assertIn(d["title"], body)
            for field in ("source_organization", "technologies", "frameworks", "content_type", "finding_ids"):
                self.assertTrue(d[field])
            for field in ("updated_on", "source_url", "retrieved_on", "cve_ids", "cwe_ids", "package"):
                self.assertIn(field, d)
            if d["classification"] == "public":
                self.assertIn(d["source_url"], body)
                self.assertIn(d["retrieved_on"], body)
                self.assertIn("Original summary", body)
            else:
                self.assertIsNone(d["source_url"])
                self.assertIn("Fictional training document", body)
        self.assertEqual(corpus.build(check=True), 30)

    def test_primary_and_guide_coverage(self):
        self.assertEqual(len(self.index), 20)
        for fid, ref in self.index.items():
            links = [d for d in self.docs if fid in d["finding_ids"]]
            self.assertTrue(any(d["category"] == "technical_documentation" for d in links))
            primary, = [d for d in links if d["source_url"] == ref["source_url"]]
            self.assertIn(ref["technology"]["language"], primary["technologies"])
            self.assertIn(ref["technology"]["framework"], primary["frameworks"])
            if ref["scan_type"] == "SCA":
                self.assertIn(ref["cve_id"], primary["cve_ids"])
                pkg = primary["package"]
                self.assertEqual(pkg["advisory_patch"], ref["fixed_version"])
                self.assertEqual(pkg["name"], ref["component_name"])
                self.assertIsNone(pkg["current_upgrade_target"])
            else:
                self.assertIn(ref["cwe_id"], primary["cwe_ids"])

    def test_duplicates(self):
        for field in ("id", "url", "sections"):
            catalog, index = corpus.collect()
            first, second = catalog["documents"][:2]
            first[field] = second[field]
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                corpus.prepare(catalog, index)

    def test_reject_untrusted_input(self):
        for field, value in [("url", "file:///private"), ("id", "../escape"),
                             ("title", "<script>untrusted</script>")]:
            catalog, index = corpus.collect()
            catalog["documents"][0][field] = value
            with self.assertRaises(ValueError):
                corpus.prepare(catalog, index)

    def test_rebuild_and_detect_drift(self):
        with TemporaryDirectory(dir=".") as tmp:
            root = Path(tmp)
            corpus.build(root=root)
            corpus.build(root=root)
            self.assertEqual((root / "corpus_manifest.json").read_bytes(),
                             (corpus.OUT / "corpus_manifest.json").read_bytes())
            (root / self.docs[0]["local_path"]).write_text("changed", encoding="utf8")
            with self.assertRaisesRegex(ValueError, "Missing or changed"):
                corpus.build(check=True, root=root)
            corpus.build(root=root)
            self.assertEqual(corpus.build(check=True, root=root), 30)
