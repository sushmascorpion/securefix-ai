"""Offline fixtures only. Never contact GitHub or write into the real data tree."""
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from securefix import advisories as source

AID = "GHSA-aaaa-bbbb-cccc"
CVE = "CVE-2099-1234"
PACKAGE = {"package": {"name": "demo-lib", "ecosystem": "npm"},
           "vulnerable_version_range": "< 2", "first_patched_version": "2"}


def fixture(**changes):
    doc = dict(ghsa_id=AID, cve_id=CVE, summary="Synthetic fixture",
               description="Overview\r\n\r\n    code\r\n~~~\r\n# Embedded heading\r\n",
               published_at="2024-01-01T00:00:00Z", updated_at="2024-02-01T00:00:00Z",
               severity="low", cwes=[{"cwe_id": "CWE-123"}],
               references=["https://example.org/a"] * 2,
               cvss_severities={"cvss_v3": {"score": 2.5, "vector_string": "example"}},
               vulnerabilities=[PACKAGE, PACKAGE, dict(PACKAGE, vulnerable_version_range=">= 3",
                                                      first_patched_version=None)])
    doc.update(changes)
    return (json.dumps(doc, indent=3) + "\r\n").encode()


class AdvisoryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=".")
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        self.download = Mock(return_value=(fixture(), '"v1"'))
        self.stage = self.data / "staging" / "security_advisories" / AID
        self.pointer = self.stage / "metadata.json"

    def ingest(self, refresh=True):
        return source.ingest(AID, CVE, self.data, refresh, self.download)

    def files(self):
        return {p: p.read_bytes() for p in self.data.rglob("*") if p.is_file()}

    def test_inventory_matches_corpus(self):
        manifest = source.DATA / "knowledge_corpus" / "corpus_manifest.json"
        expected = {d["package"]["advisory_id"]: d["document_id"]
                    for d in json.loads(manifest.read_bytes())["documents"]
                    if d["category"] == "security_advisories"}
        self.assertEqual(11, len(expected))
        self.assertEqual(source.inventory(), expected)

    def test_raw_bytes_and_provenance(self):
        self.assertEqual(self.ingest(), "created")
        meta = json.loads(self.pointer.read_bytes())
        self.assertEqual(meta["sha256"], source.checksum(fixture()))
        raw = self.data / "raw_documents" / "security_advisories" / AID / (meta["sha256"] + ".json")
        self.assertEqual(raw.read_bytes(), fixture())
        self.assertEqual(meta["source_url"], source.WEB + AID)
        self.assertEqual(meta["updated_at"], "2024-02-01T00:00:00Z")
        self.assertEqual(meta["published_at"], "2024-01-01T00:00:00Z")
        self.assertTrue(meta["retrieved_at"].endswith("+00:00"))
        self.assertIsNone(meta["current_upgrade_target"])
        body = (self.stage / (meta["markdown_sha256"] + ".md")).read_bytes()
        self.assertEqual(source.checksum(body), meta["markdown_sha256"])

    def test_preprocessing(self):
        item = source.extract(fixture(), AID, CVE)
        body = source.markdown(item).decode()
        self.assertEqual(body, source.markdown(source.extract(fixture(), AID, CVE)).decode())
        self.assertEqual(body.count("Package: demo-lib"), 2)
        self.assertEqual(body.count("https://example.org/a"), 1)
        self.assertNotIn("~~~text", body)
        for field in (AID, CVE, "Overview\n\n    code", "~~~\n# Embedded heading", "CWE-123", "Score: 2.5",
                      "Ecosystem: npm", "Affected range: < 2", "First patched version: 2",
                      "First patched version: Not supplied", "locally authored"):
            self.assertIn(field, body)
        self.assertNotIn("\r", body)

    def test_sparse_optional_fields(self):
        item = source.extract(fixture(cwes=None, references=None, cvss_severities=None), AID, CVE)
        self.assertEqual((item["cwes"], item["references"], item["cvss"]), ([], [], {}))

    def test_cached_and_identical_responses_skip_parser_and_writes(self):
        self.ingest()
        self.download.reset_mock()
        with patch.object(source, "extract") as extract, patch.object(source, "write_atomic") as write:
            self.assertEqual(self.ingest(False), "unchanged")
            self.download.assert_not_called()
            self.assertEqual(self.ingest(), "unchanged")
            self.download.assert_called_once_with(AID, '"v1"')
            self.download.return_value = None, '"v1"'
            self.assertEqual(self.ingest(), "unchanged")
            extract.assert_not_called()
            write.assert_not_called()

    def test_changed_content_keeps_prior_files_and_repairs_stage(self):
        self.ingest()
        old = self.files()
        self.download.return_value = fixture(description="Changed"), '"v2"'
        self.assertEqual(self.ingest(), "updated")
        for path, content in old.items():
            if path != self.pointer:
                self.assertEqual(path.read_bytes(), content)
        current = self.stage / (json.loads(self.pointer.read_bytes())["markdown_sha256"] + ".md")
        self.assertIn(b"Changed", current.read_bytes())
        current.write_bytes(b"broken")
        self.download.side_effect = AssertionError("Unexpected download")
        self.ingest(False)
        self.assertIn(b"Changed", current.read_bytes())

    def test_bad_responses_leave_snapshot_intact(self):
        self.ingest()
        expected = self.files()
        for bad in (b"{", b"null", b"\xff", fixture(cve_id="wrong"), fixture(summary=None),
                    fixture(published_at="invalid"), fixture(vulnerabilities=[]),
                    fixture(vulnerabilities=[{}]), fixture(cvss={"score": 99})):
            self.download.return_value = bad, None
            with self.assertRaises(ValueError):
                self.ingest()
            self.assertEqual(self.files(), expected)
        for error in (TimeoutError(), HTTPError("url", 404, "missing", {}, None),
                      HTTPError("url", 429, "limited", {}, None)):
            self.download.side_effect = error
            with self.assertRaises(OSError):
                self.ingest()
            self.assertEqual(self.files(), expected)

    def test_interrupted_publish_keeps_prior_pointer(self):
        self.ingest()
        old = self.files()
        self.download.return_value = fixture(description="Changed"), None
        with patch.object(Path, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.ingest()
        self.assertEqual(old, self.files())

    def test_conditional_request(self):
        with patch.object(source, "urlopen", side_effect=HTTPError("url", 304, "", {}, None)) as call:
            self.assertEqual(source.fetch(AID, '"v1"'), (None, '"v1"'))
            request = call.call_args.args[0]
            self.assertEqual(request.full_url, source.API + AID)
            self.assertEqual(request.get_header("If-none-match"), '"v1"')

    def test_rate_limit_stops_batch(self):
        with patch.object(source, "inventory", return_value={AID: CVE, "second": CVE}), \
                patch.object(source, "ingest", side_effect=HTTPError("url", 429, "", {}, None)) as run, \
                patch("sys.argv", ["advisories"]), patch("builtins.print"):
            self.assertEqual(source.main(), 1)
            self.assertEqual(run.call_count, 1)
