"""Offline integration tests use real Chroma and only temporary mock vectors."""
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from securefix import embeddings, lexical, retrieval as r


def mock_embed(texts, config=embeddings.CONFIG):
    # Deliberately controlled geometry, not semantic evidence.
    vectors = []
    for text in texts:
        vec = [0.0] * config["dimensions"]
        vec[0 if "bind" in text.lower() or "database" in text.lower() else 1] = 1.0
        vectors.append(vec)
    return vectors


def row(key, content):
    return dict(chunk_id=key, content=content, document_id=key, chunk_type="package",
                category="security_advisories", content_checksum=r.checksum(content.encode()),
                source_url="https://example.org", package_name="sample", current_upgrade_target=None,
                warnings=["Pending human review."], review_status="pending_review")


class RetrievalTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(dir=".")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.rows = {"one": row("one", "Bind SQL parameters separately"),
                     "two": row("two", "CVE-2021-23337 lodash 4.17.21")}

    def publish(self, rows=None, embed=mock_embed, config=embeddings.CONFIG):
        return r.publish(self.rows if rows is None else rows, self.root, config, embed)

    def test_live_corpus_with_mock_responses(self):
        if not (r.chunking.OUT / "chunks.jsonl").exists():
            self.skipTest("Local Git-ignored corpus unavailable")
        rows = r.load_chunks()
        calls = Mock(side_effect=mock_embed)
        stats = r.refresh(root=self.root, embed=calls)
        self.assertEqual(stats["indexed"], len(rows))
        self.assertEqual(calls.call_count, (len({v["content_checksum"] for v in rows.values()})+31)//32)
        for query, expected in (("CVE-2021-23337", "CVE-2021-23337"),
                                ("lodash", "CVE-2021-23337"),
                                ("org.apache.logging.log4j:log4j-core", "CVE-2021-44228")):
            hits = r.retrieve(query, "sparse", root=self.root)
            self.assertEqual(len(hits), 5)
            self.assertEqual(hits[0]["document_id"], expected)
            self.assertIn("Pending human review.", hits[0]["warnings"])
            self.assertTrue(hits[0]["source_url"])
        self.assertEqual(r.refresh(root=self.root, embed=Mock(side_effect=AssertionError))["embedded"], 0)

    def test_modes_and_fusion(self):
        self.publish()
        dense = r.retrieve("How can I protect database queries?", "dense", 1, self.root, mock_embed)
        self.assertEqual(dense[0]["chunk_id"], "one")
        self.assertAlmostEqual(dense[0]["score"], 1)
        hits = r.retrieve("lodash", "hybrid", 1, self.root, mock_embed)
        self.assertEqual(hits[0]["ranks"], {"dense": 1, "sparse": 1})
        self.assertAlmostEqual(hits[0]["score"], 2/61)
        self.assertEqual(hits[0]["current_upgrade_target"], None)
        self.assertEqual(lexical.search(lexical.build(self.rows), "nonexistent"), [])
        self.assertTrue({"cve-2021-23337", "4.17.21", "@org/pkg", "org.test:lib"} <= set(
            lexical.terms("CVE-2021-23337 4.17.21 @org/pkg org.test:lib")))

    def test_incremental(self):
        first = self.publish()
        self.assertEqual(first["embedded"], 2)
        self.rows["one"]["review_status"] = "reviewed"
        changed = self.publish(embed=Mock(side_effect=AssertionError))
        self.assertNotEqual(first["version"], changed["version"])
        self.assertEqual(changed["embedded"], 0)
        self.assertEqual(changed["metadata_only"], 1)
        self.assertEqual(r.retrieve("SQL", "sparse", root=self.root)[0]["review_status"], "reviewed")
        self.rows["two"] = row("two", "changed content")
        self.rows["three"] = row("three", "changed content")
        del self.rows["one"]
        result = self.publish()
        self.assertEqual((result["embedded"], result["removed"], result["modified"]), (1, 1, 1))
        manifest, path = r.active(self.root)
        self.assertEqual(set(r.read_index(path, manifest)[0]), {"two", "three"})
        self.assertEqual(self.publish(config=dict(embeddings.CONFIG, model="mock-new"))["embedded"], 1)

    def test_failed_publish_and_batch_recovery(self):
        first = self.publish()
        fresh = {str(i): row(str(i), f"new text {i}") for i in range(35)}
        failing = Mock(side_effect=[mock_embed([str(i) for i in range(32)]), RuntimeError("failure")])
        with self.assertRaises(RuntimeError):
            self.publish(fresh, failing)
        self.assertEqual(r.active(self.root)[1].name, first["version"])
        remaining = Mock(side_effect=mock_embed)
        with patch.object(r, "validate_dense", side_effect=ValueError("failed validation")):
            with self.assertRaises(ValueError):
                self.publish(fresh, remaining)
        self.assertEqual(len(remaining.call_args.args[0]), 3)
        self.assertEqual(r.active(self.root)[1].name, first["version"])
        self.assertEqual(r.retrieve("lodash", "sparse", root=self.root)[0]["chunk_id"], "two")
        self.assertEqual(self.publish(fresh, Mock(side_effect=AssertionError))["embedded"], 0)

    def test_lock_and_invalid_vector(self):
        with r.FileLock(str(self.root / "refresh.lock")):
            with self.assertRaises(r.Timeout):
                r.refresh(root=self.root)
        for v in ([1], [0.0]*1536, [float("nan")]*1536):
            with self.assertRaises(ValueError):
                self.publish(embed=lambda texts, config: [v]*len(texts))
        self.assertEqual(r.active(self.root), (None, None))

    def test_duplicate_input_rejected(self):
        doc = dict(document_id="id", source_url=None, document_version="v", review_status="curated",
                   references=[], warnings=[], local_path="example")
        payload = (r.encode(dict(doc, chunk_id="one", content="a", content_checksum=r.checksum(b"a"))) + b"\n")*2
        (self.root / "chunks.jsonl").write_bytes(payload)
        (self.root / "active_corpus.json").write_bytes(r.encode({"documents": [doc]}))
        (self.root / "chunk_manifest.json").write_bytes(r.encode(dict(sha256=r.checksum(payload),
                                                          documents={"id": {"chunk_ids": ["one"]}})))
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            r.load_chunks(self.root)

    @patch.dict(os.environ, OPENAI_API_KEY="placeholder")
    @patch("securefix.embeddings.time.sleep")
    @patch("securefix.embeddings.requests.post")
    def test_transport(self, post, sleep):
        answer = Mock(status_code=200)
        vectors = mock_embed(["bind", "second"])
        answer.json.return_value = dict(model=embeddings.CONFIG["model"],
                                        data=[dict(index=i, embedding=vectors[i]) for i in (1, 0)])
        post.side_effect = [Mock(status_code=429), Mock(status_code=503), answer]
        self.assertEqual(embeddings.embed(["bind", "second"]), vectors)
        self.assertEqual([x.args[0] for x in sleep.call_args_list], [1, 2])
        post.side_effect = [Mock(status_code=401)]
        with self.assertRaisesRegex(RuntimeError, "401"):
            embeddings.embed(["bind"])
        post.side_effect = [Mock(status_code=500)] * 4
        with self.assertRaisesRegex(RuntimeError, "500"):
            embeddings.embed(["bind"])

    def test_missing_key(self):
        with patch.dict(os.environ, OPENAI_API_KEY=""), patch.object(embeddings.requests, "post") as post:
            with self.assertRaisesRegex(RuntimeError, "OPENAI_API_KEY"):
                embeddings.embed(["bind"])
            post.assert_not_called()
