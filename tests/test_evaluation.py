"""Exercise scoring and graph observation without making provider requests."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from securefix import evaluation as ev, graph, openrouter, rag
from tests.test_rag import curated, lodash, plan


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.cases = ev.load_cases()
        self.search = self.enterContext(patch.object(graph.retrieval, "retrieve"))
        self.chat = self.enterContext(patch.object(openrouter, "complete", return_value=plan()))
        self.enterContext(patch("requests.post", side_effect=AssertionError("No network")))
        self.hits = [lodash(), curated("GUIDE-05", "Implementation review"),
                     curated("GUIDE-05", "Compatibility and checks")]
        self.search.return_value = self.hits

    def test_independent_source_labels(self):
        docs = json.loads((ev.advisories.DATA / "knowledge_corpus/corpus_manifest.json").read_bytes())
        index = {d["document_id"]: d for d in docs["documents"]}
        self.assertEqual(len({c["finding_id"] for c in self.cases}), 20)
        for case in self.cases:
            for doc, sections in case["expected_sections"].items():
                d = index[doc]
                if sections == ["package"]:
                    self.assertEqual(case["expected_package"]["name"], d["package"]["name"])
                    self.assertEqual(case["expected_package"]["affected_range"],
                                     d["package"]["affected_branch"].replace(" ", ""))
                    if case["expected_historical_patched_version"]:
                        self.assertEqual(case["expected_historical_patched_version"], d["package"]["advisory_patch"])
                else:
                    body = (ev.advisories.DATA / "knowledge_corpus" / d["local_path"]).read_text("utf8")
                    for section in sections:
                        self.assertIn("## " + section, body)

    def test_offline_has_no_generation_and_replays(self):
        result = ev.evaluate(self.cases[13])
        self.assertEqual(self.search.call_count, 2)
        self.assertEqual(self.search.call_args.kwargs["mode"], "sparse")
        self.chat.assert_not_called()
        self.assertEqual(result["generation_evidence"], [])
        self.assertTrue(result["metrics"]["deterministic"])
        self.assertIsNone(result["metrics"]["answer"])
        self.assertEqual(result["final_response"]["mode"], "offline_sparse_preview")
        self.assertEqual(ev.summarize([result])["status_evaluated"], 0)

    def test_live_capture_is_exact_and_labels_are_not_sent(self):
        case = dict(self.cases[13], required_claims=["private-evaluator-label"])
        self.search.side_effect = [[], self.hits]
        result = ev.evaluate(case, live=True)
        self.assertEqual(self.search.call_count, 2)
        self.assertEqual(self.search.call_args.kwargs["mode"], "hybrid")
        self.chat.assert_called_once()
        messages = self.chat.call_args.args[0]
        self.assertNotIn("private-evaluator-label", str(messages))
        self.assertEqual(result["retrieval_rounds"], [[], self.hits])
        self.assertEqual(result["retrieved_candidates"], self.hits)
        self.assertEqual(result["generation_evidence"], json.loads(messages[1]["content"])["evidence"])
        self.assertEqual(len(result["applicable_evidence"]), 3)
        scores = result["metrics"]["answer"]
        self.assertTrue(scores["primary_package_match"] and scores["citations_supported"])
        self.assertTrue(scores["status_match"] and scores["historical_patch_match"])
        self.assertEqual(scores["missing_required_claims"], ["private-evaluator-label"])
        self.assertEqual(result["metrics"]["recall_at_5"], 0)
        self.assertEqual(result["metrics"]["applicability"]["coverage"], 1)

    def test_errors_do_not_count_as_abstentions(self):
        self.chat.side_effect = openrouter.GenerationError("private error")
        result = ev.evaluate(self.cases[13], live=True)
        self.assertEqual(result["error"], "api_failure")
        self.assertTrue(result["generation_evidence"])
        self.assertIsNone(result["metrics"]["answer"])
        self.assertNotIn("private error", json.dumps(result))
        self.search.return_value = [lodash(warnings=["Ranges disagree at the boundary."])]
        result = ev.evaluate(self.cases[13], live=True)
        self.assertIsNone(result["error"])
        self.assertFalse(result["metrics"]["answer"]["status_match"])
        self.assertFalse(result["generation_evidence"])

    def test_duplicate_sources_and_package_mismatch(self):
        case = self.cases[13]
        stats = ev.retrieval_metrics(case, [self.hits[0]]*5)
        self.assertEqual(stats["recall_at_5"], 0.5)
        self.assertEqual(stats["precision_at_5"], 0.2)
        self.assertIsNone(ev.retrieval_metrics(self.cases[3], self.hits)["reciprocal_rank"])
        for change in (dict(ecosystem="pip"), dict(package_name="lodash-es"),
                       dict(affected_version_range="< 3.0.0"), dict(cve_ids=["CVE-2099-9999"])):
            self.assertFalse(ev.relevant(case, lodash(**change)))

    def test_cli_offline_default_and_live_preflight(self):
        with TemporaryDirectory(dir=".") as temp, patch.object(ev, "ROOT", Path(temp).resolve()), \
                patch("sys.argv", ["evaluation", "--case", "EV-014"]), patch("builtins.print"):
            self.assertEqual(ev.main(), 0)
            self.chat.assert_not_called()
            summary = json.loads(next(Path(temp).rglob("summary.json")).read_bytes())
            self.assertEqual(summary["mode"], "offline")
            self.assertEqual(summary["cases"], 1)
        with patch.dict(os.environ, OPENROUTER_API_KEY=""), patch("sys.argv", ["evaluation", "--live"]), \
                patch("sys.stderr"), self.assertRaises(SystemExit):
            ev.main()
        self.chat.assert_not_called()
