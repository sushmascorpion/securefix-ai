"""Run the compiled graph with isolated retrieval and generation boundaries."""
import json
import unittest
from unittest.mock import patch

from securefix import embeddings, graph, openrouter, rag
from tests.test_rag import curated, lodash, plan


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.search = self.enterContext(patch.object(graph.retrieval, "retrieve"))
        self.chat = self.enterContext(patch.object(openrouter, "complete", return_value=plan()))
        self.enterContext(patch("requests.post", side_effect=AssertionError("Network disabled")))

    def invoke(self, key="V2-001", live=True):
        state = graph.run(key, "sensitive-question", live=live)
        self.assertTrue(state["final_response"]["human_review_required"])
        self.assertNotIn("sensitive", json.dumps(state["trace"]))
        self.assertEqual(state["trace"][-1]["node"], "finalize")
        for event in state["trace"]:
            self.assertGreaterEqual(event["elapsed_ms"], 0)
            self.assertLessEqual(event["retries"], 2)
        return state

    def test_successful_sast(self):
        self.search.return_value = [curated("CWE-89", "Controls"), curated("GUIDE-01", "Implementation review"),
                                    curated("GUIDE-01", "Compatibility and checks")]
        state = self.invoke()
        self.assertEqual([e["node"] for e in state["trace"]],
                         ["load_context", "retrieve", "evaluate", "generate", "validate", "finalize"])
        self.assertEqual(state["final_response"]["status"], rag.AVAILABLE)
        self.assertEqual(state["validation_result"], state["final_response"])
        self.assertEqual(state["sufficiency"], "sufficient")
        self.assertEqual(self.search.call_args.kwargs["mode"], "hybrid")
        self.chat.assert_called_once()

    def test_conditional_sca(self):
        self.search.return_value = [lodash(), curated("GUIDE-05", "Implementation review"),
                                    curated("GUIDE-05", "Compatibility and checks")]
        state = self.invoke("V2-014")
        self.assertEqual(state["sufficiency"], "partial")
        result = state["final_response"]
        self.assertEqual(result["status"], rag.CONDITIONAL)
        self.assertEqual(result["historical_patched_version"], "4.17.21")
        self.assertIsNone(result["verified_current_upgrade_target"])
        self.assertIn("Pending human review.", result["warnings"])

    def test_successful_refinement(self):
        primary = lodash()
        self.search.side_effect = [[], [primary], [primary, curated("GUIDE-05", "Implementation review"),
                                                    curated("GUIDE-05", "Compatibility and checks")]]
        state = self.invoke("V2-014")
        self.assertEqual(state["retry_count"], 2)
        self.assertEqual(state["final_response"]["status"], rag.CONDITIONAL)
        self.assertEqual(len(state["candidates"]), 3)
        queries = [c.args[0] for c in self.search.call_args_list]
        self.assertEqual(queries, [state["original_query"], *state["refined_queries"]])
        self.assertEqual(len(set(queries)), 3)
        for query in queries:
            for value in ("CVE-2021-23337", "lodash", "npm", "4.17.20"):
                self.assertIn(value, query)
        self.chat.assert_called_once()

    def test_exhaustion(self):
        self.search.return_value = []
        state = self.invoke()
        self.assertEqual(self.search.call_count, 3)
        self.assertEqual(state["failure_reason"], "RETRIEVAL_EXHAUSTED")
        self.assertEqual(state["final_response"]["status"], rag.INSUFFICIENT)
        self.assertTrue(all("CWE-89" in q for q in state["refined_queries"]))
        self.chat.assert_not_called()

    def test_single_control_needs_distinct_primary(self):
        self.search.side_effect = [[curated("CWE-89", "Controls")], [curated("CWE-89", "Definition")]]
        self.chat.return_value = dict(plan(), applicability_id="E2", recommendation_ids=["E1"], validation_ids=[])
        state = self.invoke()
        self.assertEqual(state["retry_count"], 1)
        self.assertEqual(state["final_response"]["status"], rag.CONDITIONAL)
        self.assertEqual(state["sufficiency"], "partial")
        self.chat.assert_called_once()

    def test_conflict_and_unsupported(self):
        for hit in [lodash(warnings=["Sources disagree at 4.17.20"]), lodash(affected_version_range="^4")]:
            self.search.return_value = [hit]
            state = self.invoke("V2-014")
            self.assertEqual(state["sufficiency"], "blocked")
            self.assertEqual(state["retry_count"], 0)
            self.assertEqual(state["final_response"]["status"], rag.INSUFFICIENT)
        self.chat.assert_not_called()

    def test_invalid_selection(self):
        self.search.return_value = [curated("CWE-89", "Definition"), curated("CWE-89", "Controls")]
        self.chat.return_value = dict(plan(), recommendation_ids=["sensitive-fabricated"])
        state = self.invoke()
        self.assertEqual(state["failure_reason"], "UNKNOWN_EVIDENCE_ID")
        self.assertEqual(state["final_response"]["failure_kind"], "invalid_model_output")
        self.assertEqual(state["final_response"]["citations"], [])
        self.assertIsNone(state["generation_result"])
        self.chat.assert_called_once()

    def test_provider_failures(self):
        self.search.side_effect = embeddings.EmbeddingError("sensitive-token")
        state = self.invoke()
        self.assertEqual(state["failure_reason"], "EMBEDDING_API_FAILED")
        self.chat.assert_not_called()
        self.search.side_effect = None
        self.search.return_value = [curated("CWE-89", "Definition"), curated("CWE-89", "Controls")]
        self.chat.side_effect = openrouter.GenerationError("sensitive-token")
        state = self.invoke()
        self.assertEqual(state["failure_reason"], "CHAT_API_FAILED")
        self.assertEqual(state["final_response"]["failure_kind"], "api_failure")
        self.assertNotIn("sensitive", json.dumps(state["final_response"]))
        self.assertEqual(state["retry_count"], 0)

    def test_offline_preview(self):
        self.search.return_value = [curated("CWE-89", "Definition"), curated("CWE-89", "Controls")]
        state = self.invoke(live=False)
        self.assertEqual(self.search.call_args.kwargs["mode"], "sparse")
        self.assertEqual(state["final_response"]["mode"], "offline_sparse_preview")
        self.chat.assert_not_called()
