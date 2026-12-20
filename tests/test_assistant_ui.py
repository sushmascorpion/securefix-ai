"""Streamlit integration with an isolated database and no live providers."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from streamlit.testing.v1 import AppTest
from securefix import assistant_ui, graph, openrouter, rag, storage, workflow
from securefix.scanners import CsvAdapter
from tests.test_rag import curated, lodash, plan


class AssistantUI(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory(dir="."))
        self.db = Path(tmp) / "workbench.db"
        workflow.initialize(self.db)
        workflow.ingest(CsvAdapter(Path("data/sample_findings_v2.csv").read_bytes()).read(), self.db)
        transaction = storage.transaction
        for module in (workflow, storage):
            self.enterContext(patch.object(module, "transaction", lambda path: transaction(self.db)))
        self.enterContext(patch.dict(os.environ, OPENAI_API_KEY="offline", OPENROUTER_API_KEY="offline"))
        self.enterContext(patch("requests.post", side_effect=AssertionError("Network disabled")))
        self.search = self.enterContext(patch.object(graph.retrieval, "retrieve"))
        self.chat = self.enterContext(patch.object(openrouter, "complete", return_value=plan()))
        self.run_graph = self.enterContext(patch.object(graph, "run", wraps=graph.run))
        self.app = AppTest.from_file(str(Path("app.py").resolve()), default_timeout=30).run()
        self.app.radio(key="page").set_value("Remediation Workbench").run()
        self.select("V2-001")

    def select(self, key):
        self.app.selectbox(key="investigate").set_value(key).run()
        self.assertFalse(self.app.exception, str(self.app.exception))

    def click(self, key):
        self.app.button(key=key).click().run()
        self.assertFalse(self.app.exception, str(self.app.exception))

    def test_generation_and_isolation(self):
        before = storage.snapshot(self.db)
        self.search.return_value = [curated("CWE-89", "Controls"), curated("GUIDE-01", "Implementation review"),
                                    curated("GUIDE-01", "Compatibility and checks")]
        self.click("V2-001-Plan validation")
        self.assertIn("CWE-89", self.app.text_area[0].value)
        self.run_graph.assert_not_called()
        self.click("generate-V2-001")
        self.run_graph.assert_called_once_with("V2-001", self.app.text_area[0].value, live=True)
        self.assertTrue(any("Bind" in t.value for t in self.app.text))
        self.assertTrue(any("LangGraph" in x.label for x in self.app.expander))
        self.assertEqual(len(self.app.get("link_button")), 3)
        self.assertTrue(any("docs.oracle.com" in a.proto.url for a in self.app.get("link_button")))
        saved = self.app.session_state["assistant_results"]["V2-001"]
        self.assertEqual(saved["final_response"]["status"], rag.AVAILABLE)
        self.assertNotIn("candidates", saved)
        self.assertEqual(len(saved["trace"]), 6)
        self.app.text_area[0].set_value("A different question").run()
        self.assertTrue(any("previous result" in x.value for x in self.app.caption))
        self.select("V2-014")
        self.assertFalse(self.app.get("link_button"))
        self.assertIn("4.17.20", self.app.text_area[0].value)
        self.select("V2-001")
        self.assertEqual(len(self.app.get("link_button")), 3)
        self.run_graph.assert_called_once()
        self.assertEqual(storage.snapshot(self.db), before)

    def test_sca_and_abstention(self):
        self.select("V2-014")
        self.search.side_effect = [[], [lodash(), curated("GUIDE-05", "Implementation review"),
                                        curated("GUIDE-05", "Compatibility and checks")]]
        self.click("generate-V2-014")
        self.assertIn("4.17.21", [t.value for t in self.app.text])
        self.assertIn("Not verified", [t.value for t in self.app.text])
        saved = self.app.session_state["assistant_results"]["V2-014"]
        self.assertEqual(saved["retry_count"], 1)
        self.assertEqual(saved["final_response"]["status"], rag.CONDITIONAL)
        self.search.side_effect = None
        self.search.return_value = []
        self.click("generate-V2-014")
        self.assertFalse(self.app.get("link_button"))
        self.assertTrue(any("RETRIEVAL_EXHAUSTED" in t.value for t in self.app.text))
        self.chat.assert_called_once()

    def test_missing_credentials_and_provider_error(self):
        with patch.dict(os.environ, OPENROUTER_API_KEY=""):
            self.app.run()
            self.assertTrue(self.app.button(key="generate-V2-001").disabled)
            self.assertTrue(any("OPENROUTER_API_KEY" in x.value for x in self.app.info))
            self.run_graph.assert_not_called()
        self.app.run()
        self.search.return_value = [curated("CWE-89", "Controls"), curated("GUIDE-01", "Implementation review")]
        self.chat.side_effect = openrouter.GenerationError("private provider details")
        self.click("generate-V2-001")
        self.assertTrue(any("Provider unavailable" in e.value for e in self.app.error))
        self.assertNotIn("private provider details", str(self.app.session_state["assistant_results"]))
        self.select("SF-0001")
        self.assertFalse(self.app.text_area)
        self.assertIsNone(assistant_ui.supported_context(dict(rag.sample("V2-014"), component_name="unrelated")))
