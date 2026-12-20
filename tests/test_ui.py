import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
from securefix import workflow, storage


class UI(unittest.TestCase):
    def test_pages_and_workflow(self):
        with TemporaryDirectory(dir=".") as tmp:
            db = Path(tmp)/"ui.db"
            original = storage.transaction
            with patch.object(storage,"transaction",lambda path:original(db)), \
                 patch.object(workflow,"transaction",lambda path:original(db)):
                app = AppTest.from_file(str(Path("app.py").resolve()),default_timeout=30).run()

                def check():
                    self.assertFalse(list(app.exception),str(app.exception))

                def click(label):
                    next(b for b in app.button if b.label==label).click().run()
                    check()

                check()
                self.assertEqual(app.metric[0].value,"100")
                app.multiselect[1].select("Critical").run()
                self.assertEqual(app.metric[0].value,"12")
                click("Reset filters")
                self.assertEqual(app.metric[0].value,"100")
                for page in ["Scan Center","Agent Activity Center","Validation Center","Remediation Workbench"]:
                    app.radio(key="page").set_value(page).run()
                    check()
                    self.assertEqual(app.title[0].value,page)
                app.selectbox(key="investigate").set_value("SF-0001").run()
                self.assertTrue(any("Technology context" in x.value for x in app.subheader))
                self.assertTrue(any("AWS SDK for Java" in x.value for x in app.markdown))
                self.assertTrue(any("Python" in x.value for x in app.info))
                app.text_input[1].set_value("Demo reviewer").run()
                for action in ["Start review","Request approval","Approve","Record remediation",
                               "Open simulated validation","Run simulated validation"]:
                    click(action)
                self.assertEqual(storage.snapshot(db)[2]["events"][0]["outcome"],"Validated")
                self.assertEqual(storage.snapshot(db)[2]["events"][0]["finding"],"SF-0001")
