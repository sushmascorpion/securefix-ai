import streamlit as st
from securefix import workflow
from securefix.storage import snapshot
from securefix.analytics import portfolio
from securefix import ui

st.set_page_config(page_title="SecureFix AI", layout="wide")
workflow.initialize()
rows, recommendations, history = snapshot()
frame = portfolio(rows)
page = ui.navigation()
if message := st.session_state.pop("notice", None):
    st.success(message)
if page == ui.PAGES[0]:
    ui.dashboard(frame)
elif page == ui.PAGES[1]:
    ui.scans(frame, history)
elif page == ui.PAGES[2]:
    ui.workbench(frame, recommendations, history)
elif page == ui.PAGES[3]:
    ui.validation(frame, history)
else:
    ui.activity(history)
