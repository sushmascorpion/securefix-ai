from datetime import date
import pandas as pd
from .models import APPS, CLOSED
from .risk import score, priority


def portfolio(rows):
    today = date.today()
    enriched = []
    for row in rows:
        name, tier, exposed = APPS[row["application_id"]]
        points = score(row, today)
        enriched.append(dict(row, application=name, criticality=tier, exposed=exposed,
                             team=name+" Engineering", risk=points, priority=priority(points),
                             outstanding=row["status"] not in CLOSED))
    return pd.DataFrame(enriched).sort_values(["risk", "finding_id"], ascending=[False, True])


def summary(frame):
    return {"Outstanding": int(frame.outstanding.sum()),
            "Validated": int((frame.status == "Validated").sum()),
            "Pending approval": int((frame.status == "Pending Approval").sum()),
            "Risk accepted": int((frame.status == "Risk Accepted").sum())}
