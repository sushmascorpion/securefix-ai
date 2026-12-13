from datetime import date
from .models import APPS, LEVELS


def breakdown(finding, today):
    _, tier, public = APPS[finding["application_id"]]
    age = (today - date.fromisoformat(finding["discovered_at"])).days
    return {"CVSS": round(4 * finding["cvss_score"], 2),
            "Application criticality": (30, 22, 14, 6)[LEVELS.index(tier)],
            "Internet exposure": 20 if public else 0,
            "Age": sum(points for days, points in [(7, 2), (30, 3), (60, 3), (90, 2)]
                       if age >= days)}


def score(finding, today):
    return int(sum(breakdown(finding, today).values()) + 0.5)


def priority(value):
    return "P0" if value >= 85 else "P1" if value >= 70 else "P2" if value >= 45 else "P3"
