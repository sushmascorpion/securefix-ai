from .models import Recommendation

RULES = {
    "SQL injection": ("01", "Use parameterized queries. Review database calls and add regression tests."),
    "Cross-site scripting": ("02", "Use context-aware output encoding. Review rendering and test escaped output."),
    "Hardcoded credentials": ("03", "Remove embedded secrets, rotate affected credentials and use a secrets manager."),
    "Missing authorization": ("04", "Enforce server-side permissions and test allowed and denied roles."),
    "Input validation": ("05", "Define input types and bounds. Test rejection of invalid values."),
    "Sensitive data exposure": ("06", "Minimize returned fields and redact sensitive values in logs."),
    "Outdated dependency": ("07", "Review the fixed release, update the dependency and test compatibility."),
    "Unsupported library": ("08", "Migrate to a supported release and run compatibility tests."),
    "Transitive dependency": ("09", "Review parent dependency updates and verify the resolved dependency tree."),
    "Component update": ("10", "Review release notes, refresh the lockfile and test dependent features.")
}


def recommend(item):
    rule, text = RULES.get(item.category, ("00", "Request manual engineering review and define verification criteria."))
    return Recommendation(text, f"REM-{rule} v1", [item.finding_id, item.category, item.scan_type])
