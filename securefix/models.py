from dataclasses import dataclass, field
from datetime import datetime, timezone

LEVELS = ("Critical", "High", "Medium", "Low")
APPS = {
    f"APP-{i:03}": (name, LEVELS[level], exposed)
    for i, (name, level, exposed) in enumerate([
        ("NovaPay", 0, True), ("OrbitBank", 0, True), ("CloudCart", 1, True),
        ("PulseHR", 1, False), ("AtlasCRM", 1, True), ("Medisphere", 0, True),
        ("QuantumLedger", 1, False), ("SwiftShip", 2, True),
        ("InsightHub", 2, False), ("VertexPortal", 3, False)
    ], 1)
}
STATES = ("Open", "In Review", "Pending Approval", "Approved", "Remediated",
          "Validated", "Risk Accepted")
CLOSED = STATES[-2:]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


@dataclass(frozen=True)
class Finding:
    finding_id: str
    application_id: str
    scan_type: str
    title: str
    category: str
    severity: str
    cvss_score: float
    discovered_at: str
    description: str = ""
    file_path: str = ""
    line_number: str = ""
    component_name: str = ""
    current_version: str = ""
    fixed_version: str = ""
    cwe_id: str = ""


@dataclass
class Recommendation:
    guidance: str
    rule_id: str
    supporting_evidence: list[str]
    source_type: str = "Rule-based · non-AI"
    reference_documents: list[str] = field(default_factory=list)
    citations: list[str] = field(default_factory=list)
    generated_at: str = field(default_factory=now)
    model_id: str | None = None
    human_review_status: str = "Unreviewed"
