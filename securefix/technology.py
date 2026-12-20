"""Synthetic application defaults, independent of finding and risk data."""
from dataclasses import dataclass
from pathlib import PurePath
from typing import Mapping

from .models import Finding


@dataclass(frozen=True)
class TechnologyProfile:
    language: str
    runtime: str
    framework: str
    ecosystem: str
    aws_sdk: str | None = None


PROFILES = {
    "APP-001": TechnologyProfile("Java", "JVM", "Spring Boot", "Maven", "AWS SDK for Java"),
    "APP-002": TechnologyProfile("Java", "JVM", "Spring Boot", "Maven"),
    "APP-003": TechnologyProfile("TypeScript", "Node.js", "Express", "npm", "AWS SDK for JavaScript"),
    "APP-004": TechnologyProfile("Python", "Python", "Django", "PyPI"),
    "APP-005": TechnologyProfile("JavaScript", "Node.js", "Express", "npm"),
    "APP-006": TechnologyProfile("Python", "Python", "FastAPI", "PyPI", "Boto3"),
    "APP-007": TechnologyProfile("Java", "JVM", "Spring Boot", "Maven", "AWS SDK for Java"),
    "APP-008": TechnologyProfile("TypeScript", "Node.js", "NestJS", "npm", "AWS SDK for JavaScript"),
    "APP-009": TechnologyProfile("Python", "Python", "FastAPI", "PyPI", "Boto3"),
    "APP-010": TechnologyProfile("Python", "Python", "Django", "PyPI"),
}


@dataclass(frozen=True)
class FindingContext:
    profile: TechnologyProfile | None
    source_hint: str | None

    @property
    def mismatch(self) -> bool:
        return bool(self.profile and self.source_hint and self.source_hint != self.profile.language)


def resolve(finding: Finding | Mapping, profiles: Mapping[str, TechnologyProfile]) -> FindingContext:
    row = vars(finding) if isinstance(finding, Finding) else finding
    hint = None
    if row.get("scan_type") == "SAST":
        suffix = PurePath(row.get("file_path") or "").suffix.lower()
        hint = {".java": "Java", ".py": "Python", ".ts": "TypeScript",
                ".js": "JavaScript"}.get(suffix)
    return FindingContext(profiles.get(row.get("application_id")), hint)
