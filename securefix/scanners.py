import csv
import io
import math
import random
import re
from dataclasses import fields
from datetime import date, timedelta
from typing import Protocol
from .models import Finding, LEVELS, APPS

COLUMNS = [f.name for f in fields(Finding)]
REQUIRED = COLUMNS[:8]
SAST = ["SQL injection", "Cross-site scripting", "Hardcoded credentials",
        "Missing authorization", "Input validation", "Sensitive data exposure"]
SCA = ["Outdated dependency", "Unsupported library", "Transitive dependency", "Component update"]


class ScannerAdapter(Protocol):
    def read(self) -> list[Finding]: ...


class SyntheticAdapter:
    def read(self):
        rng = random.Random(42)
        levels = [level for level, n in zip(LEVELS, (12, 28, 40, 20)) for _ in range(n)]
        rng.shuffle(levels)
        first = levels.index("Critical")
        levels[0], levels[first] = levels[first], levels[0]
        rows = []
        for i, level in enumerate(levels):
            app = list(APPS)[i % 10]
            static = (i // 10 + i) % 10 < 6
            category = (rng.choice(SAST) if i else SAST[0]) if static else rng.choice(SCA)
            low, high = [(90,100),(70,89),(40,69),(1,39)][LEVELS.index(level)]
            day = date.today() - timedelta(days=rng.randint(5, 120))
            location = (dict(file_path=f"demo/module_{i}.py", line_number=str(i+41))
                        if static else dict(component_name=f"fictional-lib-{i}",
                                            current_version="1.2", fixed_version="1.4"))
            rows.append(Finding(f"SF-{i+1:04}", app, "SAST" if static else "SCA",
                                category, category, level, rng.randint(low, high)/10,
                                day.isoformat(), f"Synthetic {category.lower()} finding in "
                                f"{APPS[app][0]} module {i}.", **location))
        return rows


class CsvAdapter:
    def __init__(self, data):
        self.data = data

    def read(self):
        if len(self.data) > 5 * 1024**2:
            raise ValueError("File exceeds 5 MB")
        reader = csv.DictReader(io.StringIO(self.data.decode("utf-8-sig")), strict=True)
        names = reader.fieldnames or []
        if len(set(names)) != len(names) or set(REQUIRED)-set(names) or set(names)-set(COLUMNS):
            raise ValueError("Check missing, extra or duplicate headers against the template.")
        result, ids = [], set()
        for row in reader:
            problem = self.check(row, ids)
            if problem:
                raise ValueError(f"Line {reader.line_num} — {problem}")
            ids.add(row["finding_id"])
            row["cvss_score"] = float(row["cvss_score"])
            result.append(Finding(**row))
            if len(result) > 10000:
                raise ValueError("Maximum 10,000 findings")
        if not result:
            raise ValueError("No findings in file")
        return result

    @staticmethod
    def check(row, ids):
        if None in row or None in row.values():
            return "Wrong column count"
        for key, value in row.items():
            row[key] = value.strip()
            if len(value) > 1000 or "\x00" in value or row[key].startswith(("=", "+", "-", "@")):
                return f"Unsupported content in {key}"
            if key in REQUIRED and not row[key]:
                return f"Missing {key}"
        fid = row["finding_id"]
        if not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{0,49}", fid) or fid in ids:
            return "Invalid or duplicate finding_id"
        if row["application_id"] not in APPS:
            return "Unknown application_id"
        if row["severity"] not in LEVELS or row["scan_type"] not in ("SAST", "SCA"):
            return "Invalid severity or scan_type"
        try:
            value = float(row["cvss_score"])
            if not math.isfinite(value) or not 0 <= value <= 10:
                raise ValueError
        except ValueError:
            return "Expected CVSS from 0 to 10"
        try:
            day = date.fromisoformat(row["discovered_at"])
            if day > date.today() or day.isoformat() != row["discovered_at"]:
                raise ValueError
        except ValueError:
            return "Use YYYY-MM-DD, no future dates"
        if row.get("line_number") and not re.fullmatch("[1-9][0-9]{0,8}", row["line_number"]):
            return "Invalid line_number"
