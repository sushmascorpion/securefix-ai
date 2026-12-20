"""Rebuild Markdown from the locally reviewed source snapshot. No network or code execution."""
import argparse
import csv
import hashlib
import json
import re
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

DATA = Path(__file__).resolve().parents[1] / "data"
OUT = DATA / "knowledge_corpus"
CATALOG = Path(__file__).with_name("corpus_sources.json")
HEADINGS = {
    "security_advisories": ("Exposure", "Remediation and compatibility", "Validation"),
    "weakness_definitions": ("Definition", "Controls", "Review questions"),
    "technical_documentation": ("Mechanism", "Implementation review", "Compatibility and checks"),
    "enterprise_policies": ("Scope and owner", "Requirements", "Evidence and exceptions"),
    "remediation_playbooks": ("Preparation", "Procedure", "Verification and escalation"),
}
HOSTS = {"github.com", "cwe.mitre.org", "docs.oracle.com", "docs.spring.io", "maven.apache.org",
         "expressjs.com", "docs.npmjs.com", "docs.djangoproject.com", "pip.pypa.io",
         "docs.aws.amazon.com", "logging.apache.org", "spring.io"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def clean(value):
    value = " ".join(value.split())
    require(value and not re.search(r"[<>\x00\x60\\\[\]]|https?://", value, re.I), "Unsafe or empty text")
    return value


def url_key(url):
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and parsed.netloc in HOSTS and
            not re.search(r"[\s()<>\\]", url), f"Unexpected URL {url}")
    return parsed.netloc + parsed.path.rstrip("/")


def unique(seen, key, kind):
    require(key not in seen, f"Duplicate {kind}")
    seen.add(key)


def collect():
    catalog = json.loads(CATALOG.read_text("utf8"))
    refs = json.loads((DATA / "vulnerability_sources.json").read_text("utf8"))["findings"]
    index = {r["finding_id"]: r for r in refs}
    with (DATA / "sample_findings_v2.csv").open(encoding="utf8", newline="") as f:
        rows = list(csv.DictReader(f))
    require(len(rows) == len(index) == len(refs) and
            {r["finding_id"] for r in rows} == index.keys(), "Finding inventory mismatch")
    for row in rows:
        ref = index[row["finding_id"]]
        for k in ("application_id", "scan_type", "cwe_id", "component_name",
                  "current_version", "fixed_version"):
            require(row[k] == ref.get(k, ""), f"CSV mismatch for {row['finding_id']} in {k}")
        require(ref["source_url"] in row["description"] and ref.get("cve_id", "") in row["title"],
                "CSV source mismatch")
    return catalog, index


def prepare(catalog, index):
    reviewed = date.fromisoformat(catalog["review_date"])
    ids, urls, bodies, covered = set(), set(), set(), set()
    output, inventory = {}, []
    # Detect catalog collisions before matching records to individual findings.
    for entry in catalog["documents"]:
        unique(ids, entry["id"], "document ID")
        if entry["url"]:
            unique(urls, url_key(entry["url"]), "source")
        unique(bodies, " ".join(clean(s) for s in entry["sections"]).casefold(), "body")
    for d in sorted(catalog["documents"], key=lambda x: x["id"]):
        key, cat = d["id"], d["category"]
        require(re.fullmatch(r"[A-Z0-9-]+", key) and cat in HEADINGS, "Invalid document path")
        public = cat not in {"enterprise_policies", "remediation_playbooks"}
        if public:
            require(bool(d["url"]), "Missing public source")
        else:
            require(d["url"] is None, "Unexpected synthetic source")
        if d["updated"]:
            require(date.fromisoformat(d["updated"]) <= reviewed, "Future source date")
        title, source = clean(d["title"]), clean(d["source"])
        sections = [clean(s) for s in d["sections"]]
        require(len(sections) == 3, f"Missing section in {key}")
        refs = [index[f] for f in d["findings"]]
        require(refs and len(set(d["findings"])) == len(refs), "Invalid finding links")
        tech = [r["technology"] for r in refs]
        technologies = sorted({clean(t[k]) for t in tech for k in ("language", "runtime", "ecosystem")})
        if any(r["group"] == "AWS SDK" for r in refs):
            technologies.append("AWS SDK")
        frameworks = sorted({clean(t["framework"]) for t in tech})
        cves, cwes, package = [], [], None
        if cat in ("weakness_definitions", "security_advisories"):
            for r in refs:
                require(key == (r.get("cve_id") or r.get("cwe_id")) and r["source_url"] == d["url"],
                        f"Incorrect primary evidence for {key}")
                covered.add(r["finding_id"])
            if cat == "weakness_definitions":
                cwes = [key]
            else:
                r = refs[0]
                require(d["verified_package"] == [r["component_name"], r["affected_range_selected_branch"],
                                                  r["fixed_version"]], f"Reverify {key}")
                cves, cwes = [key], d["cwes"]
                package = dict(name=clean(r["component_name"]), ecosystem=clean(tech[0]["ecosystem"]),
                               example_version=clean(r["current_version"]), affected_branch=r["affected_range_selected_branch"],
                               advisory_patch=clean(r["fixed_version"]), current_upgrade_target=None,
                               advisory_id=clean(r["advisory_id"]), range_note=r.get("range_note"))
        label = ("Original summary of public material with SecureFix review guidance. No verbatim extract."
                 if public else "Fictional training document. Synthetic guidance for the SecureFix demo only.")
        lines = [f"# {key} — {title}", label]
        if public:
            lines.append(f"Source [{source}]({d['url']}) · Retrieved {reviewed}")
        else:
            lines.append(f"{source} · Authored {reviewed}")
        lines.append("Synthetic scenarios · " + ", ".join(d["findings"]))
        if public:
            lines.append("Scenario context · " + ", ".join(technologies + frameworks))
        if package:
            require(re.fullmatch(r"[<>=0-9., ]+", package["affected_branch"]), "Invalid range")
            lines += ["## Applicability for the selected branch",
                      f"{package['ecosystem']} package **{package['name']}** · {package['advisory_id']}",
                      f"Example version {package['example_version']} · Affected range " +
                      chr(96) + package["affected_branch"] + chr(96),
                      f"Historical advisory patch **{package['advisory_patch']}**. "
                      "Select a maintained release after checking later advisories and runtime compatibility. "
                      "This snapshot makes no current version recommendation."]
        for heading, section in zip(HEADINGS[cat], sections):
            lines.extend(["## " + heading, section])
        if d["related"]:
            lines.append("## Additional references")
            for link in d["related"]:
                url_key(link["url"])
                lines.append(f"- [{clean(link['title'])}]({link['url']})")
        path = f"{cat}/{key}.md"
        output[path] = ("\n\n".join(lines) + "\n").encode("utf8")
        inventory.append(dict(document_id=key, title=title, category=cat, source_organization=source,
                              source_url=d["url"], retrieved_on=str(reviewed) if public else None,
                              updated_on=d["updated"] if public else str(reviewed),
                              technologies=technologies, frameworks=frameworks, cve_ids=cves, cwe_ids=cwes,
                              package=package, classification="public" if public else "synthetic",
                              content_type="original summary" if public else "synthetic document",
                              finding_ids=d["findings"], related_sources=d["related"], local_path=path,
                              sha256=hashlib.sha256(output[path]).hexdigest()))
    require(covered == index.keys(), "Missing primary evidence")
    manifest = dict(schema_version=1, review_date=str(reviewed), documents=inventory)
    output["corpus_manifest.json"] = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode()
    return output


def build(check=False, root=OUT):
    files = prepare(*collect())
    require(not root.is_symlink(), "Unexpected corpus symlink")
    extras = {p.relative_to(root).as_posix() for p in root.rglob("*.md")} - files.keys()
    require(not extras, f"Unlisted Markdown files: {extras}")
    for name, data in files.items():
        path = root / name
        require(not path.is_symlink() and not path.parent.is_symlink(), "Unexpected symlink")
        if path.exists() and path.read_bytes() == data:
            continue
        require(not check, f"Missing or changed file: {name}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return len(files) - 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify output without writing")
    try:
        print(build(parser.parse_args().check), "documents")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, csv.Error) as exc:
        parser.error(str(exc))
