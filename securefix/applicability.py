"""Conservative, offline applicability checks for the SecureFix corpus."""
import json
import re
from dataclasses import asdict

from . import advisories, chunking, technology

CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,}\b", re.I)
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
RELEASE = NUMBER + r"(?:\." + NUMBER + r"){2}"
GUIDES = {"CWE-89": {"GUIDE-01"}, "CWE-862": {"GUIDE-02"},
          "CWE-20": {"GUIDE-04"}, "CWE-79": {"GUIDE-06"}}
DEPENDENCIES = {"npm": "GUIDE-05", "maven": "GUIDE-03", "pypi": "GUIDE-07"}
SPECIAL = {"com.amazonaws:aws-java-sdk-s3": "GUIDE-08", "aws-encryption-sdk": "GUIDE-09"}


def ecosystem(name):
    value = (name or "").lower()
    return "pypi" if value == "pip" else value


def affected(installed, expression):
    """Only plain three-component releases and explicit, conjunctive bounds."""
    if not re.fullmatch(RELEASE, installed or "") or not expression:
        return None
    version = tuple(map(int, installed.split(".")))
    results = []
    for term in expression.split(","):
        match = re.fullmatch(r"\s*(<=|>=|<|>|==|=)\s*(" + RELEASE + r")\s*", term)
        if not match:
            return None
        other = tuple(map(int, match[2].split(".")))
        results.append({"<": version < other, "<=": version <= other, ">": version > other,
                        ">=": version >= other, "=": version == other, "==": version == other}[match[1]])
    return all(results)


def context(row):
    resolved = technology.resolve(row, technology.PROFILES)
    profile = asdict(resolved.profile) if resolved.profile else {}
    details = {k: row.get(k) or "" for k in ("application_id", "scan_type", "title", "description",
               "cwe_id", "component_name", "current_version", "severity", "category")}
    ids = set(CVE.findall(row.get("title", "").upper()))
    if row.get("cve_id"):
        ids.add(row["cve_id"].upper())
    details["cve_id"] = next(iter(ids)) if len(ids) == 1 else ""
    details["ecosystem"] = row.get("ecosystem") or profile.get("ecosystem", "")
    return dict(profile=profile, finding=details, source_language=resolved.source_hint,
                language_mismatch=resolved.mismatch)


def trusted_sections():
    """Only exact, locally curated passages may become technical instructions."""
    root = advisories.DATA / "knowledge_corpus"
    docs = json.loads((root / "corpus_manifest.json").read_bytes())["documents"]
    catalog = {}
    for doc in docs:
        if doc["category"] == "security_advisories":
            continue
        path = root / doc["local_path"]
        if not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("Unexpected curated path")
        raw = path.read_bytes()
        if advisories.checksum(raw) != doc["sha256"]:
            raise ValueError("Curated document integrity failure")
        for title, body in chunking.sections(raw.decode("utf8")):
            catalog[(doc["document_id"], title)] = (doc, f"{doc['title']} — {title}\n\n{body}")
    return catalog


def general(hit, f, profile, catalog):
    key = hit["document_id"]
    entry = catalog.get((key, hit["section_title"]))
    if not entry:
        return None
    doc, expected = entry
    if (hit["content"] != expected or hit["document_version"] != doc["sha256"]
            or any(hit[k] != doc[k] for k in ("source_url", "category", "classification",
                   "technologies", "frameworks", "cwe_ids", "source_organization"))):
        return None
    if doc["classification"] == "synthetic":
        if key in {"PLAY-03", "PLAY-01" if f["scan_type"] == "SAST" else "PLAY-02",
                   "POLICY-01", "POLICY-02"} or (key == "POLICY-03" and f["scan_type"] == "SCA"):
            return "policy_context"
        return None
    if key == f["cwe_id"] and key in doc["cwe_ids"] and f["scan_type"] == "SAST":
        return "weakness"
    if profile.get("language") not in doc["technologies"] or profile.get("framework") not in doc["frameworks"]:
        return None
    if f["scan_type"] == "SAST":
        return "guide" if key in GUIDES.get(f["cwe_id"], set()) else None
    if key in (DEPENDENCIES.get(ecosystem(f["ecosystem"])), SPECIAL.get(f["component_name"])):
        return "guide"
    return None


class RetrievalGap(str):
    """A missing source that another query might find. Other reasons are terminal."""


def evaluate(ctx, hits):
    f, profile = ctx["finding"], ctx["profile"]
    sca = f["scan_type"] == "SCA"
    if not profile or ctx["language_mismatch"] or f["scan_type"] not in ("SAST", "SCA"):
        return [], "Confirm the application profile, scan type and source language."
    eco = ecosystem(f["ecosystem"])
    if sca and (not CVE.fullmatch(f["cve_id"]) or not f["component_name"] or not f["current_version"]
                or eco not in DEPENDENCIES or eco != ecosystem(profile["ecosystem"])):
        return [], "Supply a single CVE, exact package, installed release and matching ecosystem."
    catalog = trusted_sections()
    evidence = []
    seen = set()
    unverified = False
    conflict = False
    for hit in hits:
        if hit["chunk_id"] in seen or advisories.checksum(hit["content"].encode()) != hit["content_checksum"]:
            continue
        seen.add(hit["chunk_id"])
        if hit["category"] == "security_advisories":
            if not (sca and hit["chunk_type"] == "package" and hit["package_name"] == f["component_name"]
                    and ecosystem(hit["ecosystem"]) == eco and hit["document_id"] == f["cve_id"]
                    and hit["cve_ids"] == [f["cve_id"]] and hit["classification"] == "public"
                    and re.fullmatch(r"https://github.com/advisories/GHSA(-[a-z0-9]{4}){3}", hit["source_url"] or "")):
                continue
            match = affected(f["current_version"], hit["affected_version_range"])
            disputed = any(re.search(r"disagree|conflict|contradict", w, re.I) for w in hit["warnings"])
            boundary = any(re.search(r"(?:disagree|conflict) at " + re.escape(f["current_version"]) + r"(?!\d|\.\d)", w, re.I)
                           for w in hit["warnings"])
            if match is False and not (disputed and boundary):
                continue
            if match is None:
                unverified = True
                continue
            if (disputed or hit["review_status"] == "withdrawn"
                    or hit["review_status"] not in {"pending_review", "reviewed", "verified"}):
                conflict = True
            patch = hit["historical_patched_version"]
            facts = hit["content"].splitlines()
            if (not facts or facts[0].split()[:3] != [f["cve_id"], "·", hit["source_url"].split("/")[-1]]
                    or f"Package: {hit['package_name']} ({hit['ecosystem']})" not in facts
                    or f"Affected range: {hit['affected_version_range']}" not in facts
                    or f"Historical first patch: {patch or 'Not supplied'}" not in facts):
                conflict = True
            if patch and (not re.fullmatch(RELEASE, patch)
                          or affected(patch, hit["affected_version_range"]) is not False):
                conflict = True
            role = "package"
        else:
            role = general(hit, f, profile, catalog)
        if role:
            evidence.append(dict(hit, role=role, evidence_id=f"E{len(evidence)+1}"))
    packages = [h for h in evidence if h["role"] == "package"]
    if conflict or len({h["historical_patched_version"] for h in packages}) > 1:
        return evidence, "Conflicting or withdrawn advisory evidence. Obtain a reconciled affected range and patch."
    if sca and not packages:
        if unverified or not re.fullmatch(RELEASE, f["current_version"]):
            return evidence, "Version comparison unsupported. Supply verified release and branch applicability."
        return evidence, RetrievalGap("No matching affected branch. Verify the CVE, package, ecosystem and installed release.")
    if not sca and not any(h["role"] == "weakness" for h in evidence):
        return evidence, RetrievalGap("Retrieve a matching CWE definition or control and confirm the source language.")
    return evidence, None
