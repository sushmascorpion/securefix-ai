"""Validate local input files and select one representation per document."""
import json
import re
from datetime import datetime
from pathlib import Path

from . import advisories as api


def check(condition, message):
    if not condition:
        raise ValueError(message)


def read(root, relative, digest=None):
    path = root / relative
    check(path.resolve().is_relative_to(root.resolve()), f"Unsafe path {relative}")
    content = path.read_bytes()
    if digest is not None:
        check(api.checksum(content) == digest, f"Checksum mismatch for {relative}")
    return content


def advisory(data, entry, inventory):
    cve = entry["document_id"]
    selected = entry["package"]
    aid = selected["advisory_id"]
    check(inventory.get(aid) == cve and entry["source_url"] == api.WEB + aid
          and entry["cve_ids"] == [cve] and entry["classification"] == "public",
          f"Advisory identity mismatch for {cve}")
    base = Path("staging/security_advisories") / aid
    meta = json.loads(read(data, base / "metadata.json"))
    for field in ("sha256", "markdown_sha256"):
        check(re.fullmatch("[0-9a-f]{64}", meta[field]), f"Invalid {field}")
    raw_path = Path("raw_documents/security_advisories") / aid / (meta["sha256"] + ".json")
    path = base / (meta["markdown_sha256"] + ".md")
    raw = read(data, raw_path, meta["sha256"])
    item = api.extract(raw, aid, cve)
    for key in ("advisory_id", "cve_id", "source_url", "api_url", "published_at",
                "updated_at", "withdrawn_at"):
        check(meta[key] == item[key], f"Incorrect {key} in {aid}")
    retrieved = meta["retrieved_at"]
    check(datetime.fromisoformat(retrieved).tzinfo and meta["format"] == api.FORMAT
          and meta["current_upgrade_target"] is None
          and meta.get("epss") == api.epss_metadata(item, retrieved, meta["sha256"]),
          f"Invalid snapshot metadata for {aid}")
    check(read(data, path, meta["markdown_sha256"]) == api.markdown(item),
          f"Staged document does not match raw response for {aid}")
    ecosystem = selected["ecosystem"].lower()
    check(any(p["name"] == selected["name"] and
              p["ecosystem"].lower() == {"pypi": "pip"}.get(ecosystem, ecosystem)
              for p in item["packages"]), f"Missing scenario package for {aid}")
    warnings = ["Historical patches only. No current secure upgrade target has been verified."]
    if selected.get("range_note"):
        warnings.append(selected["range_note"])
    if item["withdrawn_at"]:
        warnings.append("Withdrawn advisory. Do not rely on its guidance.")
    return dict(local_path=path.as_posix(), raw_path=raw_path.as_posix(),
                document_version=meta["markdown_sha256"], raw_checksum=meta["sha256"],
                retrieved_at=retrieved, published_at=item["published_at"], advisory_id=aid,
                source_updated_at=item["updated_at"], epss=meta.get("epss"),
                cwe_ids=item["cwes"], title=item["title"], references=item["references"],
                review_status="withdrawn" if item["withdrawn_at"] else "pending_review",
                warnings=warnings), item


def load(data=api.DATA):
    root = data / "knowledge_corpus"
    entries = json.loads(read(root, "corpus_manifest.json"))["documents"]
    inventory = api.inventory(data)
    docs = {}
    seen = set()
    for entry in entries:
        key, category = entry["document_id"], entry["category"]
        check(key not in docs and re.fullmatch("[A-Z0-9-]+", key), f"Duplicate or invalid ID {key}")
        doc = {k: entry[k] for k in ("document_id", "category", "source_url", "classification",
                                     "source_organization", "technologies", "frameworks",
                                     "cve_ids", "cwe_ids", "title")}
        for k in ("technologies", "frameworks", "cve_ids", "cwe_ids"):
            check(isinstance(doc[k], list) and all(isinstance(v, str) and v for v in doc[k]),
                  f"Invalid {k} for {key}")
        api.required(doc, "source_organization")
        api.required(doc, "title")
        if category == "security_advisories":
            extra, content = advisory(data, entry, inventory)
            doc.update(extra)
            seen.add(doc["advisory_id"])
        else:
            check(category in {"technical_documentation", "weakness_definitions",
                               "enterprise_policies", "remediation_playbooks"}
                  and entry["local_path"] == f"{category}/{key}.md" and not entry["package"],
                  f"Invalid category or path for {key}")
            public = category in {"technical_documentation", "weakness_definitions"}
            check(doc["classification"] == ("public" if public else "synthetic"),
                  f"Classification mismatch for {key}")
            content = read(root, entry["local_path"], entry["sha256"]).decode("utf8")
            check(content.startswith(f"# {key} — {entry['title']}\n") and
                  ((public and f"({api.required(doc, 'source_url')})" in content)
                   or (not public and doc["source_url"] is None)), f"Source mismatch for {key}")
            doc.update(local_path="knowledge_corpus/" + entry["local_path"],
                       document_version=entry["sha256"], source_updated_at=entry["updated_on"],
                       review_status="curated" if public else "fictional_training",
                       references=entry["related_sources"], warnings=[])
        docs[key] = (doc, content)
    check(seen == inventory.keys(), "Advisory coverage mismatch")
    return dict(sorted(docs.items()))
