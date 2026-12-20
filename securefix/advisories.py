"""Local GitHub advisory snapshots. Run python -m securefix.advisories --refresh."""
import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

DATA = Path(__file__).resolve().parents[1] / "data"
API = "https://api.github.com/advisories/"
WEB = "https://github.com/advisories/"
FORMAT = 2
LIMIT = 8 * 1024 * 1024


def checksum(content):
    return hashlib.sha256(content).hexdigest()


def normalize(text):
    """Keep indentation, Markdown line breaks and internal whitespace intact."""
    return text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")


def distinct(items):
    """Stable deduplication, including records whose keys were reordered."""
    seen = set()
    for item in items:
        key = json.dumps(item, sort_keys=True)
        if key not in seen:
            seen.add(key)
            yield item


def inventory(data=DATA):
    rows = json.loads((data / "vulnerability_sources.json").read_text("utf8"))["findings"]
    sources = {}
    for row in rows:
        if "advisory_id" not in row:
            continue
        aid, cve = row["advisory_id"], row["cve_id"]
        if (not re.fullmatch(r"GHSA(?:-[a-z0-9]{4}){3}", aid)
                or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve)
                or row["source_url"] != WEB + aid or sources.setdefault(aid, cve) != cve):
            raise ValueError("Inconsistent advisory inventory")
    return sources


def required(obj, key):
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Missing or invalid {key}")
    return normalize(value)


def extract_metadata(doc, aid, cve):
    if doc.get("ghsa_id") != aid or doc.get("cve_id") != cve:
        raise ValueError("Unexpected advisory identity")
    meta = dict(advisory_id=aid, cve_id=cve, source_url=WEB + aid, api_url=API + aid)
    for key in ("published_at", "updated_at", "withdrawn_at"):
        value = doc.get(key)
        if key == "withdrawn_at" and value is None:
            meta[key] = None
            continue
        if datetime.fromisoformat(required(doc, key)).tzinfo is None:
            raise ValueError(f"Invalid {key}")
        meta[key] = value
    return meta


def records(value):
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise ValueError("Expected an array of records")
    return value


def reject_constant(value):
    raise ValueError(f"Invalid JSON constant {value}")


def extract(raw, aid, cve):
    doc = json.loads(raw.decode("utf8"), parse_constant=reject_constant)
    if not isinstance(doc, dict):
        raise ValueError("Expected an advisory object")
    meta = extract_metadata(doc, aid, cve)
    packages = []
    for row in records(doc.get("vulnerabilities")):
        pkg = row.get("package")
        if not isinstance(pkg, dict):
            raise ValueError("Invalid package")
        patch = row.get("first_patched_version")
        packages.append(dict(name=required(pkg, "name"), ecosystem=required(pkg, "ecosystem"),
                             affected=required(row, "vulnerable_version_range"),
                             patch=None if patch is None else required(row, "first_patched_version")))
    if not packages:
        raise ValueError("Missing affected packages")
    cwes = [required(r, "cwe_id") for r in records(doc.get("cwes") or [])]
    refs = doc.get("references") or []
    if not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
        raise ValueError("Invalid references")
    scores = {}
    versions = doc.get("cvss_severities") or {}
    if not isinstance(versions, dict):
        raise ValueError("Invalid CVSS versions")
    for key, value in [*sorted(versions.items()), ("cvss", doc.get("cvss"))]:
        if value is None:
            continue
        if not isinstance(value, dict):
            raise ValueError("Invalid CVSS record")
        score = value.get("score")
        if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10):
            raise ValueError("Invalid CVSS score")
        vector = value.get("vector_string")
        if vector is not None and not isinstance(vector, str):
            raise ValueError("Invalid CVSS vector")
        if not vector or not vector.strip():
            score, vector = None, None
        metric = dict(score=score, vector=vector)
        if metric not in scores.values():
            scores[key] = metric
    epss = doc.get("epss")
    if epss is not None:
        if not isinstance(epss, dict):
            raise ValueError("Invalid EPSS")
        epss = {k: epss[k] for k in ("percentage", "percentile") if epss.get(k) is not None}
        if any(type(v) not in (int, float) or not 0 <= v <= 1 for v in epss.values()):
            raise ValueError("Invalid EPSS value")
    return dict(**meta, title=required(doc, "summary"), description=required(doc, "description"),
                severity=required(doc, "severity"), cwes=list(distinct(cwes)),
                packages=list(distinct(packages)), references=list(distinct(refs)), cvss=scores,
                epss=epss or None)


def epss_metadata(item, retrieved, sha):
    if item["epss"]:
        return dict(**item["epss"], retrieved_at=retrieved, source_url=item["api_url"], sha256=sha)


def metrics(item):
    lines = [f"Severity: {item['severity']}"]
    for version, score in sorted(item["cvss"].items()):
        value = score["score"] if score["score"] is not None else "Unavailable"
        lines.append(f"{version} · Score: {value} · Vector: {score['vector'] or 'Unavailable'}")
    return "\n".join(lines)


def markdown(item):
    def fields(**values):
        return "\n".join(f"- {k.replace('_', ' ')}: {v if v is not None else 'Not supplied'}"
                         for k, v in values.items())

    parts = [f"# {item['cve_id']} · {item['advisory_id']}", "## GitHub advisory title",
             item["title"], "## Source and identifiers",
             fields(Source=item["source_url"], Published=item["published_at"], Updated=item["updated_at"],
                    Withdrawn=item["withdrawn_at"], CWE=", ".join(item["cwes"]) or None),
             "## Severity and CVSS", metrics(item).replace("\n", "  \n")]
    parts += ["## Affected packages and historical patches"]
    for i, p in enumerate(item["packages"], 1):
        parts += [f"### Package record {i}", fields(Package=p["name"], Ecosystem=p["ecosystem"],
                  Affected_range=p["affected"], First_patched_version=p["patch"])]
    parts += ["## Original advisory description", item["description"],
              "## Source references", "\n".join("- " + r for r in item["references"]) or "Not supplied",
              "## SecureFix review status (locally authored)",
              "No current secure upgrade target has been verified. Historical patches apply only "
              "to their advisory ranges. Review source discrepancies before using this material."]
    return ("\n\n".join(parts) + "\n").encode("utf8")


def fetch(aid, etag):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "SecureFixAI-local",
               "X-GitHub-Api-Version": "2022-11-28"}
    if etag:
        headers["If-None-Match"] = etag
    try:
        with urlopen(Request(API + aid, headers=headers), timeout=20) as response:
            raw = response.read(LIMIT + 1)
            if response.status != 200 or len(raw) > LIMIT:
                raise ValueError("Unexpected HTTP response or oversized advisory")
            return raw, response.headers.get("ETag")
    except HTTPError as exc:
        if exc.code == 304 and etag:
            return None, etag
        raise


def write_atomic(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    f = NamedTemporaryFile(dir=path.parent, delete=False)
    tmp = Path(f.name)
    try:
        with f:
            f.write(content)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def cached(directory, digest, extension):
    if isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest):
        path = directory / (digest + extension)
        if path.is_file():
            content = path.read_bytes()
            if checksum(content) == digest:
                return content
    return None


def ingest(aid, cve, data=DATA, refresh=False, download=fetch):
    if not re.fullmatch(r"GHSA(?:-[a-z0-9]{4}){3}", aid):
        raise ValueError("Invalid advisory ID")
    raw_dir = data / "raw_documents" / "security_advisories" / aid
    stage = data / "staging" / "security_advisories" / aid
    pointer = stage / "metadata.json"
    old = json.loads(pointer.read_text("utf8")) if pointer.exists() else {}
    if not isinstance(old, dict):
        raise ValueError("Invalid snapshot metadata")
    digest = old.get("sha256")
    previous = cached(raw_dir, digest, ".json")
    raw = previous if old.get("cve_id") == cve and old.get("advisory_id") == aid else None
    etag = old.get("etag") if raw else None
    retrieved = old.get("retrieved_at")
    if refresh or raw is None:
        result, etag = download(aid, etag)
        if result is not None:
            raw = result
            retrieved = datetime.now(timezone.utc).isoformat()
    if raw is None:
        raise ValueError("No valid snapshot for 304 response")
    sha = checksum(raw)
    if (previous == raw and old.get("format") == FORMAT and old.get("cve_id") == cve
            and old.get("advisory_id") == aid and cached(stage, old.get("markdown_sha256"), ".md")):
        return "unchanged"
    item = extract(raw, aid, cve)
    body = markdown(item)
    md_sha = checksum(body)
    meta = {k: item[k] for k in ("advisory_id", "cve_id", "source_url", "api_url", "published_at",
                                 "updated_at", "withdrawn_at")}
    meta.update(format=FORMAT, sha256=sha, markdown_sha256=md_sha, retrieved_at=retrieved,
                current_upgrade_target=None, etag=etag, epss=epss_metadata(item, retrieved, sha))
    # Publish the pointer last. Interrupted writes leave the previous pair usable.
    if previous != raw:
        write_atomic(raw_dir / (sha + ".json"), raw)
    if not cached(stage, md_sha, ".md"):
        write_atomic(stage / (md_sha + ".md"), body)
    write_atomic(pointer, (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode())
    return "updated" if old else "created"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true", help="Recheck cached advisories with GitHub")
    args = parser.parse_args()
    failed = False
    for aid, cve in inventory().items():
        try:
            print(aid, cve, ingest(aid, cve, refresh=args.refresh), flush=True)
        except HTTPError as exc:
            failed = True
            print(aid, "HTTP", exc.code)
            if exc.code in (403, 429):
                headers = exc.headers or {}
                print("Batch stopped. Access denied or rate limited.",
                      "Retry-After", headers.get("Retry-After", "unknown"),
                      "Reset (epoch)", headers.get("X-RateLimit-Reset", "unknown"))
                break
        except (OSError, HTTPException, ValueError, RecursionError) as exc:
            failed = True
            print(aid, "failed", exc)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
