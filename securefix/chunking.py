"""Structure-first retrieval chunks. Run python -m securefix.chunking."""
import json
import re
from collections import Counter, defaultdict
from functools import lru_cache

import tiktoken

from . import active_corpus, advisories

CONFIG = dict(version=2, model="text-embedding-3-small", encoding="cl100k_base",
              max_tokens=500, overlap=50, tokenizer=tiktoken.__version__)
OUT = advisories.DATA / "chunks"


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def fingerprint(value):
    return advisories.checksum(encode(value))


@lru_cache(maxsize=1)
def tokenizer():
    encoding = tiktoken.encoding_for_model(CONFIG["model"])
    if encoding.name != CONFIG["encoding"]:
        raise ValueError("Unexpected model encoding")
    return encoding


def count(text):
    return len(tokenizer().encode_ordinary(text))


def blocks(text):
    """Recognize headings outside fences, keeping tables and examples together."""
    lines = text.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        start = i
        line = lines[i]
        i += 1
        fence = re.match(r" {0,3}(\x60{3,}|~{3,})", line)
        if fence:
            marker = fence[1]
            while i < len(lines):
                i += 1
                if re.fullmatch(re.escape(marker[0]) + "{%d,}" % len(marker), lines[i-1].strip()):
                    break
            kind = "code"
        elif line.lstrip().startswith("|"):
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                i += 1
            kind = "table"
        elif re.match(r"^#{2,6}\s+", line):
            kind = "heading"
        else:
            kind = "text"
        yield kind, "".join(lines[start:i])


def sections(text):
    title = None
    lines = []
    for kind, line in blocks(text):
        if kind == "heading":
            if title and "".join(lines).strip():
                yield title, "".join(lines).strip("\n")
            title = line.lstrip("#").strip()
            lines = []
        elif title:
            lines.append(line)
    if title and "".join(lines).strip():
        yield title, "".join(lines).strip("\n")


def divide(text, fits, separators=(r"\n\n+", r"\n", r"(?<=[.!?])\s+", r"\s+")):
    """Keep every character, falling back to Unicode characters for long words."""
    if fits(text):
        yield text
    elif separators:
        start = 0
        for match in re.finditer(separators[0], text):
            yield from divide(text[start:match.end()], fits, separators[1:])
            start = match.end()
        if start < len(text):
            yield from divide(text[start:], fits, separators[1:])
    else:
        yield from text


def split(prefix, text, limit, overlap, issues):
    def fits(value):
        return count(prefix + value) <= limit

    if fits(text):
        yield prefix + text
        return
    issues.append(dict(unit="section", tokens=count(prefix + text)))
    if count(prefix) >= limit:
        raise ValueError(f"Context exceeds {limit} tokens: {prefix[:80]}")
    buffer = ""
    tail = ""

    def units():
        prose = ""
        for kind, line in blocks(text):
            if kind in ("code", "table"):
                if prose:
                    yield from ((part, False) for part in divide(prose, fits))
                    prose = ""
                if fits(line):
                    yield line, True
                else:
                    issues.append(dict(unit=kind, tokens=count(prefix + line)))
                    yield from ((part, False) for part in divide(line, fits))
            else:
                prose += line
        if prose:
            yield from ((part, False) for part in divide(prose, fits))

    for part, protected in units():
        if not fits(part):
            raise ValueError("A character and its section context exceed the budget")
        if buffer and not fits(buffer + part):
            yield prefix + buffer
            # Do not copy fragments of tables or code into the next chunk.
            tokens = tokenizer().encode_ordinary(tail)
            pending = ""
            for size in range(min(overlap, len(tokens)), 0, -1):
                try:
                    suffix = tokenizer().decode(tokens[-size:], errors="strict")
                except UnicodeDecodeError:
                    continue
                if fits(suffix + part):
                    pending = suffix
                    break
            buffer, tail = pending, ""
        buffer += part
        tail = "" if protected else tail + part
    if buffer:
        yield prefix + buffer


def logical_units(doc, item):
    if doc["category"] != "security_advisories":
        for title, body in sections(item):
            yield "section", title, f"{doc['title']} — {title}\n\n", body, {}
        return
    identity = f"{item['cve_id']} · {item['advisory_id']} — {item['title']}"
    warning = " ".join(doc["warnings"])
    context = f"{identity}\nCWE: {', '.join(item['cwes']) or 'Unavailable'}"
    prefix = f"{context}\n{advisories.metrics(item)}\nReview: {warning}\n\n"
    yield "overview", "Vulnerability overview", prefix, item["description"], {}
    for package in item["packages"]:
        name, eco = package["name"], package["ecosystem"]
        body = (f"{context}\nSeverity: {item['severity']}\nPackage: {name} ({eco})\n"
                f"Affected range: {package['affected']}\n"
                f"Historical first patch: {package['patch'] or 'Not supplied'}\nReview: {warning}")
        yield "package", f"{eco} / {name}", "", body, package


def chunk_document(doc, item, config=CONFIG):
    limit, overlap = config["max_tokens"], config["overlap"]
    if not 0 <= overlap < limit:
        raise ValueError("Invalid overlap")
    base = {key: doc[key] for key in ("document_id", "document_version", "category", "source_url",
            "source_organization", "source_updated_at", "cve_ids", "cwe_ids", "classification",
            "technologies", "frameworks", "review_status")}
    rows, issues = [], []
    occurrences = Counter()
    for kind, title, prefix, text, package in logical_units(doc, item):
        if kind == "package" and count(text) > limit:
            raise ValueError(f"{doc['document_id']} {title} package exceeds {limit}: {count(text)} tokens")
        warnings = []
        for content in split(prefix, text, limit, overlap, warnings):
            digest = advisories.checksum(content.encode())
            identity = [doc["document_id"], kind, title, digest, config]
            key = fingerprint(identity)
            occurrences[key] += 1
            rows.append(dict(**base, chunk_id=fingerprint([key, occurrences[key]]),
                             chunk_index=len(rows), section_title=title, chunk_type=kind,
                             package_name=package.get("name"), ecosystem=package.get("ecosystem"),
                             affected_version_range=package.get("affected"),
                             historical_patched_version=package.get("patch"), current_upgrade_target=None,
                             token_count=count(content), content_checksum=digest, content=content))
        issues.extend(dict(document_id=doc["document_id"], section=title, **w) for w in warnings)
    if not rows:
        raise ValueError(f"No sections for {doc['document_id']}")
    return rows, issues


def prior(out, config):
    manifest = out / "chunk_manifest.json"
    chunks = out / "chunks.jsonl"
    if manifest.exists() and chunks.exists():
        meta = json.loads(manifest.read_bytes())
        payload = chunks.read_bytes()
        if meta["configuration"] == config and meta["sha256"] == advisories.checksum(payload):
            grouped = defaultdict(list)
            for line in payload.splitlines():
                row = json.loads(line)
                grouped[row["document_id"]].append(row)
            return meta["documents"], grouped
    return {}, {}


def build(documents, out=OUT, config=CONFIG):
    old, cache = prior(out, config)
    results, records, warnings = [], {}, []
    changes = dict(added=[], changed=[], unchanged=[], removed=sorted(old.keys() - documents.keys()))
    for key, (doc, item) in sorted(documents.items()):
        if key != doc["document_id"]:
            raise ValueError("Document key mismatch")
        stamp = fingerprint([doc, item])
        if key in cache and old[key]["fingerprint"] == stamp:
            rows, issues = cache[key], old[key]["oversized_units"]
            changes["unchanged"].append(key)
        else:
            rows, issues = chunk_document(doc, item, config)
            changes["changed" if key in old else "added"].append(key)
        records[key] = dict(fingerprint=stamp, chunk_ids=[r["chunk_id"] for r in rows],
                            oversized_units=issues)
        warnings.extend(issues)
        results.extend(rows)
    sizes = [r["token_count"] for r in results]
    if max(sizes, default=0) > config["max_tokens"] or len({r["chunk_id"] for r in results}) != len(results):
        raise ValueError("Duplicate chunk ID or token overflow")
    stats = dict(documents=len(records), chunks=len(results), tokens=sum(sizes),
                 minimum=min(sizes, default=0), maximum=max(sizes, default=0),
                 average=round(sum(sizes)/len(sizes), 2) if sizes else 0,
                 categories=Counter(r["category"] for r in results), oversized_units=warnings)
    payload = b"".join(encode(r) + b"\n" for r in results)
    manifest = dict(configuration=config, documents=records, sha256=advisories.checksum(payload))
    files = {"active_corpus.json": {"documents": [documents[k][0] for k in sorted(documents)]},
             "statistics.json": stats, "chunk_manifest.json": manifest}
    examples = []
    for kind in ("overview", "package", "section"):
        example = next((r for r in results if r["chunk_type"] == kind), None)
        if example:
            examples.append(example)
    files["examples.json"] = examples
    outputs = {"chunks.jsonl": payload}
    for name, value in files.items():
        outputs[name] = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
    for name, data in outputs.items():
        path = out / name
        if not path.exists() or path.read_bytes() != data:
            advisories.write_atomic(path, data)
    return stats, changes


if __name__ == "__main__":
    stats, changes = build(active_corpus.load())
    print(json.dumps(stats, indent=2))
    print({k: len(v) for k, v in changes.items()})
