"""Versioned local retrieval. Only embedding inputs go to the API."""
import argparse
import json
import os
import time
import uuid
from contextlib import contextmanager

from filelock import FileLock, Timeout

from . import active_corpus, advisories, chunking, embeddings, lexical
from .advisories import checksum, write_atomic
from .chunking import encode, fingerprint

ROOT = advisories.DATA / "retrieval"
SCHEMA = 1
COLLECTION = "securefix"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load_chunks(directory=chunking.OUT):
    manifest = json.loads((directory / "chunk_manifest.json").read_bytes())
    docs = json.loads((directory / "active_corpus.json").read_bytes())["documents"]
    sources = {d["document_id"]: d for d in docs}
    payload = (directory / "chunks.jsonl").read_bytes()
    require(len(sources) == len(docs) and sources.keys() == manifest["documents"].keys()
            and checksum(payload) == manifest["sha256"], "Inconsistent chunk inputs")
    rows = {}
    for line in payload.splitlines():
        row = json.loads(line)
        key = row["chunk_id"]
        doc = sources[row["document_id"]]
        require(key not in rows and checksum(row["content"].encode()) == row["content_checksum"]
                and row["document_version"] == doc["document_version"]
                and row["source_url"] == doc["source_url"] and row["review_status"] == doc["review_status"],
                "Duplicate or inconsistent chunk")
        warnings = list(doc["warnings"])
        if row["review_status"] == "pending_review":
            warnings.append("Pending human review.")
        rows[key] = dict(row, warnings=warnings, references=doc["references"],
                         citation_path=doc["local_path"])
    expected = [key for d in manifest["documents"].values() for key in d["chunk_ids"]]
    require(len(expected) == len(rows) and set(expected) == rows.keys(), "Missing chunk IDs")
    return rows


def metadata(row):
    return {"chunk_id": row["chunk_id"], "document_id": row["document_id"],
            "content_checksum": row["content_checksum"], "review_status": row["review_status"],
            "category": row["category"], "chunk_type": row["chunk_type"],
            "original": encode({k: v for k, v in row.items() if k != "content"}).decode()}


@contextmanager
def collection(path, create=False):
    import chromadb
    from chromadb.config import Settings
    if not create:
        require(path.is_dir(), "Missing Chroma index")
    client = chromadb.PersistentClient(path=str(path.resolve()), settings=Settings(anonymized_telemetry=False))
    try:
        if create:
            db = client.create_collection(COLLECTION, embedding_function=None,
                                          configuration={"hnsw": {"space": "cosine"}})
        else:
            db = client.get_collection(COLLECTION, embedding_function=None)
        yield db
    finally:
        client.close()


def validate_dense(db, rows, config):
    require(db.count() == len(rows), "Dense count mismatch")
    require(db.configuration["hnsw"]["space"] == "cosine", "Unexpected Chroma distance metric")
    data = db.get(include=["documents", "metadatas", "embeddings"])
    require(set(data["ids"]) == rows.keys(), "Dense IDs differ")
    for i, key in enumerate(data["ids"]):
        require(data["documents"][i] == rows[key]["content"]
                and data["metadatas"][i] == metadata(rows[key]), "Dense metadata mismatch")
        embeddings.validate(data["embeddings"][i].tolist(), config)


def vectors_for(rows, root, config, embed, previous, previous_path):
    """Reuse by text hash even across ID changes. A batch is durable before the next call."""
    cache = root / "cache" / fingerprint(config)
    texts = {r["content_checksum"]: r["content"] for r in rows.values()}
    vectors = {}
    for digest in texts:
        path = cache / (digest + ".json")
        if path.exists():
            try:
                saved = json.loads(path.read_bytes())
                if saved["hash"] == fingerprint([digest, config, saved["vector"]]):
                    vectors[digest] = embeddings.validate(saved["vector"], config)
            except (KeyError, ValueError, TypeError):
                pass
    if previous and previous["embedding"] == config:
        missing = {key: sha for key, sha in previous["checksums"].items()
                   if sha in texts and sha not in vectors}
        if missing:
            with collection(previous_path / "dense") as db:
                old = db.get(ids=list(missing), include=["embeddings"])
                for key, vector in zip(old["ids"], old["embeddings"]):
                    vectors[missing[key]] = embeddings.validate(vector.tolist(), config)
    pending = [sha for sha in texts if sha not in vectors]
    for i in range(0, len(pending), embeddings.BATCH):
        batch = pending[i:i + embeddings.BATCH]
        result = embed([texts[sha] for sha in batch], config)
        require(len(result) == len(batch), "Incomplete embedding batch")
        for sha, vec in zip(batch, result):
            vectors[sha] = embeddings.validate(vec, config)
            write_atomic(cache / (sha + ".json"), encode(dict(vector=vec, hash=fingerprint([sha, config, vec]))))
    return vectors, len(pending)


def active(root):
    pointer = root / "active.json"
    if not pointer.exists():
        return None, None
    ref = json.loads(pointer.read_bytes())
    version = uuid.UUID(hex=ref["version"]).hex
    path = root / "versions" / version
    payload = (path / "manifest.json").read_bytes()
    require(checksum(payload) == ref["sha256"], "Corrupt version manifest")
    return json.loads(payload), path


def read_index(path, manifest):
    rows = json.loads((path / "rows.json").read_bytes())
    sparse = json.loads((path / "bm25.json").read_bytes())
    require(fingerprint(rows) == manifest["rows_hash"] and fingerprint(sparse) == manifest["bm25_hash"]
            and rows.keys() == sparse["lengths"].keys() == manifest["checksums"].keys(),
            "Index integrity failure")
    return rows, sparse


def publish(rows, root, config, embed):
    previous, old_path = active(root)
    checks = {key: row["content_checksum"] for key, row in rows.items()}
    require(rows and all(key == row["chunk_id"] and checksum(row["content"].encode()) == checks[key]
                         for key, row in rows.items()), "Empty or invalid inventory")
    old = previous["checksums"] if previous else {}
    hashes = {key: fingerprint(row) for key, row in rows.items()}
    old_hashes = previous.get("row_hashes", {}) if previous else {}
    common = checks.keys() & old.keys()
    changes = dict(added=len(checks.keys() - old.keys()), removed=len(old.keys() - checks.keys()),
                   modified=sum(checks[k] != old[k] for k in common),
                   metadata_only=sum(checks[k] == old[k] and hashes[k] != old_hashes.get(k) for k in common))
    stamp = fingerprint(rows)
    if (previous and previous["schema"] == SCHEMA and previous["embedding"] == config
            and previous["rows_hash"] == stamp and checks == old):
        read_index(old_path, previous)
        with collection(old_path / "dense") as db:
            validate_dense(db, rows, config)
        return dict(**changes, indexed=len(rows), embedded=0, version=old_path.name, reused=len(rows))
    sparse = lexical.build(rows)
    vectors, generated = vectors_for(rows, root, config, embed, previous, old_path)
    version = uuid.uuid4().hex
    path = root / "versions" / version
    manifest = dict(schema=SCHEMA, embedding=config, space="cosine", checksums=checks, row_hashes=hashes,
                    rows_hash=stamp, bm25_hash=fingerprint(sparse), indexed=len(rows))
    write_atomic(path / "rows.json", encode(rows))
    write_atomic(path / "bm25.json", encode(sparse))
    ids = sorted(rows)
    with collection(path / "dense", create=True) as db:
        for start in range(0, len(ids), 128):
            batch = ids[start:start + 128]
            db.add(ids=batch, embeddings=[vectors[checks[k]] for k in batch],
                   documents=[rows[k]["content"] for k in batch], metadatas=[metadata(rows[k]) for k in batch])
    with collection(path / "dense") as db:
        validate_dense(db, rows, config)
    saved, index = read_index(path, manifest)
    require(lexical.build(saved) == index, "BM25 validation failed")
    payload = encode(manifest)
    write_atomic(path / "manifest.json", payload)
    write_atomic(root / "active.json", encode(dict(version=version, sha256=checksum(payload))))
    return dict(**changes, indexed=len(rows), embedded=generated, version=version, reused=len(rows)-generated)


def refresh(root=ROOT, *, update_sources=False, embed=embeddings.embed, config=embeddings.CONFIG,
            chunks=chunking.OUT):
    root.mkdir(parents=True, exist_ok=True)
    with FileLock(str(root / "refresh.lock"), timeout=0):
        if update_sources:
            for aid, cve in advisories.inventory().items():
                advisories.ingest(aid, cve, refresh=True)
            chunking.build(active_corpus.load(), chunks)
        return publish(load_chunks(chunks), root, config, embed)


def retrieve(query, mode="hybrid", k=5, root=ROOT, embed=embeddings.embed):
    require(mode in ("dense", "sparse", "hybrid") and k > 0 and query.strip(), "Invalid query or top K")
    manifest, path = active(root)
    if manifest:
        rows, sparse = read_index(path, manifest)
    elif mode == "sparse":
        rows = load_chunks()
        sparse = lexical.build(rows)
    else:
        raise RuntimeError("No published dense index. Run the index command first.")
    limit = min(len(rows), max(k, 30) if mode == "hybrid" else k)
    ranks = {}
    if mode != "dense":
        ranks["sparse"] = lexical.search(sparse, query, limit)
    if mode != "sparse":
        config = manifest["embedding"]
        vector = embeddings.validate(embed([query], config)[0], config)
        with collection(path / "dense") as db:
            result = db.query(query_embeddings=[vector], n_results=limit, include=["distances"])
        ranks["dense"] = [(key, 1 - distance) for key, distance in zip(result["ids"][0], result["distances"][0])]
    ranking = lexical.fuse(ranks.values(), k) if mode == "hybrid" else ranks[mode]
    return [dict(rows[key], score=score, mode=mode, index_version=path.name if path else None,
                 ranks={name: next((i for i, (id_, _) in enumerate(items, 1) if id_ == key), None)
                        for name, items in ranks.items()}) for key, score in ranking]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["index", "refresh", "search"])
    parser.add_argument("query", nargs="?", default="")
    parser.add_argument("--mode", choices=["dense", "sparse", "hybrid"], default="hybrid")
    parser.add_argument("--top-k", type=int, default=5)
    args = parser.parse_args()
    start = time.perf_counter()
    try:
        if args.action == "search":
            output = retrieve(args.query, args.mode, args.top_k)
        else:
            if args.action == "refresh" and not os.getenv("OPENAI_API_KEY"):
                raise RuntimeError("Set OPENAI_API_KEY before source refresh")
            output = refresh(update_sources=args.action == "refresh")
    except Timeout:
        parser.exit(1, "Another index refresh is running.\n")
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(dict(result=output, elapsed_ms=round((time.perf_counter()-start)*1000, 2)), indent=2))


if __name__ == "__main__":
    main()
