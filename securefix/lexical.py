"""BM25 over technical terms, plus reciprocal rank fusion."""
import math
import re
from collections import Counter, defaultdict

# Retain whole Maven coordinates, scoped npm packages, CVEs and dotted versions.
TERM = re.compile(r"@?[\w]+(?:[./:+-][\w]+)*")


def terms(text):
    for token in TERM.findall(text.casefold()):
        yield token
        if not token.startswith(("cve-", "ghsa-", "cwe-")) and not token[0].isdigit():
            for part in re.split(r"[./:+-]", token):
                if part != token and len(part) > 1:
                    yield part


def build(rows):
    postings = defaultdict(dict)
    lengths = {}
    for key, row in rows.items():
        frequencies = Counter(terms(row["content"]))
        lengths[key] = sum(frequencies.values())
        for term, freq in frequencies.items():
            postings[term][key] = freq
    if not lengths or not all(lengths.values()):
        raise ValueError("Missing searchable text")
    return {"lengths": lengths, "postings": dict(postings)}


def search(index, query, k=5, k1=1.5, b=0.75):
    lengths = index["lengths"]
    n = len(lengths)
    mean = sum(lengths.values()) / n
    scores = Counter()
    for term in dict.fromkeys(terms(query)):
        hits = index["postings"].get(term, {})
        idf = math.log1p((n - len(hits) + 0.5) / (len(hits) + 0.5))
        for key, freq in hits.items():
            norm = k1 * (1 - b + b * lengths[key] / mean)
            scores[key] += idf * freq * (k1 + 1) / (freq + norm)
    return sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))[:k]


def fuse(rankings, k=5, constant=60):
    scores = Counter()
    for ranking in rankings:
        for rank, (key, _) in enumerate(ranking, 1):
            scores[key] += 1 / (constant + rank)
    return sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))[:k]
