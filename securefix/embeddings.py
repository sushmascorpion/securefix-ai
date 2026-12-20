"""OpenAI embeddings transport. No prompts, secrets or response bodies in errors."""
import math
import os
import time

import requests

CONFIG = {"provider": "openai", "model": "text-embedding-3-small", "dimensions": 1536,
          "encoding_format": "float"}
BATCH = 32


class EmbeddingError(RuntimeError):
    """Provider or configuration failure during an embedding request."""


def validate(vector, config=CONFIG):
    if (not isinstance(vector, list) or len(vector) != config["dimensions"]
            or any(type(v) not in (float, int) or not math.isfinite(v) for v in vector)
            or not 0 < math.hypot(*vector) < math.inf):
        raise ValueError("Invalid embedding vector")
    return vector


def embed(texts, config=CONFIG):
    key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not key:
        raise EmbeddingError("Set OPENAI_API_KEY to use OpenAI embeddings")
    if not 1 <= len(texts) <= BATCH:
        raise ValueError("Invalid batch size")
    payload = {k: config[k] for k in ("model", "dimensions", "encoding_format")}
    for attempt in range(4):
        try:
            response = requests.post(
                "https://api.openai.com/v1/embeddings",
                headers={"Authorization": "Bearer " + key}, json=dict(payload, input=texts),
                timeout=(10, 90), allow_redirects=False)
        except (requests.Timeout, requests.ConnectionError):
            reason = "connection failure"
        except requests.RequestException:
            raise EmbeddingError("Embedding request failed") from None
        else:
            status = response.status_code
            if status == 200:
                try:
                    body = response.json()
                    rows = sorted(body["data"], key=lambda row: row["index"])
                    if body["model"] != config["model"] or [r["index"] for r in rows] != list(range(len(texts))):
                        raise ValueError
                    return [validate(r["embedding"], config) for r in rows]
                except (KeyError, ValueError, TypeError, OverflowError):
                    raise EmbeddingError("Invalid embedding response") from None
            reason = f"HTTP {status}"
            if status not in (408, 409, 429) and not 500 <= status < 600:
                break
        if attempt < 3:
            time.sleep(2 ** attempt)
    raise EmbeddingError(f"OpenAI embeddings failed ({reason})")
