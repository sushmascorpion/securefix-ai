"""Strict JSON chat completion transport. No request or response logging."""
import json
import os
import time

import requests

URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_MODEL = "openai/gpt-4.1-mini"


class GenerationError(RuntimeError):
    pass


class InvalidResponse(GenerationError):
    """The chat response could not be parsed as a single completed plan."""


def settings():
    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    model = os.environ.get("OPENROUTER_MODEL", DEFAULT_MODEL).strip()
    if not key or not model:
        raise GenerationError("Set OPENROUTER_API_KEY and a nonempty OPENROUTER_MODEL.")
    return key, model


def unique_keys(pairs):
    obj = dict(pairs)
    if len(pairs) != len(obj):
        raise ValueError("Duplicate response field")
    return obj


def complete(messages, schema):
    key, model = settings()
    payload = dict(model=model, messages=messages, temperature=0, max_tokens=1600,
                   provider={"require_parameters": True},
                   response_format={"type": "json_schema", "json_schema": {
                       "name": "remediation_plan", "strict": True, "schema": schema}})
    for attempt in range(3):
        try:
            response = requests.post(URL, headers={"Authorization": "Bearer " + key},
                                     json=payload, timeout=(8, 60), allow_redirects=False)
        except (requests.Timeout, requests.ConnectionError):
            reason = "timeout or connection failure"
        except requests.RequestException:
            raise GenerationError("OpenRouter request failed.") from None
        else:
            status = response.status_code
            if status == 200:
                try:
                    body = response.json()
                    if "error" in body:
                        raise GenerationError("OpenRouter reported an API failure.")
                    choice = body["choices"][0]
                    message = choice["message"]
                    if (choice["finish_reason"] != "stop" or message.get("refusal")
                            or message.get("tool_calls") or not isinstance(message["content"], str)):
                        raise ValueError
                    result = json.loads(message["content"], object_pairs_hook=unique_keys)
                    if not isinstance(result, dict):
                        raise ValueError
                    return result
                except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError):
                    raise InvalidResponse("Invalid or incomplete OpenRouter response.") from None
            reason = f"HTTP {status}"
            if status not in (408, 429) and not 500 <= status < 600:
                break
        if attempt < 2:
            time.sleep(2 ** attempt)
    raise GenerationError(f"OpenRouter unavailable ({reason}).")
