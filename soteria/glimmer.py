"""A small, loopback-only chat completions client for llama.cpp."""

import http.client
import json
import os
from urllib.parse import urlsplit

DEFAULT_BASE_URL = "http://127.0.0.1:11450/v1"
DEFAULT_MODEL = "Muse-Glimmer-1.5-30B"
# Conservative UTF-8 allowance for the actual chat content, including any
# embedded JSON, with room for generation and the server's chat template.
MAX_PROMPT_BYTES = 54 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class GlimmerError(RuntimeError):
    """The local server did not return a complete JSON result."""


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _invalid_number(value):
    raise ValueError("Non-finite JSON number")


def _parse_json(text):
    return json.loads(text, object_pairs_hook=_unique_fields, parse_constant=_invalid_number)


class GlimmerClient:
    def __init__(self):
        endpoint = urlsplit(os.getenv("SOTERIA_BASE_URL") or DEFAULT_BASE_URL)
        if (
            endpoint.scheme != "http"
            or endpoint.hostname not in ("127.0.0.1", "::1", "localhost")
            or endpoint.username is not None
            or endpoint.query
            or endpoint.fragment
            or endpoint.path.rstrip("/") != "/v1"
            or not endpoint.port
        ):
            raise ValueError(
                "SOTERIA_BASE_URL must be http://127.0.0.1:PORT/v1 or an equivalent loopback URL"
            )
        self.host = "::1" if endpoint.hostname == "::1" else "127.0.0.1"
        self.port = endpoint.port
        self.model = (os.getenv("SOTERIA_MODEL") or DEFAULT_MODEL).strip()
        if not self.model:
            raise ValueError("SOTERIA_MODEL must name a local model")
        timeout = os.getenv("SOTERIA_TIMEOUT_MINUTES") or "20"
        if not timeout.isdecimal() or not 1 <= int(timeout) <= 1440:
            raise ValueError("SOTERIA_TIMEOUT_MINUTES must be an integer from 1 to 1440")
        self.timeout_seconds = int(timeout) * 60

    def complete(self, system: str, user: str) -> dict:
        if len(system.encode()) + len(user.encode()) > MAX_PROMPT_BYTES:
            raise GlimmerError("Glimmer prompt exceeds the 54 KiB input limit")
        # Direct connection. No proxy environment, redirects, GitHub token or fallback service.
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
            "temperature": 0,
            "reasoning_effort": "low",
            "chat_template_kwargs": {"reasoning_effort": "low"},
            "max_tokens": 8192,
            "response_format": {"type": "json_object"},
        }
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_seconds)
        try:
            conn.request(
                "POST",
                "/v1/chat/completions",
                json.dumps(payload).encode(),
                {"Content-Type": "application/json"},
            )
            response = conn.getresponse()
            if response.status != 200:
                raise GlimmerError(f"Glimmer returned HTTP {response.status}")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise GlimmerError("Glimmer response too large")
        except (OSError, http.client.HTTPException) as exc:
            raise GlimmerError(
                f"Glimmer connection failed ({type(exc).__name__}). Check the local tunnel."
            ) from exc
        finally:
            conn.close()

        try:
            envelope = _parse_json(raw)
            if envelope.get("model") != self.model:
                raise GlimmerError("Unexpected model served by the local endpoint")
            choice = envelope["choices"][0]
            if choice["finish_reason"] != "stop":
                raise GlimmerError("Glimmer did not finish the response")
            content = choice["message"]["content"]
            result = _parse_json(content)
            if not isinstance(result, dict) or "error" in result:
                raise GlimmerError("Expected a JSON result object from Glimmer")
            return result
        except (KeyError, IndexError, TypeError, AttributeError, ValueError, RecursionError) as exc:
            raise GlimmerError("Invalid JSON response from Glimmer") from exc
