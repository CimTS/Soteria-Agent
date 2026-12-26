"""A small, loopback-only chat completions client for llama.cpp."""

import http.client
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

MAX_CONFIG_BYTES = 8192
CONFIG_KEYS = frozenset({"base_url", "model", "timeout_minutes"})
DEFAULT_CONFIG_PATH = Path(".config") / "soteria" / "config.json"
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


def _load_config() -> dict:
    # Never read config from the current working directory; reviewed repos are untrusted.
    explicit = os.getenv("SOTERIA_CONFIG")
    path = Path(explicit) if explicit else Path.home() / DEFAULT_CONFIG_PATH
    if not explicit and not path.exists() and not path.is_symlink():
        return {}
    try:
        with path.open("rb") as fh:
            raw = fh.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ValueError("Local Soteria config file could not be read (SOTERIA_CONFIG)") from exc
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError("Soteria config file exceeds 8192 bytes")
    try:
        data = _parse_json(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Soteria config file must be valid UTF-8 JSON") from exc
    if not isinstance(data, dict) or not set(data) <= CONFIG_KEYS:
        raise ValueError("Soteria config file contains invalid or unknown fields")
    return data


class GlimmerClient:
    def __init__(self):
        config = _load_config()
        env_url = os.getenv("SOTERIA_BASE_URL")
        raw_url = env_url if env_url else config.get("base_url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise ValueError("Set SOTERIA_BASE_URL or base_url in the local Soteria config file")
        endpoint = urlsplit(raw_url.strip())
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
        env_model = os.getenv("SOTERIA_MODEL")
        raw_model = env_model if env_model else config.get("model")
        if not isinstance(raw_model, str) or not raw_model.strip():
            raise ValueError("Set SOTERIA_MODEL or model in the local Soteria config file")
        self.model = raw_model.strip()
        env_timeout = os.getenv("SOTERIA_TIMEOUT_MINUTES")
        if env_timeout:
            if not env_timeout.isdecimal() or not 1 <= int(env_timeout) <= 1440:
                raise ValueError("SOTERIA_TIMEOUT_MINUTES must be an integer from 1 to 1440")
            self.timeout_seconds = int(env_timeout) * 60
        elif "timeout_minutes" in config:
            minutes = config["timeout_minutes"]
            if type(minutes) is not int or not 1 <= minutes <= 1440:
                raise ValueError("timeout_minutes must be an integer from 1 to 1440")
            self.timeout_seconds = minutes * 60
        else:
            self.timeout_seconds = 20 * 60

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
