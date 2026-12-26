"""Exercise the HTTP contract without opening a socket."""

import http.client
import json
from unittest.mock import patch

import pytest

from soteria.glimmer import (
    DEFAULT_MODEL,
    MAX_RESPONSE_BYTES,
    GlimmerClient,
    GlimmerError,
)


@pytest.fixture(autouse=True)
def isolated_config(monkeypatch):
    for key in ("SOTERIA_BASE_URL", "SOTERIA_MODEL", "SOTERIA_TIMEOUT_MINUTES"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", "github-only")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid")
    with patch("soteria.glimmer.http.client.HTTPConnection") as http:
        http.return_value.getresponse.return_value.status = 200
        yield http


def envelope(content, reason="stop", model=DEFAULT_MODEL):
    return json.dumps(
        {
            "model": model,
            "choices": [
                {
                    "finish_reason": reason,
                    "message": {"content": content, "reasoning_content": "private"},
                }
            ],
        }
    ).encode()


def test_default_request(isolated_config):
    conn = isolated_config.return_value
    response = conn.getresponse.return_value
    response.read.return_value = envelope('{"findings":[]}')
    assert GlimmerClient().complete("policy", "patch") == {"findings": []}
    isolated_config.assert_called_once_with("127.0.0.1", 11450, timeout=1200)
    method, path, body, headers = conn.request.call_args.args
    assert (method, path) == ("POST", "/v1/chat/completions")
    assert headers == {"Content-Type": "application/json"}
    assert b"github-only" not in body
    assert json.loads(body) == {
        "model": "Muse-Glimmer-1.5-30B",
        "messages": [{"role": "system", "content": "policy"}, {"role": "user", "content": "patch"}],
        "stream": False,
        "temperature": 0,
        "max_tokens": 8192,
        "response_format": {"type": "json_object"},
        "reasoning_effort": "low",
        "chat_template_kwargs": {"reasoning_effort": "low"},
    }
    response.read.assert_called_once_with(MAX_RESPONSE_BYTES + 1)
    conn.close.assert_called_once()


def test_local_overrides(isolated_config, monkeypatch):
    monkeypatch.setenv("SOTERIA_BASE_URL", "http://localhost:11436/v1/")
    monkeypatch.setenv("SOTERIA_MODEL", "alias")
    monkeypatch.setenv("SOTERIA_TIMEOUT_MINUTES", "2")
    conn = isolated_config.return_value
    conn.getresponse.return_value.read.return_value = envelope('{"ok":true}', model="alias")
    assert GlimmerClient().complete("s", "u") == {"ok": True}
    isolated_config.assert_called_once_with("127.0.0.1", 11436, timeout=120)
    assert json.loads(conn.request.call_args.args[2])["model"] == "alias"


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://example.com:80/v1",
        "https://127.0.0.1:80/v1",
        "file:///etc/hosts",
        "http://bad@127.0.0.1:80/v1",
        "http://127.0.0.1:80/other",
        "http://127.0.0.1/v1",
        "http://127.0.0.1:80/v1?token=bad",
        "http://127.0.0.1:80/v1#test",
        "http://127.0.0.1.invalid:80/v1",
        "http://localhost:99999/v1",
    ],
)
def test_reject_unsafe_endpoints(endpoint, isolated_config, monkeypatch):
    monkeypatch.setenv("SOTERIA_BASE_URL", endpoint)
    with pytest.raises(ValueError):
        GlimmerClient()
    isolated_config.assert_not_called()


@pytest.mark.parametrize("minutes", ["-1", "0", "1441", "bad", "1.5"])
def test_invalid_timeout(minutes, monkeypatch):
    monkeypatch.setenv("SOTERIA_TIMEOUT_MINUTES", minutes)
    with pytest.raises(ValueError):
        GlimmerClient()


@pytest.mark.parametrize(
    "body",
    [
        b"raw response",
        b'{"choices":[]}',
        b"[]",
        b'{"error":"private"}',
        envelope('{"findings":[]}', "length"),
        envelope('{"findings":[]}', model="other"),
        envelope(None),
        envelope(""),
        envelope("[]"),
        envelope('{"error":"private"}'),
        envelope('{"a":1,"a":2}'),
        envelope('{"a": NaN}'),
        envelope('{"bad":true'),
        envelope('private {"findings":[]}'),
        envelope('{"findings":[]} trailing'),
        b"x" * (MAX_RESPONSE_BYTES + 1),
    ],
    ids=lambda b: "oversize" if len(b) > 1000 else None,
)
def test_invalid_or_truncated_replies_are_errors(body, isolated_config):
    isolated_config.return_value.getresponse.return_value.read.return_value = body
    with pytest.raises(GlimmerError) as exc:
        GlimmerClient().complete("s", "u")
    assert "private" not in str(exc.value)


@pytest.mark.parametrize("status", [301, 307, 401, 429, 503])
def test_http_errors_and_redirects(status, isolated_config):
    conn = isolated_config.return_value
    conn.getresponse.return_value.status = status
    with pytest.raises(GlimmerError, match=str(status)):
        GlimmerClient().complete("s", "u")
    conn.request.assert_called_once()
    conn.close.assert_called_once()


@pytest.mark.parametrize(
    "error", [TimeoutError(), ConnectionRefusedError(), http.client.IncompleteRead(b"")]
)
def test_connection_errors(error, isolated_config):
    conn = isolated_config.return_value
    conn.getresponse.side_effect = error
    with pytest.raises(GlimmerError, match="connection"):
        GlimmerClient().complete("s", "u")
    conn.close.assert_called_once()


def test_ipv6_loopback(isolated_config, monkeypatch):
    monkeypatch.setenv("SOTERIA_BASE_URL", "http://[::1]:11450/v1")
    conn = isolated_config.return_value
    conn.getresponse.return_value.read.return_value = envelope('{"findings":[]}')
    assert GlimmerClient().complete("s", "u") == {"findings": []}
    isolated_config.assert_called_once_with("::1", 11450, timeout=1200)


def test_model_identity_is_required(isolated_config):
    reply = json.loads(envelope('{"findings":[]}'))
    del reply["model"]
    isolated_config.return_value.getresponse.return_value.read.return_value = json.dumps(reply).encode()
    with pytest.raises(GlimmerError, match="model"):
        GlimmerClient().complete("s", "u")


def test_full_prompt_budget_precedes_network(isolated_config):
    with pytest.raises(GlimmerError, match="prompt"):
        GlimmerClient().complete("a" * 8192, "界" * 16000)
    isolated_config.assert_not_called()
