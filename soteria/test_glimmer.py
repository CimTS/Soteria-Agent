"""Exercise the HTTP contract without opening a socket."""

import http.client
import json
from unittest.mock import patch

import pytest

from soteria.glimmer import (
    MAX_RESPONSE_BYTES,
    GlimmerClient,
    GlimmerError,
)

MAX_CONFIG_BYTES = 8192

TEST_BASE_URL = "http://127.0.0.1:8080/v1"
TEST_MODEL = "test-model"


@pytest.fixture(autouse=True)
def isolated_config(monkeypatch, tmp_path):
    for key in (
        "SOTERIA_CONFIG",
        "SOTERIA_BASE_URL",
        "SOTERIA_MODEL",
        "SOTERIA_TIMEOUT_MINUTES",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("GITHUB_TOKEN", "github-only")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid")
    with patch("soteria.glimmer.http.client.HTTPConnection") as http:
        http.return_value.getresponse.return_value.status = 200
        yield http


@pytest.fixture
def env_target(monkeypatch):
    monkeypatch.setenv("SOTERIA_BASE_URL", TEST_BASE_URL)
    monkeypatch.setenv("SOTERIA_MODEL", TEST_MODEL)


def write_config(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def envelope(content, reason="stop", model=TEST_MODEL):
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


def test_requires_base_url_and_model_when_unconfigured(isolated_config):
    with pytest.raises(ValueError, match="SOTERIA_BASE_URL"):
        GlimmerClient()
    isolated_config.assert_not_called()


def test_requires_model_when_only_base_url_configured(isolated_config, monkeypatch):
    monkeypatch.setenv("SOTERIA_BASE_URL", TEST_BASE_URL)
    with pytest.raises(ValueError, match="SOTERIA_MODEL"):
        GlimmerClient()
    isolated_config.assert_not_called()


def test_loads_default_user_config_and_ignores_cwd_config(isolated_config, monkeypatch, tmp_path):
    home = tmp_path / "home"
    cwd = tmp_path / "repo"
    cwd.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(cwd)
    write_config(
        home / ".config" / "soteria" / "config.json",
        {"base_url": TEST_BASE_URL, "model": TEST_MODEL, "timeout_minutes": 3},
    )
    write_config(
        cwd / "config.json",
        {"base_url": "http://127.0.0.1:9999/v1", "model": "untrusted"},
    )
    write_config(
        cwd / "soteria.config.json",
        {"base_url": "http://127.0.0.1:9999/v1", "model": "untrusted"},
    )
    conn = isolated_config.return_value
    conn.getresponse.return_value.read.return_value = envelope('{"findings":[]}')
    assert GlimmerClient().complete("policy", "patch") == {"findings": []}
    isolated_config.assert_called_once_with("127.0.0.1", 8080, timeout=180)
    method, path, body, headers = conn.request.call_args.args
    assert (method, path) == ("POST", "/v1/chat/completions")
    assert headers == {"Content-Type": "application/json"}
    assert b"github-only" not in body
    assert json.loads(body) == {
        "model": TEST_MODEL,
        "messages": [{"role": "system", "content": "policy"}, {"role": "user", "content": "patch"}],
        "stream": False,
        "temperature": 0,
        "max_tokens": 8192,
        "response_format": {"type": "json_object"},
        "reasoning_effort": "low",
        "chat_template_kwargs": {"reasoning_effort": "low"},
    }
    conn.getresponse.return_value.read.assert_called_once_with(MAX_RESPONSE_BYTES + 1)
    conn.close.assert_called_once()


def test_explicit_config_and_env_precedence(isolated_config, monkeypatch, tmp_path):
    cfg = tmp_path / "custom.json"
    write_config(
        cfg,
        {"base_url": "http://127.0.0.1:8081/v1", "model": "cfg-model", "timeout_minutes": 5},
    )
    monkeypatch.setenv("SOTERIA_CONFIG", str(cfg))
    monkeypatch.setenv("SOTERIA_BASE_URL", "http://localhost:8082/v1/")
    monkeypatch.setenv("SOTERIA_MODEL", "alias")
    monkeypatch.setenv("SOTERIA_TIMEOUT_MINUTES", "2")
    conn = isolated_config.return_value
    conn.getresponse.return_value.read.return_value = envelope('{"ok":true}', model="alias")
    assert GlimmerClient().complete("s", "u") == {"ok": True}
    isolated_config.assert_called_once_with("127.0.0.1", 8082, timeout=120)
    assert json.loads(conn.request.call_args.args[2])["model"] == "alias"


def test_missing_explicit_config_fails(isolated_config, monkeypatch, tmp_path):
    monkeypatch.setenv("SOTERIA_CONFIG", str(tmp_path / "missing.json"))
    with pytest.raises(ValueError, match="SOTERIA_CONFIG"):
        GlimmerClient()
    isolated_config.assert_not_called()


def test_config_default_timeout_when_omitted(isolated_config, monkeypatch, tmp_path):
    cfg = tmp_path / "custom.json"
    write_config(cfg, {"base_url": TEST_BASE_URL, "model": TEST_MODEL})
    monkeypatch.setenv("SOTERIA_CONFIG", str(cfg))
    conn = isolated_config.return_value
    conn.getresponse.return_value.read.return_value = envelope('{"findings":[]}')
    assert GlimmerClient().complete("s", "u") == {"findings": []}
    isolated_config.assert_called_once_with("127.0.0.1", 8080, timeout=1200)


@pytest.mark.parametrize(
    "raw",
    [
        "[]",
        "{bad json",
        '{"base_url":"http://127.0.0.1:8080/v1","base_url":"http://127.0.0.1:8081/v1"}',
        '{"base_url":"http://127.0.0.1:8080/v1","model":"m","extra":1}',
        '{"base_url":"http://example.com:8080/v1","model":"m"}',
        '{"base_url":123,"model":"m"}',
        '{"base_url":"http://127.0.0.1:8080/v1","model":"  "}',
        '{"base_url":"http://127.0.0.1:8080/v1","model":"m","timeout_minutes":true}',
        '{"base_url":"http://127.0.0.1:8080/v1","model":"m","timeout_minutes":1.5}',
        '{"base_url":"http://127.0.0.1:8080/v1","model":"m","timeout_minutes":"5"}',
        '{"base_url":"http://127.0.0.1:8080/v1","model":"m","timeout_minutes":0}',
        '{"base_url":"http://127.0.0.1:8080/v1","model":"m","timeout_minutes":1441}',
        '{"base_url":"http://127.0.0.1:8080/v1","model":"m","timeout_minutes":null}',
        "x" * (MAX_CONFIG_BYTES + 1),
    ],
    ids=lambda r: "oversize" if len(r) > 1000 else None,
)
def test_invalid_config_file_rejected(isolated_config, monkeypatch, tmp_path, raw):
    cfg = tmp_path / "bad.json"
    cfg.write_text(raw, encoding="utf-8")
    monkeypatch.setenv("SOTERIA_CONFIG", str(cfg))
    with pytest.raises(ValueError):
        GlimmerClient()
    isolated_config.assert_not_called()


def test_whitespace_env_does_not_fall_back_to_config(isolated_config, monkeypatch, tmp_path):
    cfg = tmp_path / "custom.json"
    write_config(cfg, {"base_url": TEST_BASE_URL, "model": TEST_MODEL})
    monkeypatch.setenv("SOTERIA_CONFIG", str(cfg))
    monkeypatch.setenv("SOTERIA_BASE_URL", "   ")
    with pytest.raises(ValueError, match="SOTERIA_BASE_URL"):
        GlimmerClient()
    isolated_config.assert_not_called()


def test_whitespace_env_model_does_not_fall_back_to_config(isolated_config, monkeypatch, tmp_path):
    cfg = tmp_path / "custom.json"
    write_config(cfg, {"base_url": TEST_BASE_URL, "model": TEST_MODEL})
    monkeypatch.setenv("SOTERIA_CONFIG", str(cfg))
    monkeypatch.setenv("SOTERIA_MODEL", "   ")
    with pytest.raises(ValueError, match="SOTERIA_MODEL"):
        GlimmerClient()
    isolated_config.assert_not_called()


def test_exact_config_size_boundary_and_example_file(isolated_config, monkeypatch, tmp_path):
    from pathlib import Path

    example = Path(__file__).resolve().parents[1] / "soteria.config.example.json"
    monkeypatch.setenv("SOTERIA_CONFIG", str(example))
    client = GlimmerClient()
    assert (client.host, client.port, client.timeout_seconds) == ("127.0.0.1", 8080, 1200)

    payload = json.dumps({"base_url": TEST_BASE_URL, "model": TEST_MODEL})
    exact = tmp_path / "exact.json"
    exact.write_bytes(payload.encode("utf-8") + b" " * (MAX_CONFIG_BYTES - len(payload)))
    assert exact.stat().st_size == MAX_CONFIG_BYTES
    monkeypatch.setenv("SOTERIA_CONFIG", str(exact))
    assert GlimmerClient().model == TEST_MODEL


def test_dangling_default_config_symlink_fails(isolated_config, monkeypatch, tmp_path):
    cfg = tmp_path / ".config" / "soteria" / "config.json"
    cfg.parent.mkdir(parents=True)
    cfg.symlink_to(tmp_path / "missing.json")
    monkeypatch.setenv("SOTERIA_BASE_URL", TEST_BASE_URL)
    monkeypatch.setenv("SOTERIA_MODEL", TEST_MODEL)
    with pytest.raises(ValueError, match="config"):
        GlimmerClient()
    isolated_config.assert_not_called()


@pytest.mark.parametrize("minutes", [1, 1440])
def test_config_timeout_boundaries(isolated_config, monkeypatch, tmp_path, minutes):
    cfg = tmp_path / "custom.json"
    write_config(cfg, {"base_url": TEST_BASE_URL, "model": TEST_MODEL, "timeout_minutes": minutes})
    monkeypatch.setenv("SOTERIA_CONFIG", str(cfg))
    assert GlimmerClient().timeout_seconds == minutes * 60


def test_non_utf8_config_rejected(isolated_config, monkeypatch, tmp_path):
    cfg = tmp_path / "raw.json"
    cfg.write_bytes(b"\xff\xfe")
    monkeypatch.setenv("SOTERIA_CONFIG", str(cfg))
    with pytest.raises(ValueError, match="UTF-8"):
        GlimmerClient()
    isolated_config.assert_not_called()


def test_env_timeout_whitespace_rejected(isolated_config, env_target, monkeypatch):
    monkeypatch.setenv("SOTERIA_TIMEOUT_MINUTES", "   ")
    with pytest.raises(ValueError, match="SOTERIA_TIMEOUT_MINUTES"):
        GlimmerClient()
    isolated_config.assert_not_called()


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
def test_reject_unsafe_endpoints(endpoint, isolated_config, env_target, monkeypatch):
    monkeypatch.setenv("SOTERIA_BASE_URL", endpoint)
    with pytest.raises(ValueError):
        GlimmerClient()
    isolated_config.assert_not_called()


@pytest.mark.parametrize("minutes", ["-1", "0", "1441", "bad", "1.5"])
def test_invalid_timeout(minutes, env_target, monkeypatch):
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
def test_invalid_or_truncated_replies_are_errors(body, isolated_config, env_target):
    isolated_config.return_value.getresponse.return_value.read.return_value = body
    with pytest.raises(GlimmerError) as exc:
        GlimmerClient().complete("s", "u")
    assert "private" not in str(exc.value)


@pytest.mark.parametrize("status", [301, 307, 401, 429, 503])
def test_http_errors_and_redirects(status, isolated_config, env_target):
    conn = isolated_config.return_value
    conn.getresponse.return_value.status = status
    with pytest.raises(GlimmerError, match=str(status)):
        GlimmerClient().complete("s", "u")
    conn.request.assert_called_once()
    conn.close.assert_called_once()


@pytest.mark.parametrize(
    "error", [TimeoutError(), ConnectionRefusedError(), http.client.IncompleteRead(b"")]
)
def test_connection_errors(error, isolated_config, env_target):
    conn = isolated_config.return_value
    conn.getresponse.side_effect = error
    with pytest.raises(GlimmerError, match="connection"):
        GlimmerClient().complete("s", "u")
    conn.close.assert_called_once()


def test_ipv6_loopback(isolated_config, env_target, monkeypatch):
    monkeypatch.setenv("SOTERIA_BASE_URL", "http://[::1]:8080/v1")
    conn = isolated_config.return_value
    conn.getresponse.return_value.read.return_value = envelope('{"findings":[]}')
    assert GlimmerClient().complete("s", "u") == {"findings": []}
    isolated_config.assert_called_once_with("::1", 8080, timeout=1200)


def test_model_identity_is_required(isolated_config, env_target):
    reply = json.loads(envelope('{"findings":[]}'))
    del reply["model"]
    isolated_config.return_value.getresponse.return_value.read.return_value = json.dumps(reply).encode()
    with pytest.raises(GlimmerError, match="model"):
        GlimmerClient().complete("s", "u")


def test_full_prompt_budget_precedes_network(isolated_config, env_target):
    with pytest.raises(GlimmerError, match="prompt"):
        GlimmerClient().complete("a" * 8192, "界" * 16000)
    isolated_config.assert_not_called()
