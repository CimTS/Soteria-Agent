"""Local-only diff review through the CLI and both model requests."""

import io
import json
import sys
from unittest.mock import patch

import pytest

from soteria.github_action_audit import main

TEST_BASE_URL = "http://127.0.0.1:8080/v1"
TEST_MODEL = "test-model"

PATCH = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,2 +1,3 @@
 def greet(user):
+    logger.info(user.password)
     return "hello"
"""
FINDING = {
    "file": "app.py",
    "line": 2,
    "severity": "HIGH",
    "category": "data_exposure",
    "description": "A plaintext password is logged",
    "recommendation": "Remove logging",
    "confidence": 0.98,
}
KEEP = {"keep_finding": True, "confidence_score": 9, "justification": "Confirmed in patch"}


def response(result):
    return json.dumps(
        {
            "model": TEST_MODEL,
            "choices": [{"message": {"content": json.dumps(result)}, "finish_reason": "stop"}],
        }
    ).encode()


@pytest.fixture
def local(monkeypatch, tmp_path):
    for name in (
        "GITHUB_TOKEN",
        "GITHUB_REPOSITORY",
        "PR_NUMBER",
        "SOTERIA_CONFIG",
        "EXCLUDE_DIRECTORIES",
        "SOTERIA_TIMEOUT_MINUTES",
        "CUSTOM_SECURITY_SCAN_INSTRUCTIONS",
        "FALSE_POSITIVE_FILTERING_INSTRUCTIONS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SOTERIA_BASE_URL", TEST_BASE_URL)
    monkeypatch.setenv("SOTERIA_MODEL", TEST_MODEL)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(PATCH.encode())))
    with (
        patch("soteria.glimmer.http.client.HTTPConnection") as http,
        patch("soteria.changes.http.client.HTTPSConnection") as github,
    ):
        conn = http.return_value
        conn.getresponse.return_value.status = 200
        yield conn
        github.assert_not_called()


def test_local_stdin_both_passes_no_github(local, capsys, tmp_path, monkeypatch):
    for variable, policy in [
        ("CUSTOM_SECURITY_SCAN_INSTRUCTIONS", "Check app policy"),
        ("FALSE_POSITIVE_FILTERING_INSTRUCTIONS", "Keep app findings"),
    ]:
        path = tmp_path / variable
        path.write_text(policy)
        monkeypatch.setenv(variable, str(path))
    local.getresponse.return_value.read.side_effect = [response({"findings": [FINDING]}), response(KEEP)]
    assert main(["--diff", "-"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["findings"][0]["_filter_metadata"]["confidence_score"] == 9
    assert report["analysis_summary"]["high_severity"] == 1
    assert report["filtering_summary"]["model_errors"] == 0
    scan, check = [json.loads(c.args[2]) for c in local.request.call_args_list]
    assert scan["model"] == check["model"] == TEST_MODEL
    assert "\n\nAdditional review policy\n\nCheck app policy" in scan["messages"][0]["content"]
    assert "Keep app findings" in check["messages"][0]["content"]
    for call in (scan, check):
        assert "user.password" not in call["messages"][0]["content"]
        assert "user.password" in call["messages"][1]["content"]


def test_empty_findings_valid(local, capsys):
    local.getresponse.return_value.read.return_value = response({"findings": []})
    assert main(["--diff", "-"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []
    local.request.assert_called_once()


def test_exclusions_before_inference(local, capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("EXCLUDE_DIRECTORIES", "./private/,docs")
    path = tmp_path / "local.diff"
    path.write_text(PATCH + PATCH.replace("app.py", "src/private/log.py").replace("password", "OMITTED"))
    local.getresponse.return_value.read.return_value = response({"findings": []})
    assert main(["--diff", str(path)]) == 0
    assert b"OMITTED" not in local.request.call_args.args[2]
    summary = json.loads(capsys.readouterr().out)["analysis_summary"]
    assert summary["files_reviewed"] == summary["files_excluded"] == 1


@pytest.mark.parametrize(
    "answer",
    [
        {},
        {"findings": None},
        {"findings": "ok"},
        {"findings": [{}]},
        {"findings": [], "analysis_summary": {"review_completed": False}},
        {"findings": [], "review_completed": False},
        *[
            {"findings": [{**FINDING, key: value}]}
            for key, value in [
                ("line", True),
                ("line", -1),
                ("line", 500),
                ("side", "LEFT"),
                ("description", ""),
                ("confidence", 9),
                ("file", "../not-in-diff.py"),
                ("severity", "unknown"),
                ("category", None),
            ]
        ],
    ],
)
def test_broken_review_never_passes(local, capsys, answer):
    local.getresponse.return_value.read.return_value = response(answer)
    assert main(["--diff", "-"]) == 2
    assert set(json.loads(capsys.readouterr().out)) == {"error"}


def test_filter_failure_is_visible_and_retains_high(local, capsys):
    local.getresponse.return_value.read.side_effect = [response({"findings": [FINDING]}), TimeoutError()]
    assert main(["--diff", "-"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["filtering_summary"]["model_errors"] == 1
    assert result["findings"][0]["_filter_metadata"]["error"]


def test_valid_filter_exclusion(local, capsys):
    local.getresponse.return_value.read.side_effect = [
        response({"findings": [FINDING]}),
        response({"keep_finding": False, "confidence_score": 2, "justification": "Test only"}),
    ]
    assert main(["--diff", "-"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == []
    assert report["filtering_summary"]["excluded_findings_details"][0]["finding"] == FINDING


@pytest.mark.parametrize("flags, expected", [([], 1), (["--strict"], 2)])
def test_high_confidence_exclusion_never_gives_clean_exit(local, capsys, flags, expected):
    local.getresponse.return_value.read.side_effect = [
        response({"findings": [FINDING]}),
        response({"keep_finding": False, "confidence_score": 8, "justification": "Example"}),
    ]
    assert main([*flags, "--diff", "-"]) == expected
    report = json.loads(capsys.readouterr().out)
    assert report["findings"][0]["confidence"] == FINDING["confidence"]
    summary = report["filtering_summary"]
    assert summary["model_errors"] == 1
    assert summary["excluded_findings"] == 0
    assert summary["filter_analysis"][0]["average_confidence"] is None


def test_oversize_second_opinion_retained_without_sending(local, monkeypatch, capsys):
    dense = PATCH.replace("logger.info(user.password)", "\\" * 32000)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(dense.encode())))
    local.getresponse.return_value.read.return_value = response({"findings": [FINDING]})
    assert main(["--diff", "-"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["filtering_summary"]["model_errors"] == 1
    assert report["findings"][0]["file"] == "app.py"
    local.request.assert_called_once()


@pytest.mark.parametrize("source", ["stdin", "file"])
def test_diff_read_limit(local, monkeypatch, tmp_path, source, capsys):
    monkeypatch.setattr(
        "soteria.github_action_audit.MAX_DIFF_BYTES", len(PATCH.encode()) - 1, raising=False
    )
    path = tmp_path / "change.diff"
    path.write_bytes(PATCH.encode())
    assert main(["--diff", "-" if source == "stdin" else str(path)]) == 2
    assert "diff" in json.loads(capsys.readouterr().out)["error"].lower()
    local.request.assert_not_called()


def test_oversize_policy_file_read_is_bounded(local, monkeypatch, capsys):
    monkeypatch.setenv("CUSTOM_SECURITY_SCAN_INSTRUCTIONS", "policy")
    with patch("pathlib.Path.open") as opened:
        stream = opened.return_value.__enter__.return_value
        stream.read.return_value = b"a" * 8193
        assert main(["--diff", "-"]) == 2
    stream.read.assert_called_once_with(8193)
    assert "8192" in json.loads(capsys.readouterr().out)["error"]
    local.request.assert_not_called()
