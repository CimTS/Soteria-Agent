"""Offline tests for the PR evaluation API and CLI."""

import json
from unittest.mock import Mock

import pytest

from soteria.evals import EvalCase, EvaluationEngine, run_single_evaluation
from soteria.evals.run_eval import main


@pytest.fixture
def review(monkeypatch):
    call = Mock(
        return_value={
            "findings": [],
            "analysis_summary": {"review_completed": True},
            "filtering_summary": {"excluded_findings": 0},
        }
    )
    monkeypatch.setattr("soteria.evals.eval_engine.review_pr", call)
    return call


def test_clean_evaluation(review, capsys):
    result = EvaluationEngine().run_evaluation(EvalCase("owner/repo", 7, "clean change"))
    review.assert_called_once_with("owner/repo", 7)
    assert result.description == "clean change"
    assert result.runtime_seconds >= 0
    assert result.success
    assert result.findings_count == 0
    assert not result.detected_vulnerabilities
    assert result.full_findings == result.findings_summary == []
    assert not capsys.readouterr().err


def test_high_findings_do_not_fail_evaluation_or_truncate_report(review):
    findings = [
        {
            "file": "a.py",
            "line": n,
            "severity": "HIGH",
            "category": "auth",
            "description": "Missing access check",
            "recommendation": "Check permissions",
        }
        for n in range(1, 13)
    ]
    review.return_value["findings"] = findings
    result = run_single_evaluation(EvalCase("owner/repo", 42))
    assert result.success
    assert result.findings_count == 12
    assert result.detected_vulnerabilities
    assert result.full_findings == findings
    assert [item["line"] for item in result.findings_summary] == list(range(1, 11))
    assert result.findings_summary[0]["title"] == "auth"
    assert result.to_dict()["analysis_summary"] == review.return_value["analysis_summary"]
    assert result.to_dict()["filtering_summary"] == review.return_value["filtering_summary"]


@pytest.mark.parametrize(
    "broken",
    [
        {"error": "failed"},
        {"findings": [], "analysis_summary": {}, "filtering_summary": {}},
        {"findings": {}, "analysis_summary": {}, "filtering_summary": {}},
        {"findings": [], "analysis_summary": {"review_completed": False}, "filtering_summary": {}},
    ],
)
def test_incomplete_report_is_never_clean(review, broken):
    review.return_value = broken
    result = run_single_evaluation(EvalCase("owner/repo", 7))
    assert not result.success
    assert result.error_message
    assert result.full_findings is None


def test_cli_writes_report_without_checkout(review, monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    review.return_value["findings"] = [{"file": "a.py", "line": 4, "severity": "HIGH"}]
    assert main(["an-owner/my.repo#15", "--verbose"]) == 0
    review.assert_called_once_with("an-owner/my.repo", 15)
    path = tmp_path / "eval_results" / "pr_an-owner_my.repo_15.json"
    report = json.loads(path.read_text())
    assert report["success"] and report["findings_count"] == 1
    assert report["full_findings"] == review.return_value["findings"]
    assert list(tmp_path.iterdir()) == [path.parent]
    output = capsys.readouterr()
    assert "an-owner/my.repo#15" in output.err
    assert "HIGH" in output.out


def test_cli_saves_failed_evaluation(review, tmp_path, capsys):
    review.side_effect = TimeoutError("Model timed out")
    assert main(["owner/repo#7", "--output-dir", str(tmp_path)]) == 1
    report = json.loads((tmp_path / "pr_owner_repo_7.json").read_text())
    assert not report["success"]
    assert "Model timed out" in report["error_message"]
    assert "Model timed out" in capsys.readouterr().err


@pytest.mark.parametrize(
    "value",
    [
        "missing-owner#1",
        "/repo#1",
        "owner/#1",
        "owner/repo#0",
        "owner/repo#-1",
        "owner/..#1",
        "owner/repo#1/other",
        "owner/repo#abc",
    ],
)
def test_invalid_case_fails_before_review(review, tmp_path, value):
    with pytest.raises(SystemExit) as exc:
        main([value, "--output-dir", str(tmp_path)])
    assert exc.value.code == 2
    review.assert_not_called()
    assert not list(tmp_path.iterdir())
