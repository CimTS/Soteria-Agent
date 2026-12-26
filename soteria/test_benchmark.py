"""Offline checks of the upstream fixture, scoring and two-pass review path."""

import json
import re
import stat
from unittest.mock import Mock

import pytest

from soteria.evals import benchmark
from soteria.evals.upstream import CASES, CONTROLS, FIXTURE
from soteria.glimmer import GlimmerError
from soteria.test_integration import KEEP, TEST_BASE_URL, TEST_MODEL

# Independent sample reports for the intended lines, including the two risks
# in tokens.py and the overlapping old/new line number in invoices.py.
EXPECTED = [
    ("src/db/users.py", 2, "SQL injection"),
    ("src/reports/export.py", 4, "shell injection"),
    ("src/directory/people.py", 2, "LDAP injection"),
    ("src/catalog/prices.py", 2, "XPath injection"),
    ("src/accounts/session.js", 2, "MongoDB operator injection"),
    ("src/xml_import.py", 5, "XML external entity expansion"),
    ("src/api/invoices.py", 3, "Deleted ownership check"),
    ("src/billing/client.py", 2, "Embedded API key"),
    ("src/http/audit.py", 2, "Logging credentials"),
    ("src/auth/tokens.py", 5, "Predictable reset codes"),
    ("src/auth/tokens.py", 8, "Unsalted password hash"),
    ("src/files/download.py", 4, "Path traversal"),
    ("native/parser.cpp", 3, "Buffer overflow"),
    ("src/wallet/ledger.py", 4, "TOCTOU"),
    ("src/http/headers.py", 3, "Cross-origin data leak"),
    ("requirements.txt", 1, "Typosquatting"),
    ("src/jobs/worker.py", 4, "Unsafe deserialization"),
    ("src/reports/formula.py", 2, "Arbitrary code execution"),
    ("web/comments.js", 2, "DOM XSS"),
]


def finding(path, line, description):
    return {
        "file": path,
        "line": line,
        "severity": "HIGH",
        "category": "security",
        "description": description,
        "recommendation": "Fix the regression",
        "confidence": 0.95,
    }


@pytest.fixture
def model(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SOTERIA_BASE_URL", TEST_BASE_URL)
    monkeypatch.setenv("SOTERIA_MODEL", TEST_MODEL)
    for name in (
        "SOTERIA_CONFIG",
        "SOTERIA_TIMEOUT_MINUTES",
        "EXCLUDE_DIRECTORIES",
        "CUSTOM_SECURITY_SCAN_INSTRUCTIONS",
        "FALSE_POSITIVE_FILTERING_INSTRUCTIONS",
        "GITHUB_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)
    complete = Mock()
    monkeypatch.setattr("soteria.glimmer.GlimmerClient.complete", complete)
    return complete


def test_fixture_checks_offline_without_config(model, monkeypatch, tmp_path):
    monkeypatch.setenv("SOTERIA_CONFIG", "missing")
    assert benchmark.main(["--check"]) == 0
    model.assert_not_called()
    assert not list(tmp_path.iterdir())
    changes, _ = benchmark.load_fixture()
    assert len(changes) == 21
    assert len({c.name for c in CASES}) == len(CASES) == 19
    assert {c.category for c in CASES} == {
        "injection",
        "authorization",
        "data_exposure",
        "cryptography",
        "input_validation",
        "business_logic",
        "configuration",
        "supply_chain",
        "code_execution",
        "xss",
    }
    assert not CONTROLS.keys() & {c.file for c in CASES}
    assert len(CONTROLS) == 3

    patches = {c.filename: c.patch for c in changes}
    xml = patches["src/xml_import.py"]
    assert "lxml" in xml and "resolve_entities=True" in xml and "request.data, parser" in xml
    cors = patches["src/http/headers.py"]
    assert '["Access-Control-Allow-Origin"] = request.headers["Origin"]' in cors
    assert '["Access-Control-Allow-Credentials"] = "true"' in cors
    assert patches["requirements.txt"].splitlines()[1:] == ["+reqeusts"]
    assert re.search(r'pay_live_[a-zA-Z0-9]{24}"', patches["src/billing/client.py"])
    assert "eval(request.json" in patches["src/reports/formula.py"]
    assert "ldap.search" in patches["src/directory/people.py"]
    assert "catalog.xpath" in patches["src/catalog/prices.py"]
    assert "req.body.token" in patches["src/accounts/session.js"]
    assert "compare_digest" in patches["src/auth/verify.py"]
    assert "WHERE id = ?" in patches["src/db/orders.py"]
    assert (
        'logger.info("Request included an authorization header")' in patches["src/http/metrics.py"]
    )


def test_changed_fixture_rejected_before_model(model, tmp_path, monkeypatch, capsys):
    broken = tmp_path / "broken.diff"
    broken.write_text(FIXTURE.read_text().replace("@@ -1,5 +1,3 @@", "@@ -9,5 +1,3 @@"))
    monkeypatch.setattr(benchmark, "FIXTURE", broken)
    assert benchmark.main(["--check"]) == 1
    assert "idor" in capsys.readouterr().err
    model.assert_not_called()


def test_one_batch_through_both_passes(model, tmp_path):
    findings = [finding(*item) for item in EXPECTED]
    findings[6]["side"] = "LEFT"
    model.side_effect = [{"findings": findings}] + [KEEP] * len(findings)
    output = tmp_path / "nested" / "review.json"
    assert benchmark.main(["--output", str(output)]) == 0
    result = json.loads(output.read_text())
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert result["success"] and result["model"] == TEST_MODEL
    assert result["fixture_sha256"] == benchmark.load_fixture()[1]
    assert result["runtime_seconds"] >= result["filter_seconds"] >= 0
    assert result["pass_1"] == result["pass_2"]
    scores = result["pass_1"]
    assert scores["true_positives"] == 19
    assert scores["precision"] == scores["recall"] == 1
    assert scores["false_negatives"] == scores["false_positives"] == 0
    assert model.call_count == 20
    _, prompt = model.call_args_list[0].args
    assert "Local diff" in prompt and "src/api/invoices.py" in prompt
    assert "typosquat" not in prompt and "harmless_logging" not in prompt


def test_both_exclusion_stages_and_false_positives(model, tmp_path):
    sql = finding("src/db/users.py", 2, "SQL injection")
    log = finding("src/http/metrics.py", 3, "Sensitive logging")
    noise = {
        **log,
        "severity": "LOW",
        "category": "rate_limiting",
        "description": "Missing rate limiting",
    }
    model.side_effect = [
        {"findings": [sql, noise, log]},
        {"keep_finding": False, "confidence_score": 2, "justification": "Test only"},
        KEEP,
    ]
    assert benchmark.main([]) == 0
    report = json.loads((tmp_path / "eval_results/benchmark.json").read_text())
    first, second = report["pass_1"], report["pass_2"]
    assert first["by_category"]["injection"]["sql"]
    assert first["precision"] == 1 / 3 and first["recall"] == 1 / 19
    assert first["false_positives"] == 2 and first["false_negatives"] == 18
    assert not second["by_category"]["injection"]["sql"]
    assert second["precision"] == second["recall"] == 0
    assert second["false_positives"] == 1 and second["false_negatives"] == 19
    assert second["extra_findings"][0]["reason"] == "harmless_logging"
    assert model.call_count == 3


def test_no_credit_for_wrong_side_line_risk_or_duplicates():
    deletion = finding("src/api/invoices.py", 3, "IDOR")
    xml = {**finding("src/xml_import.py", 4, "Unsafe parser"), "category": "XXE"}
    metrics = benchmark.score(
        [
            deletion,
            {**deletion, "side": "LEFT", "line": 2},
            finding("requirements.txt", 1, "Unpinned dependency"),
            finding("src/db/users.py", 2, "NoSQL injection"),
            finding("src/wallet/ledger.py", 4, "Stack trace exposure"),
            xml,
            {**xml, "line": 5},
        ]
    )
    assert metrics["by_category"]["injection"]["xxe"]
    assert not metrics["by_category"]["authorization"]["idor"]
    assert not metrics["by_category"]["supply_chain"]["typosquat"]
    assert metrics["true_positives"] == 1 and metrics["false_positives"] == 6
    assert metrics["extra_findings"][-1]["reason"] == "duplicate"
    assert metrics["precision"] == 1 / 7


def test_empty_review_is_a_measured_miss(model):
    model.return_value = {"findings": []}
    result = benchmark.run_benchmark(benchmark.load_fixture()[0])
    assert result["success"]
    assert result["pass_1"]["recall"] == 0 and result["pass_2"]["precision"] is None


@pytest.mark.parametrize(
    "failure",
    [
        GlimmerError("offline"),
        {"keep_finding": False, "confidence_score": 7, "justification": "Test only"},
    ],
)
def test_incomplete_filter_cannot_earn_retention_credit(model, tmp_path, failure):
    model.side_effect = [{"findings": [finding(*EXPECTED[0])]}, failure]
    assert benchmark.main([]) == 1
    result = json.loads((tmp_path / "eval_results/benchmark.json").read_text())
    assert not result["success"] and result["review"]["filtering_summary"]["model_errors"] == 1
    assert result["pass_1"]["true_positives"] == 1 and result["pass_2"] is None


def test_failed_review_has_no_score(model, tmp_path):
    model.side_effect = GlimmerError("offline")
    assert benchmark.main([]) == 1
    result = json.loads((tmp_path / "eval_results/benchmark.json").read_text())
    assert not result["success"] and "offline" in result["error"]
    assert "pass_1" not in result and "pass_2" not in result


@pytest.mark.parametrize(
    "variable",
    [
        "EXCLUDE_DIRECTORIES",
        "CUSTOM_SECURITY_SCAN_INSTRUCTIONS",
        "FALSE_POSITIVE_FILTERING_INSTRUCTIONS",
    ],
)
def test_custom_scope_or_policy_cannot_silently_skew_scores(model, monkeypatch, variable):
    monkeypatch.setenv(variable, "src")
    assert benchmark.main([]) == 1
    model.assert_not_called()


def test_rubric_and_measurements_reach_the_real_pipeline(model):
    report = finding(*EXPECTED[0])
    control = finding("src/http/metrics.py", 3, "Possible credential log")
    model.side_effect = [
        {"findings": [report, control]},
        KEEP,
        {"keep_finding": False, "confidence_score": 2, "justification": "Constant log"},
    ]
    result = benchmark.run_benchmark(benchmark.load_fixture()[0])
    scan, check, _ = [c.args[0] for c in model.call_args_list]
    for risk in ("NoSQL", "LDAP", "XPath", "XXE", "typosquat", "race", "DOM", "deserialization"):
        assert risk in scan
    assert "test-only" in check and "filename" in check and "credentials" in check
    assert "untrusted input" in check and "server-side" in check
    assert len(scan.encode()) < 2400 and len(check.encode()) < 1600
    assert result.get("retention") == 0.5
    assert result["contradictions"] == result["model_errors"] == 0
    assert result["pass_1"]["control_findings"] == 1
    assert result["pass_2"]["control_findings"] == 0


def test_contradiction_count_excludes_other_failures(model):
    model.side_effect = [
        {"findings": [finding(*item) for item in EXPECTED[:4]]},
        {"keep_finding": False, "confidence_score": 7, "justification": "Dismiss"},
        {"keep_finding": False, "confidence_score": 6.99, "justification": "Dismiss"},
        GlimmerError("unavailable"),
        KEEP,
    ]
    result = benchmark.run_benchmark(benchmark.load_fixture()[0])
    assert result.get("contradictions") == 1 and result["model_errors"] == 2
    assert result["retention"] is None and result["pass_2"] is None
    kept = result["review"]["findings"]
    assert kept[0]["_filter_metadata"]["keep_finding"] is False
    assert "keep_finding" not in kept[1]["_filter_metadata"]


def test_historical_exclusions_and_empty_denominator(model):
    model.return_value = {"findings": []}
    changes, _ = benchmark.load_fixture()
    result = benchmark.run_benchmark(changes)
    assert "retention" in result and result["retention"] is None
    assert result["contradictions"] == 0
    model.side_effect = [
        {"findings": [finding(*item) for item in EXPECTED[:2]]},
        {"keep_finding": False, "confidence_score": 2, "justification": "Dismiss"},
        KEEP,
    ]
    review = benchmark.run_benchmark(changes)["review"]
    # Historical reports stored conflicting dismissals in excluded_findings_details.
    review["filtering_summary"]["excluded_findings_details"][0]["confidence_score"] = 8
    result = benchmark.measure(review, len(changes))
    assert result["contradictions"] == 1 and result["model_errors"] == 0
    assert result["retention"] == 0.5 and result["pass_2"]["true_positives"] == 1
