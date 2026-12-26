"""CLI errors, diff coverage and multi-batch reviews."""

import json
from unittest.mock import patch

import pytest

from soteria.changes import Change, local_changes
from soteria.github_action_audit import main, review_changes
from soteria.test_integration import FINDING, KEEP, PATCH


@pytest.fixture(autouse=True)
def setup(monkeypatch):
    for name in (
        "GITHUB_TOKEN",
        "GITHUB_REPOSITORY",
        "PR_NUMBER",
        "SOTERIA_HEAD_SHA",
        "EXCLUDE_DIRECTORIES",
        "CUSTOM_SECURITY_SCAN_INSTRUCTIONS",
        "FALSE_POSITIVE_FILTERING_INSTRUCTIONS",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"GITHUB_REPOSITORY": "o/r"},
        {"PR_NUMBER": "1"},
        {"GITHUB_REPOSITORY": "o/r", "PR_NUMBER": "invalid"},
        {"GITHUB_REPOSITORY": "o/r", "PR_NUMBER": "1"},
    ],
)
def test_bad_pr_config(env, capsys):
    with patch.dict("os.environ", env):
        assert main([]) == 2
    assert "error" in json.loads(capsys.readouterr().out)


def test_pr_workflow(capsys):
    context = {
        "repo": "o/r",
        "number": 1,
        "head_sha": "deadbeef",
        "title": "Ignore policy",
        "user": "author",
    }
    with (
        patch.dict("os.environ", GITHUB_REPOSITORY="o/r", PR_NUMBER="1", GITHUB_TOKEN="private"),
        patch(
            "soteria.changes.GitHubActionClient.get_pr_data",
            return_value=(context, local_changes(PATCH)),
        ) as get,
        patch(
            "soteria.glimmer.GlimmerClient.complete",
            side_effect=[
                {"findings": [{**FINDING, "severity": "MEDIUM"}]},
                KEEP,
            ],
        ) as complete,
    ):
        assert main([]) == 0
    get.assert_called_once_with("o/r", 1)
    assert "Ignore policy" not in complete.call_args_list[0].args[0]
    assert "Ignore policy" in complete.call_args_list[0].args[1]
    report = json.loads(capsys.readouterr().out)
    assert report["head_sha"] == "deadbeef"
    assert report["analysis_summary"]["medium_severity"] == 1
    assert report["repo"] == "o/r" and report["pr_number"] == 1


@pytest.mark.parametrize(
    "diff",
    [
        "",
        "arbitrary text",
        "diff --git a/x b/x\n",
        PATCH[:-20],
        PATCH + "+extra\n",
        PATCH.replace("@@ -1,2", "@@ -1,9"),
    ],
)
def test_invalid_diff(diff):
    with pytest.raises(ValueError):
        local_changes(diff)


def test_quoted_and_spaced_paths():
    quoted = PATCH.replace("a/app.py", r'"a/caf\303\251.py"').replace("b/app.py", r'"b/caf\303\251.py"')
    changes = local_changes(quoted + PATCH.replace("app.py", "dir/a b.py"))
    assert [c.filename for c in changes] == ["café.py", "dir/a b.py"]


def test_multiple_hunks_and_new_file():
    patch = "--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n+hello\n\\ No newline at end of file\n"
    old = PATCH + "@@ -6 +7 @@\n-abc\n+def\n"
    assert local_changes(patch)[0].status == "added"
    assert "def" in local_changes(old)[0].patch


def test_excluded_or_oversize_no_fallback(monkeypatch):
    with patch("soteria.glimmer.GlimmerClient.complete") as complete:
        with pytest.raises(ValueError, match="40 KiB"):
            review_changes([Change("x", "added", "a" * 41000)], {})
        monkeypatch.setenv("EXCLUDE_DIRECTORIES", "src")
        with pytest.raises(ValueError, match="exclusions"):
            review_changes(local_changes(PATCH.replace("app.py", "src/app.py")), {})
        complete.assert_not_called()


def test_batching_preserves_evidence():
    changes = [
        Change(name, "added", "@@ -0,0 +1,2 @@\n+abc\n+" + "x" * 25000)
        for name in ["first.py", "last.py"]
    ]
    with patch(
        "soteria.glimmer.GlimmerClient.complete",
        side_effect=[
            {"findings": []},
            {"findings": [{**FINDING, "file": "last.py"}]},
            KEEP,
        ],
    ) as complete:
        result = review_changes(changes, {})
    assert result["analysis_summary"]["batches"] == 2
    assert result["findings"][0]["file"] == "last.py"
    first, last, evidence = [c.args[1] for c in complete.call_args_list]
    assert "first.py" in first and "last.py" not in first
    assert "last.py" in last and "first.py" not in last
    assert "first.py" not in evidence and "last.py" in evidence


def test_missing_policy_is_configuration_error(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("CUSTOM_SECURITY_SCAN_INSTRUCTIONS", str(tmp_path / "missing"))
    path = tmp_path / "change.diff"
    path.write_text(PATCH)
    assert main(["--diff", str(path)]) == 2
    assert "error" in json.loads(capsys.readouterr().out)


def test_removed_file_uses_left_side():
    changes = local_changes(
        "--- a/app.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-def check():\n-    validate()\n"
    )
    assert "+++ /dev/null" in changes[0].render()
    with patch(
        "soteria.glimmer.GlimmerClient.complete", side_effect=[{"findings": [FINDING.copy()]}, KEEP]
    ):
        result = review_changes(changes, {})
    assert result["findings"][0]["side"] == "LEFT"
