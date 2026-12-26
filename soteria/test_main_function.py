"""CLI errors, diff coverage and multi-batch reviews."""

import json
from unittest.mock import patch

import pytest

from soteria.changes import Change, local_changes
from soteria.github_action_audit import main, review_changes
from soteria.test_integration import FINDING, KEEP, PATCH


@pytest.fixture(autouse=True)
def setup(monkeypatch, tmp_path):
    for name in (
        "GITHUB_TOKEN",
        "GITHUB_REPOSITORY",
        "PR_NUMBER",
        "SOTERIA_CONFIG",
        "SOTERIA_HEAD_SHA",
        "EXCLUDE_DIRECTORIES",
        "CUSTOM_SECURITY_SCAN_INSTRUCTIONS",
        "FALSE_POSITIVE_FILTERING_INSTRUCTIONS",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SOTERIA_BASE_URL", "http://127.0.0.1:8080/v1")
    monkeypatch.setenv("SOTERIA_MODEL", "test-model")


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


@pytest.mark.parametrize(
    ("section", "name", "reason"),
    [
        ("a/icon.png b/icon.png\nBinary files a/icon.png and b/icon.png differ", "icon.png", "binary"),
        ("a/img b/img\nGIT binary patch\nliteral 1\nexample", "img", "binary"),
        ("a/my tool b/my tool\nold mode 100644\nnew mode 100755", "my tool", "metadata_only"),
        ("a/file b/file\nnew file mode 100644\nindex 0000000..e69de29", "file", "metadata_only"),
        ("a/file b/file\ndeleted file mode 100644\nindex e69de29..0000000", "file", "metadata_only"),
        (
            "a/old b/a/new\nsimilarity index 100%\nrename from old\nrename to a/new",
            "a/new",
            "metadata_only",
        ),
        (
            r'"a/caf\303\251" "b/caf\303\251"' + "\nold mode 100644\nnew mode 100755",
            "café",
            "metadata_only",
        ),
    ],
)
def test_mixed_diff_reports_skipped_files(section, name, reason):
    diff = PATCH + "diff --git " + section + "\n"
    with patch("soteria.glimmer.GlimmerClient.complete", return_value={"findings": []}) as complete:
        summary = review_changes(local_changes(diff), {})["analysis_summary"]
    assert summary["files_reviewed"] == summary["files_skipped"] == 1
    assert summary["skipped_files"] == [{"file": name, "reason": reason}]
    assert summary["files_excluded"] == 0
    assert section not in complete.call_args.args[1]


def test_crlf_diff_and_excluded_metadata(monkeypatch):
    monkeypatch.setenv("EXCLUDE_DIRECTORIES", "generated")
    diff = PATCH + "diff --git a/generated/run b/generated/run\nold mode 100644\nnew mode 100755\n"
    changes = local_changes(diff.replace("\n", "\r\n"))
    with patch("soteria.glimmer.GlimmerClient.complete", return_value={"findings": []}) as complete:
        summary = review_changes(changes, {})["analysis_summary"]
    assert summary["files_reviewed"] == summary["files_excluded"] == 1
    assert summary["files_skipped"] == 0
    assert "\r" not in complete.call_args.args[1] and "app.py" in complete.call_args.args[1]


def test_no_nontext_only_clean_review():
    with pytest.raises(ValueError, match="No text"):
        local_changes("diff --git a/logo b/logo\nBinary files a/logo and b/logo differ\n")


def test_truncated_hunk_not_misidentified_as_metadata():
    with pytest.raises(ValueError):
        local_changes(PATCH + "diff --git a/x b/x\nnew file mode 100644\n@@ -0,0 +1 @@\n+foo\n")


def test_batching_accounts_for_json_escaping():
    changes = [Change(path, "added", "@@ -0,0 +1 @@\n+" + "\\" * 16000) for path in ["a", "b"]]
    with patch("soteria.glimmer.GlimmerClient.complete", return_value={"findings": []}) as complete:
        report = review_changes(changes, {})
    assert report["analysis_summary"]["batches"] == complete.call_count == 2


@pytest.mark.parametrize(
    "severity, skipped, failed_filter, default, strict",
    [
        (None, False, False, 0, 0),
        ("LOW", False, False, 0, 1),
        ("MEDIUM", False, False, 0, 1),
        ("HIGH", False, False, 1, 1),
        (None, True, False, 0, 2),
        ("HIGH", True, False, 1, 2),
        ("MEDIUM", False, True, 0, 2),
    ],
)
def test_strict_exit_preserves_report(
    tmp_path, capsys, severity, skipped, failed_filter, default, strict
):
    from soteria.glimmer import GlimmerError

    source = tmp_path / "change.patch"
    metadata = "diff --git a/run b/run\nold mode 100644\nnew mode 100755\n"
    source.write_text(PATCH + (metadata if skipped else ""), encoding="utf-8")
    findings = [{**FINDING, "severity": severity}] if severity else []
    reports = []
    for flags, expected in [([], default), (["--strict"], strict)]:
        responses = [{"findings": findings}, GlimmerError("offline") if failed_filter else KEEP]
        with patch("soteria.glimmer.GlimmerClient.complete", side_effect=responses):
            assert main([*flags, "--diff", str(source)]) == expected
        reports.append(json.loads(capsys.readouterr().out))
    for report in reports:
        for batch in report["filtering_summary"]["filter_analysis"]:
            batch.pop("runtime_seconds")
    assert reports[0] == reports[1]
    assert reports[1]["analysis_summary"]["files_skipped"] == int(skipped)
    assert reports[1]["filtering_summary"]["model_errors"] == int(failed_filter)
    assert [item["severity"] for item in reports[1]["findings"]] == ([severity] if severity else [])
