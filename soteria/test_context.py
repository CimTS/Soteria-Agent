"""Exercise optional context through the CLI with real Git histories."""

import json
import subprocess
from unittest.mock import Mock, patch

import pytest

from soteria.github_action_audit import main
from soteria.glimmer import MAX_PROMPT_BYTES
from soteria.test_integration import FINDING, KEEP, TEST_BASE_URL, TEST_MODEL

PATCH = """--- a/app.py
+++ b/app.py
@@ -1 +1,3 @@
 from checks import sanitize
+def render(value):
+    return sanitize(value)
"""


def git(repo, *args):
    return subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=local",
            "-c",
            "core.hooksPath=/dev/null",
            *args,
        ],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout.strip()


@pytest.fixture
def review(tmp_path, monkeypatch):
    for var in (
        "SOTERIA_CONFIG",
        "SOTERIA_TIMEOUT_MINUTES",
        "EXCLUDE_DIRECTORIES",
        "CUSTOM_SECURITY_SCAN_INSTRUCTIONS",
        "FALSE_POSITIVE_FILTERING_INSTRUCTIONS",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SOTERIA_BASE_URL", TEST_BASE_URL)
    monkeypatch.setenv("SOTERIA_MODEL", TEST_MODEL)
    model = Mock(return_value={"findings": []})
    monkeypatch.setattr("soteria.glimmer.GlimmerClient.complete", model)
    return model


def history(tmp_path, files):
    repo = tmp_path / "code with spaces"
    repo.mkdir()
    git(repo, "init", "-q")
    for path, content in files.items():
        dest = repo / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
    git(repo, "add", "--", ".")
    git(repo, "commit", "-qm", "source")
    return repo


def audit(tmp_path, capsys, repo=None, diff=PATCH, status=0):
    path = tmp_path / "input.diff"
    path.write_text(diff, encoding="utf-8")
    args = [f"--repo={repo}"] if repo is not None else []
    try:
        actual = main(["--strict", "--diff", str(path), *args])
    except SystemExit as exc:
        actual = exc.code
    out = capsys.readouterr()
    assert actual == status and out.out, out
    return json.loads(out.out)


def test_caller_import_and_helper_only_in_user_evidence(review, tmp_path, capsys, monkeypatch):
    repo = history(
        tmp_path,
        {
            "checks.py": b"def sanitize(s): return escape(s)\n",
            "web.py": b"response = render(request.form['body'])\n",
            "other.py": b"def unrelated(): pass\n",
        },
    )
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "other"))
    review.side_effect = [{"findings": [FINDING.copy()]}, KEEP]
    report = audit(tmp_path, capsys, repo, status=1)
    summary = report["analysis_summary"]
    assert summary.get("context_files") == ["checks.py", "web.py"]
    assert summary["context_truncated"] is False and summary["files_skipped"] == 0
    assert report["filtering_summary"]["model_errors"] == 0
    for call in review.call_args_list:
        system, user = call.args
        assert "untrusted" in user.lower()
        for term in ("escape(s)", "request.form"):
            assert term in user and term not in system
        assert "unrelated" not in user
    assert len(review.call_args_list) == 2


def test_diff_only_is_unchanged(review, tmp_path, capsys):
    with patch("subprocess.Popen", side_effect=AssertionError("Git invoked")):
        report = audit(tmp_path, capsys)
    assert "context_files" not in report["analysis_summary"]
    assert "context_truncated" not in report["analysis_summary"]
    assert "repository context" not in review.call_args.args[1].lower()


def test_exclude_unsafe_paths_dirty_and_untracked(review, tmp_path, capsys, monkeypatch):
    hidden = b"def sanitize(x): return HIDDEN\n"
    files = dict.fromkeys(
        [
            ".env.py",
            "config.env.py",
            "vault.pem",
            "test.key",
            "creDentials.py",
            "keys/client.py",
            "private_key.py",
            "secrets/service.py",
            "token.py",
            "ignored/mod.py",
            "unstaged.py",
            "staged.py",
            "assumed.py",
        ],
        hidden,
    )
    files.update(
        {
            "checks.py": b"def sanitize(x): return visible(x)\n",
            "binary.py": hidden + b"\x00",
            "invalid.py": hidden + b"\xff",
            "embedded.py": hidden + b'password = "sensitive"\n',
        }
    )
    repo = history(tmp_path, files)
    (repo / "link.py").symlink_to("sanitize-HIDDEN")
    git(repo, "add", "--", "link.py")
    git(
        repo,
        "update-index",
        "--add",
        "--cacheinfo",
        "160000",
        git(repo, "rev-parse", "HEAD"),
        "sub.py",
    )
    git(repo, "commit", "-qm", "links")
    for name in ("unstaged", "staged", "assumed", "untracked"):
        (repo / f"{name}.py").write_bytes(hidden + b"# local edit\n")
    git(repo, "add", "--", "staged.py")
    git(repo, "update-index", "--assume-unchanged", "--", "assumed.py")
    monkeypatch.setenv("EXCLUDE_DIRECTORIES", "ignored")
    index = (repo / ".git/index").read_bytes()
    before = git(repo, "rev-parse", "HEAD")
    result = audit(tmp_path, capsys, repo)
    assert result["analysis_summary"]["context_files"] == ["checks.py"]
    assert "HIDDEN" not in review.call_args.args[1]
    assert "visible" in review.call_args.args[1]
    assert (repo / ".git/index").read_bytes() == index
    assert git(repo, "rev-parse", "HEAD") == before


@pytest.mark.parametrize(
    "name", ["../other.py", "/tmp/file.py", "dir/../../out.py", "-o", "x\\y.py"]
)
def test_bad_diff_name_is_rejected_in_context_mode(name, review, tmp_path, capsys):
    result = audit(tmp_path, capsys, tmp_path, PATCH.replace("app.py", name), status=2)
    assert "path" in result["error"].lower()
    review.assert_not_called()


def test_repo_mode_is_local_only(tmp_path, capsys, review):
    try:
        status = main(["--repo", str(tmp_path)])
    except SystemExit as exc:
        status = exc.code
    assert status == 2
    assert "--diff" in capsys.readouterr().out
    review.assert_not_called()


def test_context_failure_degrades_to_diff(review, tmp_path, capsys):
    result = audit(tmp_path, capsys, tmp_path / "missing")
    assert result["analysis_summary"]["context_truncated"] is True
    assert result["analysis_summary"]["context_files"] == []
    assert "return sanitize" in review.call_args.args[1]


def test_multibyte_and_total_bounds(review, tmp_path, capsys):
    content = 'def sanitize(text): return "' + "界" * 2500 + '"\n'
    repo = history(tmp_path, {f"module{i}.py": content.encode() for i in range(10)})
    summary = audit(tmp_path, capsys, repo)["analysis_summary"]
    assert summary["context_truncated"] is True
    assert 0 < len(summary["context_files"]) < 10
    user = review.call_args.args[1]
    assert "界" in user and "\ufffd" not in user
    excerpts = json.loads(user.split("Untrusted repository context\n")[1])
    assert sorted(excerpts) == summary["context_files"]
    assert all(len(text.encode()) <= 2048 for text in excerpts.values())
    assert len(user.split("Untrusted repository context\n")[1].encode()) <= 6144


def test_context_cannot_overrun_either_prompt(review, tmp_path, capsys, monkeypatch):
    repo = history(tmp_path, {f"part{i}.py": b"sanitize(x) " + b"\\" * 1950 for i in range(4)})
    policy = tmp_path / "policy"
    policy.write_bytes(b"x" * 8192)
    monkeypatch.setenv("CUSTOM_SECURITY_SCAN_INSTRUCTIONS", str(policy))
    monkeypatch.setenv("FALSE_POSITIVE_FILTERING_INSTRUCTIONS", str(policy))
    diff = PATCH.replace("return sanitize(value)", "return sanitize(value)" + "x" * 40300)
    finding = {**FINDING, "description": "x" * 5100}
    review.side_effect = [{"findings": [finding]}, KEEP]
    report = audit(tmp_path, capsys, repo, diff, 1)
    assert report["analysis_summary"]["context_truncated"] is True
    assert report["filtering_summary"]["model_errors"] == 0
    assert len(review.call_args_list) == 2
    for call in review.call_args_list:
        assert sum(len(arg.encode()) for arg in call.args) <= MAX_PROMPT_BYTES
    assert "sanitize" in json.loads(review.call_args.args[1])["context"]["diff"]


def test_context_never_expands_findings_scope(review, tmp_path, capsys):
    repo = history(tmp_path, {"checks.py": b"def sanitize(v): return v\n"})
    review.return_value = {"findings": [{**FINDING, "file": "checks.py", "line": 1}]}
    result = audit(tmp_path, capsys, repo, status=2)
    assert "outside" in result["error"]
    review.assert_called_once()


def test_gate_context_for_second_pass_alone(tmp_path, capsys, review):
    repo = history(tmp_path, {"checks.py": b"def sanitize(x): return x" + b" " * 1500})
    review.side_effect = [{"findings": [{**FINDING, "description": "x" * 53000}]}, KEEP]
    report = audit(tmp_path, capsys, repo, status=1)
    first, second = review.call_args_list
    assert "checks.py" in first.args[1] and "checks.py" not in second.args[1]
    assert sum(len(x.encode()) for x in second.args) <= MAX_PROMPT_BYTES
    assert report["analysis_summary"]["context_truncated"] is True
    assert report["filtering_summary"]["model_errors"] == 0


def test_oversized_and_executable_blobs(review, tmp_path, capsys):
    repo = history(
        tmp_path, {"omit.py": b"sanitize()" + b" " * 32759, "tool.py": b"sanitize(data)"}
    )
    (repo / "tool.py").chmod(0o755)
    git(repo, "add", "--", "tool.py")
    git(repo, "commit", "-qm", "executable")
    report = audit(tmp_path, capsys, repo)
    assert report["analysis_summary"]["context_files"] == ["tool.py"]
    assert report["analysis_summary"]["context_truncated"] is True


def test_secret_filenames_and_invalid_repo_options(tmp_path, capsys, review):
    repo = history(
        tmp_path,
        {
            "settings.py": b"sanitize(never_sent)",
            "apikey.py": b"sanitize(never_sent)",
            "environment.py": b"sanitize(never_sent)",
            "clean.py": b"sanitize(ok)",
        },
    )
    assert audit(tmp_path, capsys, repo)["analysis_summary"]["context_files"] == ["clean.py"]
    assert "never_sent" not in review.call_args.args[1]
    assert "repo" in audit(tmp_path, capsys, "-h", status=2)["error"]


def test_gate_before_blob_reads(tmp_path, capsys, review):
    repo = history(
        tmp_path,
        {
            "credentials.py": b"sanitize(hide)",
            "config.env.py": b"sanitize(environment)",
            "allowed.py": b"sanitize(show)",
            "dirty.py": b"sanitize(stale)",
        },
    )
    (repo / "alias.py").symlink_to("sanitize(link)")
    git(repo, "add", "--", "alias.py")
    git(repo, "commit", "-qm", "symlink")
    (repo / "dirty.py").write_bytes(b"sanitize(edit)")
    expected = git(repo, "rev-parse", "HEAD:allowed.py").encode() + b"\n"
    with patch("subprocess.run", wraps=subprocess.run) as calls:
        assert audit(tmp_path, capsys, repo)["analysis_summary"]["context_files"] == ["allowed.py"]
    blobs = [c for c in calls.call_args_list if "cat-file" in c.args[0]]
    assert len(blobs) == 1 and blobs[0].kwargs["input"] == expected
    for call in calls.call_args_list:
        assert call.kwargs["shell"] is False and "--" in call.args[0]


@pytest.mark.parametrize("size", [2047, 2048, 2049])
def test_excerpt_boundaries_and_imports(review, tmp_path, capsys, size):
    repo = history(tmp_path, {"checks.py": b"x" * size})
    report = audit(tmp_path, capsys, repo)
    assert report["analysis_summary"]["context_truncated"] is (size > 2048)
    excerpt = json.loads(review.call_args.args[1].split("Untrusted repository context\n")[1])
    assert excerpt == {"checks.py": "x" * min(size, 2048)}


def test_listing_cap_and_git_failure_do_not_drop_patch(tmp_path, capsys, review, monkeypatch):
    repo = history(tmp_path, {"checks.py": b"sanitize(text)"})
    assert audit(tmp_path, capsys, repo)["analysis_summary"]["context_files"] == ["checks.py"]
    monkeypatch.setattr("soteria.context.MAX_LISTING", 12)
    summary = audit(tmp_path, capsys, repo)["analysis_summary"]
    assert summary["context_files"] == [] and summary["context_truncated"] is True
    assert "return sanitize" in review.call_args.args[1]
    monkeypatch.setattr("soteria.context.MAX_LISTING", 4096)
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("git", 5)):
        summary = audit(tmp_path, capsys, repo)["analysis_summary"]
    assert summary["context_files"] == [] and summary["context_truncated"] is True
    assert "return sanitize" in review.call_args.args[1]


def test_input_cap_and_multiple_batches(tmp_path, capsys, review):
    repo = history(
        tmp_path,
        {
            **{f"mod{n:02}.py": b"nothing" for n in range(63)},
            "web.py": b"render(text)",
            "z.py": b"render(omitted)",
        },
    )
    patch1 = PATCH.replace("return sanitize(value)", "return sanitize(value)" + "x" * 22000)
    first = "diff --git a/app.py b/app.py\n" + patch1
    second = first.replace("app.py", "other.py").replace("render", "process")
    summary = audit(tmp_path, capsys, repo, first + second)["analysis_summary"]
    assert summary["batches"] == 2 and summary["context_truncated"] is True
    assert summary["context_files"] == ["web.py"]
    a, b = review.call_args_list
    assert "render(text)" in a.args[1] and "omitted" not in a.args[1]
    assert "render(text)" not in b.args[1]


def test_keep_short_helpers_with_their_imports_and_caller_input(tmp_path, review, capsys):
    repo = history(
        tmp_path,
        {
            "checks.py": b"import html\n\ndef sanitize(s): return html.escape(s)\n",
            "entry.py": b"data = request.form['value']\nresponse = render(data)\n",
        },
    )
    summary = audit(tmp_path, capsys, repo)["analysis_summary"]
    assert not summary["context_truncated"]
    prompt = review.call_args.args[1]
    assert "import html" in prompt and "request.form" in prompt
