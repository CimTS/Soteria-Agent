"""PR mode checks, including drift while fetching paginated files."""

from unittest.mock import Mock, patch

import pytest

from soteria.changes import GitHubActionClient

PR = {
    "title": "Review",
    "user": {"login": "author"},
    "changed_files": 1,
    "head": {"sha": "abc", "repo": None},
    "base": {"sha": "def"},
}
FILE = {
    "filename": "a.py",
    "changes": 1,
    "additions": 1,
    "deletions": 0,
    "status": "added",
    "patch": "@@ -0,0 +1 @@\n+print(42)",
}


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_TOKEN", "private")
    monkeypatch.delenv("SOTERIA_HEAD_SHA", raising=False)
    monkeypatch.delenv("SOTERIA_CONFIG", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SOTERIA_BASE_URL", "http://127.0.0.1:8080/v1")
    monkeypatch.setenv("SOTERIA_MODEL", "test-model")
    return GitHubActionClient()


def test_requires_token(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    with pytest.raises(ValueError, match="GITHUB_TOKEN"):
        GitHubActionClient()


@patch("soteria.changes.http.client.HTTPSConnection")
def test_authenticated_api_request(https, client):
    response = https.return_value.getresponse.return_value
    response.status = 200
    response.read.return_value = b'{"ok":true}'
    assert client._get("/repos/o/r/pulls/1") == {"ok": True}
    https.assert_called_once_with("api.github.com", timeout=60)
    https.return_value.request.assert_called_once_with(
        "GET", "/repos/o/r/pulls/1", headers=client.headers
    )
    assert client.headers["Authorization"] == "Bearer private"
    https.return_value.close.assert_called_once()


@pytest.mark.parametrize("status", [302, 404, 429])
def test_api_error_no_redirect(status, client):
    with patch("soteria.changes.http.client.HTTPSConnection") as https:
        https.return_value.getresponse.return_value.status = status
        with pytest.raises(RuntimeError, match=str(status)):
            client._get("/")
        https.return_value.request.assert_called_once()


def test_all_pages_and_deleted_fork(client):
    metadata = {**PR, "changed_files": 101}
    files = [{**FILE, "filename": f"{i}.py"} for i in range(101)]
    client._get = Mock(side_effect=[metadata, files[:100], files[100:], metadata])
    context, changes = client.get_pr_data("owner/repo", 12)
    assert context == {
        "repo": "owner/repo",
        "number": 12,
        "title": "Review",
        "user": "author",
        "head_sha": "abc",
    }
    assert len(changes) == 101 and changes[-1].filename == "100.py"
    assert client._get.call_args_list[2].args == (
        "/repos/owner/repo/pulls/12/files?per_page=100&page=2",
    )


@pytest.mark.parametrize("repo,number", [("../bad", 1), ("o/r", 0), ("o/..", 1), ("o/repo?foo", 1)])
def test_reject_invalid_target(client, repo, number):
    client._get = Mock()
    with pytest.raises(ValueError):
        client.get_pr_data(repo, number)
    client._get.assert_not_called()


@pytest.mark.parametrize("latest", [{**PR, key: {"sha": "changed"}} for key in ("head", "base")])
def test_revision_drift(client, latest):
    client._get = Mock(side_effect=[PR, [FILE], latest])
    with pytest.raises(RuntimeError, match="changed"):
        client.get_pr_data("o/r", 5)


def test_event_head_drift(client, monkeypatch):
    monkeypatch.setenv("SOTERIA_HEAD_SHA", "old")
    client._get = Mock(return_value=PR)
    with pytest.raises(RuntimeError, match="head"):
        client.get_pr_data("o/r", 5)


@pytest.mark.parametrize("files", [[], [{**FILE, "patch": None}], [{**FILE, "additions": 2}]])
def test_reject_partial_pr(client, files):
    client._get = Mock(side_effect=[PR, files, PR])
    with pytest.raises(RuntimeError):
        client.get_pr_data("o/r", 5)


def test_no_binary_only_clean_review(client):
    client._get = Mock(side_effect=[PR, [{"filename": "a.png", "changes": 0}], PR])
    with pytest.raises(ValueError, match="No text"):
        client.get_pr_data("o/r", 5)


def test_excluded_missing_patch_does_not_block_remaining_review(client, monkeypatch):
    from soteria.github_action_audit import review_changes

    monkeypatch.setenv("EXCLUDE_DIRECTORIES", "vendor")
    pr = {**PR, "changed_files": 2}
    client._get = Mock(
        side_effect=[pr, [FILE, {**FILE, "filename": "vendor/gen.py", "patch": None}], pr]
    )
    context, changes = client.get_pr_data("o/r", 1)
    with patch("soteria.glimmer.GlimmerClient.complete", return_value={"findings": []}) as complete:
        report = review_changes(changes, context)
    assert report["analysis_summary"]["files_excluded"] == 1
    assert "vendor" not in complete.call_args.args[1]


def test_mixed_pr_distinguishes_text_exclusions_and_missing_hunks(client, monkeypatch):
    from soteria.github_action_audit import review_changes

    monkeypatch.setenv("EXCLUDE_DIRECTORIES", "vendor")
    pr = {**PR, "changed_files": 3}
    files = [
        FILE,
        {"filename": "icon.png", "status": "added", "changes": 0},
        {"filename": "vendor/old.png", "status": "removed", "changes": 0},
    ]
    client._get = Mock(side_effect=[pr, files, pr])
    context, changes = client.get_pr_data("o/r", 1)
    with patch("soteria.glimmer.GlimmerClient.complete", return_value={"findings": []}) as complete:
        summary = review_changes(changes, context)["analysis_summary"]
    assert summary["files_excluded"] == summary["files_reviewed"] == summary["files_skipped"] == 1
    assert summary["skipped_files"] == [{"file": "icon.png", "reason": "binary_or_metadata"}]
    assert ".png" not in complete.call_args.args[1]


def test_github_response_is_bounded(client, monkeypatch):
    monkeypatch.setattr("soteria.changes.MAX_GITHUB_RESPONSE_BYTES", 10, raising=False)
    with patch("soteria.changes.http.client.HTTPSConnection") as https:
        response = https.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"ok":true}'
        with pytest.raises(ValueError, match="GitHub response"):
            client._get("/")
        response.read.assert_called_once_with(11)
        https.return_value.close.assert_called_once()
