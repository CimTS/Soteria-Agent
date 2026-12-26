"""Read unified Git patches from stdin or the GitHub pull request files API."""

import ast
import http.client
import json
import os
import re
from dataclasses import dataclass

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass(frozen=True)
class Change:
    filename: str
    status: str
    patch: str

    def render(self) -> str:
        src = "/dev/null" if self.status == "added" else f"a/{self.filename}"
        dst = "/dev/null" if self.status == "removed" else f"b/{self.filename}"
        return f"--- {src}\n+++ {dst}\n" + self.patch.rstrip("\n") + "\n"

    def review_lines(self) -> dict[str, set[int]]:
        """Locate right-side lines and left-side deletions for inline comments."""
        lines = {"LEFT": set(), "RIGHT": set()}
        old = new = 0
        for line in self.patch.split("\n"):
            if match := HUNK.match(line):
                old, new = int(match[1]), int(match[3])
            elif line.startswith("-"):
                lines["LEFT"].add(old)
                old += 1
            elif line.startswith((" ", "+")):
                lines["RIGHT"].add(new)
                old += line.startswith(" ")
                new += 1
        return lines


def is_excluded(filename: str) -> bool:
    for entry in os.getenv("EXCLUDE_DIRECTORIES", "").split(","):
        directory = entry.strip().removeprefix("./").rstrip("/")
        if directory and f"/{directory}/" in f"/{filename}":
            return True
    return False


def _git_path(header: str) -> str:
    value = header.partition("\t")[0]
    if value.startswith('"'):
        # Git uses C-style octal escapes for bytes in quoted filenames.
        value = ast.literal_eval("b" + value).decode("utf-8")
    if value == "/dev/null":
        return value
    return value[2:] if value.startswith(("a/", "b/")) else value


def _counts(patch: str) -> tuple[int, int]:
    """Reject partial hunks, including a truncated last line group."""
    added = removed = 0
    old = new = 0
    seen = False
    for line in patch.rstrip("\n").split("\n"):
        match = HUNK.match(line)
        if match:
            if old or new:
                raise ValueError("Truncated diff hunk")
            old, new = int(match[2] or 1), int(match[4] or 1)
            seen = True
        elif line.startswith("+"):
            added += 1
            new -= 1
        elif line.startswith("-"):
            removed += 1
            old -= 1
        elif line.startswith(" "):
            old -= 1
            new -= 1
        elif not line.startswith("\\ "):
            raise ValueError("Invalid unified diff")
        if min(old, new) < 0:
            raise ValueError("Invalid diff hunk lengths")
    if not seen or old or new:
        raise ValueError("Truncated or missing diff hunk")
    return added, removed


def local_changes(diff: str) -> list[Change]:
    """Consume git diff output without executing git or opening reviewed files."""
    if not diff.strip():
        raise ValueError("Empty diff. Pipe a nonempty git diff into --diff -")
    sections = re.split(r"(?m)^diff --git ", diff)
    if len(sections) > 1:
        if sections[0].strip():
            raise ValueError("Unexpected text before git diff")
        sections = sections[1:]
    changes = []
    for section in sections:
        header = re.search(r"(?m)^--- (.+)\n\+\+\+ (.+)\n", section)
        if not header:
            if (
                re.search(
                    r"(?m)^(Binary files |GIT binary patch|rename from |copy from |old mode |new file mode |deleted file mode )",
                    section,
                )
                and "\n@@" not in section
            ):
                continue  # No text hunks.
            raise ValueError("Expected a unified git diff with file headers")
        old, new = map(_git_path, header.groups())
        status = "added" if old == "/dev/null" else "removed" if new == "/dev/null" else "modified"
        patch = section[header.end() :]
        _counts(patch)
        changes.append(Change(old if new == "/dev/null" else new, status, patch))
    if not changes:
        raise ValueError("No text changes to review")
    return changes


class GitHubActionClient:
    """Fetch patches only. GitHub credentials stay on the GitHub connection."""

    def __init__(self):
        token = os.getenv("GITHUB_TOKEN")
        if not token:
            raise ValueError("GITHUB_TOKEN is required for PR mode")
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "Soteria-Agent",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _get(self, path):
        conn = http.client.HTTPSConnection("api.github.com", timeout=60)
        try:
            conn.request("GET", path, headers=self.headers)
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError(f"GitHub returned HTTP {response.status}")
            return json.load(response)
        finally:
            conn.close()

    def get_pr_data(self, repo_name: str, pr_number: int) -> tuple[dict, list[Change]]:
        if (
            not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo_name)
            or repo_name.split("/")[1] in {".", ".."}
            or pr_number <= 0
        ):
            raise ValueError("Expected OWNER/REPO and a positive PR number")
        path = f"/repos/{repo_name}/pulls/{pr_number}"
        pr = self._get(path)
        expected_head = os.getenv("SOTERIA_HEAD_SHA")
        if expected_head and expected_head != pr["head"]["sha"]:
            raise RuntimeError("Pull request head no longer matches the event")
        files = []
        for page in range(1, (pr["changed_files"] + 99) // 100 + 1):
            files.extend(self._get(f"{path}/files?per_page=100&page={page}"))
        if len(files) != pr["changed_files"] or len({f["filename"] for f in files}) != len(files):
            raise RuntimeError("Incomplete GitHub file list")
        latest = self._get(path)
        if any(pr[key]["sha"] != latest[key]["sha"] for key in ("head", "base")):
            raise RuntimeError("Pull request changed during download. Retry the review.")

        changes = []
        for file in files:
            if is_excluded(file["filename"]):
                changes.append(Change(file["filename"], file["status"], ""))
                continue
            if not file.get("patch") and not file["changes"]:
                continue  # Binary or metadata-only change.
            patch = file.get("patch") or ""
            if not patch or _counts(patch) != (file["additions"], file["deletions"]):
                raise RuntimeError(
                    "GitHub omitted or truncated a patch. Review a local git diff instead."
                )
            changes.append(Change(file["filename"], file["status"], patch))
        if not changes:
            raise ValueError("No text changes to review")
        return {
            "number": pr_number,
            "title": pr["title"],
            "user": pr["user"]["login"],
            "repo": repo_name,
            "head_sha": pr["head"]["sha"],
        }, changes
