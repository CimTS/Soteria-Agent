"""Run the published shell example with a real Git diff and a recording reviewer."""

import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def run_example(tmp_path, revision, status):
    skills = list(ROOT.glob("SKILL.md"))
    assert len(skills) == 1, "Expected a discoverable repository review skill"
    skill = skills[0].read_text(encoding="utf-8")
    assert "(SKILL.md)" in (ROOT / "README.md").read_text(encoding="utf-8")
    assert skill.startswith("---\nname: ") and "\ndescription: " in skill
    script = skill.split("```bash\n")[1].split("```")[0]
    target = tmp_path / "review target"
    reviewer = tmp_path / "trusted reviewer"
    reviewer.mkdir()
    target.mkdir()
    (reviewer / "__main__.py").write_text(
        """import json, os, sys
from pathlib import Path
assert sys.flags.isolated
assert sys.argv[1:3] == ["--strict", "--diff"]
assert len(sys.argv) == 4
print(json.dumps({"patch": Path(sys.argv[3]).read_text(), "status": int(os.environ["STATUS"])}))
sys.exit(int(os.environ["STATUS"]))
"""
    )

    def git(*args):
        return subprocess.run(
            ["git", *args], cwd=target, capture_output=True, text=True, check=True, timeout=10
        ).stdout

    git("init", "-q")
    empty = git("hash-object", "-t", "tree", "-w", "/dev/null")
    (target / "note.txt").write_text("a change\n")
    git("add", "note.txt")
    environment = dict(
        os.environ,
        SOTERIA_DIR=str(reviewer),
        STATUS=str(status),
        REVIEW_RANGE=revision or empty.strip(),
        TMPDIR=str(tmp_path),
    )
    result = subprocess.run(
        ["bash", "-eu", "-c", script],
        cwd=target,
        env=environment,
        check=False,
        timeout=10,
        capture_output=True,
        text=True,
    )
    assert set(tmp_path.iterdir()) == {target, reviewer}
    return result


@pytest.mark.parametrize("status", [0, 1, 2])
def test_skill_preserves_report_and_status(tmp_path, status):
    result = run_example(tmp_path, None, status)
    assert result.returncode == status, result.stderr
    report = json.loads(result.stdout)
    assert report["status"] == status and "+a change" in report["patch"]


@pytest.mark.parametrize("revision", ["absent-ref", "--stat"])
def test_skill_never_reviews_a_failed_or_option_like_range(tmp_path, revision):
    result = run_example(tmp_path, revision, 0)
    assert result.returncode == 2
    assert not result.stdout
