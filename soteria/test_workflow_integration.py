"""Execute the composite action's shell steps offline against fixture reports."""

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = yaml.safe_load((ROOT / "action.yml").read_text())
STEPS = ACTION["runs"]["steps"]


def test_private_defaults_and_public_ci():
    inputs = ACTION["inputs"]
    assert inputs["base-url"]["required"] is True
    assert inputs["model"]["required"] is True
    assert "default" not in inputs["base-url"]
    assert "default" not in inputs["model"]
    assert inputs["comment-pr"]["default"] == inputs["upload-results"]["default"] == "false"
    assert STEPS[0]["if"] == "github.event_name == 'pull_request'"
    assert "inputs.upload-results" in STEPS[1]["if"]
    assert "inputs.comment-pr" in STEPS[2]["if"]
    assert STEPS[2]["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert STEPS[2]["env"]["REPORT"] == "${{ steps.scan.outputs.results_file }}"
    assert STEPS[3]["if"] == "always() && steps.scan.outputs.status == '1'"
    workflow = yaml.safe_load((ROOT / ".github/workflows/tests.yml").read_text())
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["jobs"]["offline"]["runs-on"] == "ubuntu-latest"


@pytest.mark.parametrize("status", [0, 1, 2])
def test_report_step_and_high_exit(tmp_path, status):
    # A fresh, isolated action path tests imports independently from the checked-out workspace.
    action_dir = tmp_path / "installed action"
    package = action_dir / "soteria"
    package.mkdir(parents=True)
    (package / "__init__.py").touch()
    findings = [{"severity": "HIGH", "description": "::error::raw data"}] if status == 1 else []
    report = {"error": "::error::raw data"} if status == 2 else {"findings": findings}
    (package / "github_action_audit.py").write_text(
        f"def main():\n    print({json.dumps(report)!r})\n    return {status}\n"
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "soteria.py").write_text("raise Exception('unexpected import')")
    outputs = tmp_path / "outputs"
    env = {
        **os.environ,
        "GITHUB_ACTION_PATH": str(action_dir),
        "GITHUB_OUTPUT": str(outputs),
        "RUNNER_TEMP": str(tmp_path),
        "PYTHONPATH": str(workspace),
    }
    run = subprocess.run(
        ["bash", "-c", STEPS[0]["run"]],
        check=False,
        env=env,
        cwd=workspace,
        capture_output=True,
        text=True,
    )
    assert "raw data" not in run.stdout + run.stderr
    if status == 2:
        assert run.returncode == 2
        assert not outputs.exists()
        assert not list(tmp_path.glob("soteria.*"))
        return
    assert run.returncode == 0, run.stderr
    values = dict(line.split("=", 1) for line in outputs.read_text().splitlines())
    assert values["status"] == str(status)
    assert values["findings_count"] == str(len(findings))
    path = Path(values["results_file"])
    assert json.loads(path.read_text()) == report
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert list(path.parent.iterdir()) == [path]
    if status == 1:
        assert (
            subprocess.run(["bash", "-c", STEPS[3]["run"]], check=False, cwd=workspace).returncode
            == 1
        )


def test_real_action_import_on_configuration_error(tmp_path):
    outputs = tmp_path / "outputs"
    env = {
        "PATH": os.environ["PATH"],
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(outputs),
        "GITHUB_ACTION_PATH": str(ROOT),
        "GITHUB_REPOSITORY": "o/r",
        "PR_NUMBER": "1",
    }
    run = subprocess.run(
        ["bash", "-c", STEPS[0]["run"]], check=False, env=env, cwd=tmp_path, capture_output=True
    )
    assert run.returncode == 2
    assert not outputs.exists()
    assert not list(tmp_path.glob("soteria.*"))


@pytest.mark.parametrize("post_fails", [False, True])
def test_comment_step_posts_only_retained_findings_and_cleans_up(tmp_path, post_fails):
    runner = tmp_path / "runner temp"
    directory = runner / "soteria.scan"
    directory.mkdir(parents=True)
    report = directory / "soteria-results.json"
    finding = {"file": "a.py", "line": 4, "severity": "HIGH", "description": "::error::raw data"}
    report.write_text(
        json.dumps({"findings": [finding], "filtering_summary": {"private": "secret"}})
    )
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 7, "head": {"sha": "abc"}}}))
    post = tmp_path / "post.json"

    # Run the actual Node entry point. Only stub the GitHub CLI process boundary.
    fixture = tmp_path / "mock-gh.cjs"
    fixture.write_text(
        """const fs = require("node:fs");
const assert = require("node:assert/strict");
require("node:child_process").spawnSync = (command, args, options) => {
    assert.equal(command, "gh");
    assert.equal(process.env.GH_TOKEN, "fixture");
    assert.equal(fs.statSync("findings.json").mode & 0o777, 0o600);
    switch (args[1].split("?")[0]) {
        case "/repos/o/r/pulls/7/files": return {status: 0, stdout: '[{"filename":"a.py"}]'};
        case "/repos/o/r/pulls/7/comments":
            if (args[3] === "POST") return {status: 1};
            return {status: 0, stdout: '[]'};
        case "/repos/o/r/pulls/7/reviews":
            assert.equal(args[3], "POST");
            fs.writeFileSync(process.env.POST, options.input);
            return {status: Number(process.env.FAIL_POST), stdout: "{}"};
        default: throw Error("unexpected request");
    }
};
"""
    )
    env = {
        "PATH": os.environ["PATH"],
        "NODE_OPTIONS": f'--require="{fixture}"',
        "GITHUB_ACTION_PATH": str(ROOT),
        "GITHUB_REPOSITORY": "o/r",
        "GITHUB_EVENT_PATH": str(event),
        "RUNNER_TEMP": str(runner),
        "GH_TOKEN": "fixture",
        "REPORT": str(report),
        "POST": str(post),
        "FAIL_POST": str(int(post_fails)),
    }
    run = subprocess.run(
        ["bash", "-c", STEPS[2]["run"]],
        check=False,
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert run.returncode == int(post_fails), run.stderr
    payload = json.loads(post.read_text())
    assert payload["commit_id"] == "abc"
    assert payload["event"] == "COMMENT"
    assert [c["path"] for c in payload["comments"]] == ["a.py"]
    assert payload["comments"][0]["line"] == 4
    assert "secret" not in post.read_text()
    assert "raw data" not in run.stdout + run.stderr
    assert json.loads(report.read_text())["findings"] == [finding]
    assert list(runner.iterdir()) == [directory]
    assert list(directory.iterdir()) == [report]
    if post_fails:
        flag = subprocess.run(
            ["bash", "-c", STEPS[3]["run"]], check=False, capture_output=True, text=True
        )
        assert flag.returncode == 1 and "::error::" in flag.stdout
