"""Execute the composite action's shell steps offline against fixture reports."""

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from soteria.glimmer import DEFAULT_BASE_URL, DEFAULT_MODEL

ROOT = Path(__file__).resolve().parents[1]
ACTION = yaml.safe_load((ROOT / "action.yml").read_text())
STEPS = ACTION["runs"]["steps"]


def test_private_defaults_and_public_ci():
    inputs = ACTION["inputs"]
    assert inputs["base-url"]["default"] == DEFAULT_BASE_URL
    assert inputs["model"]["default"] == DEFAULT_MODEL
    assert inputs["comment-pr"]["default"] == inputs["upload-results"]["default"] == "false"
    assert STEPS[0]["if"] == "github.event_name == 'pull_request'"
    assert "inputs.upload-results" in STEPS[1]["if"]
    assert "inputs.comment-pr" in STEPS[2]["if"]
    assert STEPS[3]["if"] == "steps.scan.outputs.status == '1'"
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
        ["bash", "-c", STEPS[0]["run"]], env=env, cwd=workspace, capture_output=True, text=True
    )
    assert "raw data" not in run.stdout + run.stderr
    if status == 2:
        assert run.returncode == 2
        assert not outputs.exists()
        return
    assert run.returncode == 0, run.stderr
    values = dict(line.split("=", 1) for line in outputs.read_text().splitlines())
    assert values["status"] == str(status)
    assert values["findings_count"] == str(len(findings))
    path = Path(values["results_file"])
    assert json.loads(path.read_text()) == report
    assert json.loads(path.with_name("findings.json").read_text()) == findings
    if status == 1:
        assert subprocess.run(["bash", "-c", STEPS[3]["run"]], cwd=workspace).returncode == 1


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
    run = subprocess.run(["bash", "-c", STEPS[0]["run"]], env=env, cwd=tmp_path, capture_output=True)
    assert run.returncode == 2
    assert not outputs.exists()
    report = next(tmp_path.glob("soteria.*/soteria-results.json"))
    assert "GITHUB_TOKEN" in json.loads(report.read_text())["error"]
