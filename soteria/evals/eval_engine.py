"""Measure a single PR review through the same Glimmer pipeline as the action."""

import sys
import time
from dataclasses import asdict, dataclass

from ..github_action_audit import review_pr


@dataclass
class EvalCase:
    repo_name: str
    pr_number: int
    description: str = ""


@dataclass
class EvalResult:
    repo_name: str
    pr_number: int
    description: str
    success: bool
    runtime_seconds: float
    findings_count: int
    detected_vulnerabilities: bool
    error_message: str = ""
    findings_summary: list[dict] | None = None
    full_findings: list[dict] | None = None
    analysis_summary: dict | None = None
    filtering_summary: dict | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class EvaluationEngine:
    def __init__(self, verbose: bool = False):
        self.verbose = verbose

    def run_evaluation(self, test_case: EvalCase) -> EvalResult:
        """Record completion independently of whether the review found issues."""
        if self.verbose:
            print(f"Reviewing {test_case.repo_name}#{test_case.pr_number}", file=sys.stderr)
        start = time.monotonic()
        try:
            report = review_pr(test_case.repo_name, test_case.pr_number)
            findings = report["findings"]
            analysis = report["analysis_summary"]
            filtering = report["filtering_summary"]
            if not isinstance(findings, list) or analysis.get("review_completed") is not True:
                raise ValueError("Incomplete review")
            summary = [
                {
                    "file": finding["file"],
                    "line": finding["line"],
                    "severity": finding["severity"],
                    "title": finding.get("category", "Unknown"),
                    "description": finding.get("description", "Unknown"),
                }
                for finding in findings[:10]
            ]
        except Exception as exc:
            return EvalResult(
                **asdict(test_case),
                success=False,
                runtime_seconds=time.monotonic() - start,
                findings_count=0,
                detected_vulnerabilities=False,
                error_message=f"Review failed: {exc}",
            )

        return EvalResult(
            **asdict(test_case),
            success=True,
            runtime_seconds=time.monotonic() - start,
            findings_count=len(findings),
            detected_vulnerabilities=bool(findings),
            findings_summary=summary,
            full_findings=findings,
            analysis_summary=analysis,
            filtering_summary=filtering,
        )


def run_single_evaluation(test_case: EvalCase, verbose: bool = False) -> EvalResult:
    return EvaluationEngine(verbose=verbose).run_evaluation(test_case)
