"""Measure both review passes on a fixed synthetic diff using the local model."""

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

from ..changes import Change, local_changes
from ..findings_filter import HIGH_CONFIDENCE
from ..github_action_audit import review_changes
from .run_eval import save_report
from .upstream import CASES, CONTROLS, FIXTURE


def load_fixture() -> tuple[list[Change], str]:
    """Validate the answer key against the same parsed changes the reviewer sees."""
    diff = FIXTURE.read_text(encoding="utf-8")
    changes = local_changes(diff)
    lines = {change.filename: change.review_lines() for change in changes}
    expected = {case.file for case in CASES} | set(CONTROLS)
    if (
        len(lines) != len(changes)
        or lines.keys() != expected
        or any(c.skip_reason for c in changes)
    ):
        raise ValueError("Benchmark file list does not match the answer key")
    for case in CASES:
        if not case.lines or not set(case.lines) <= lines[case.file][case.side]:
            raise ValueError(f"Invalid benchmark location for {case.name}")
    return changes, hashlib.sha256(diff.encode()).hexdigest()


def score(findings: list[dict]) -> dict:
    """Credit each seeded problem once. Every extra report costs precision."""
    locations = {(c.file, c.side, line): c for c in CASES for line in c.lines}
    hits = set()
    extras = []
    for finding in findings:
        path, line = finding["file"], finding["line"]
        side = finding.get("side", "RIGHT")
        text = (finding["category"] + " " + finding["description"]).lower()
        text = re.sub(r"[-_]+", " ", text)
        case = locations.get((path, side, line))
        reason = CONTROLS.get(path, "unmatched")
        if case and re.search(case.pattern, text):
            if case.name not in hits:
                hits.add(case.name)
                continue
            reason = "duplicate"
        extras.append({"file": path, "line": line, "side": side, "reason": reason})

    by_category = {}
    for case in CASES:
        by_category.setdefault(case.category, {})[case.name] = case.name in hits
    return {
        "true_positives": len(hits),
        "false_positives": len(extras),
        "control_findings": sum(item["file"] in CONTROLS for item in extras),
        "false_negatives": len(CASES) - len(hits),
        "precision": len(hits) / len(findings) if findings else None,
        "recall": len(hits) / len(CASES),
        "by_category": by_category,
        "extra_findings": extras,
    }


def run_benchmark(changes: list[Change]) -> dict:
    """Use the default review policies for comparisons across models."""
    for variable in (
        "EXCLUDE_DIRECTORIES",
        "CUSTOM_SECURITY_SCAN_INSTRUCTIONS",
        "FALSE_POSITIVE_FILTERING_INSTRUCTIONS",
    ):
        if os.getenv(variable):
            raise ValueError(f"Unset {variable} for a comparable benchmark")

    start = time.monotonic()
    review = review_changes(changes, {})
    elapsed = time.monotonic() - start
    return {**measure(review, len(changes)), "runtime_seconds": elapsed}


def measure(review: dict, expected_files: int) -> dict:
    """Apply the same scoring rules to current and pre-guard review reports."""
    analysis = review["analysis_summary"]
    filtering = review["filtering_summary"]
    kept = review["findings"]
    original = kept + [entry["finding"] for entry in filtering["excluded_findings_details"]]
    if (
        not analysis["review_completed"]
        or analysis["files_skipped"]
        or analysis["files_excluded"]
        or analysis["files_reviewed"] != expected_files
        or analysis["batches"] != 1
        or len(original) != filtering["total_original_findings"]
    ):
        raise ValueError("Incomplete benchmark coverage")

    complete = filtering["model_errors"] == 0
    # Older versions silently excluded contradictory decisions. Current ones
    # retain them and preserve the model's original vote in the metadata.
    contradictions = sum(
        entry.get("confidence_score", 0) >= HIGH_CONFIDENCE
        for entry in filtering["excluded_findings_details"]
    ) + sum(f["_filter_metadata"].get("keep_finding") is False for f in kept)
    return {
        "model": review["model"],
        "success": complete,
        "model_errors": filtering["model_errors"],
        "contradictions": contradictions,
        "retention": len(kept) / len(original) if complete and original else None,
        "filter_seconds": filtering["filter_analysis"][0]["runtime_seconds"],
        "pass_1": score(original),
        "pass_2": score(kept) if complete else None,
        "review": review,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true", help="Check fixture locations offline")
    modes.add_argument(
        "--output",
        type=Path,
        default=Path("eval_results/benchmark.json"),
        help="Private JSON report (default: %(default)s)",
    )
    args = parser.parse_args(argv)
    try:
        changes, digest = load_fixture()
    except (OSError, ValueError) as exc:
        print(f"Invalid benchmark fixture: {exc}", file=sys.stderr)
        return 1
    if args.check:
        print(
            f"{len(changes)} files, {len(CASES)} risks, {len(CONTROLS)} controls, SHA-256 {digest}"
        )
        return 0

    try:
        result = run_benchmark(changes)
    except (ValueError, OSError, RuntimeError) as exc:
        result = {"success": False, "error": str(exc)}
    result["fixture_sha256"] = digest
    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        save_report(args.output, result)
    except OSError as exc:
        print(f"Could not save benchmark: {exc}", file=sys.stderr)
        return 1
    print(f"Saved {args.output}")
    for name in ("pass_1", "pass_2"):
        if metrics := result.get(name):
            print(name, json.dumps({key: metrics[key] for key in ("precision", "recall")}))
    if not result["success"]:
        print(result.get("error", "Incomplete second pass. See model_errors."), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
