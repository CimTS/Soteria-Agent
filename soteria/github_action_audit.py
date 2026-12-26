"""Shared local-agent and GitHub Action review pipeline."""

import argparse
import http.client
import json
import os
import sys
from pathlib import Path

from .changes import Change, GitHubActionClient, is_excluded, local_changes
from .context import LABEL, excerpts, load_sources
from .findings_filter import FindingsFilter
from .glimmer import MAX_PROMPT_BYTES, GlimmerClient, GlimmerError
from .prompts import AUDIT_SYSTEM, get_security_audit_prompt

MAX_DIFF_BYTES = 16 * 1024 * 1024
# Leave room for instructions and generation in the 65,536 token server slot.
BATCH_BYTES = 40 * 1024


def _instructions(variable: str) -> str:
    filename = os.getenv(variable)
    if not filename:
        return ""
    with Path(filename).open("rb") as policy:
        raw = policy.read(8193)
    text = raw.decode("utf-8") if len(raw) <= 8192 else ""
    if not text.strip():
        raise ValueError(f"{variable} must point to a nonempty file of at most 8192 bytes")
    return text


def _batches(changes):
    batch, size = [], 0
    for change in changes:
        rendered = change.render()
        if len(rendered.encode()) > BATCH_BYTES:
            raise ValueError("One file patch exceeds 40 KiB. Split it into smaller diffs for review.")
        # Allow for escaping when this diff becomes evidence inside a JSON string.
        length = len(json.dumps(rendered, ensure_ascii=False).encode()) - 2
        if batch and size + length > BATCH_BYTES:
            yield batch
            batch, size = [], 0
        batch.append(change)
        size += length
    if batch:
        yield batch


def _findings(result: dict, batch: list[Change]) -> list[dict]:
    findings = result.get("findings")
    summary = result.get("analysis_summary", {})
    if (
        not isinstance(findings, list)
        or not isinstance(summary, dict)
        or summary.get("review_completed", True) is not True
        or result.get("review_completed", True) is not True
    ):
        raise GlimmerError("Incomplete review or missing findings list")
    locations = {change.filename: change.review_lines() for change in batch}
    for item in findings:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("file"), str)
            or item["file"] not in locations
            or type(item.get("line")) is not int
            or item["line"] < 1
            or item.get("severity") not in ("HIGH", "MEDIUM", "LOW")
            or any(
                not isinstance(item.get(k), str) or not item[k].strip()
                for k in ("category", "description", "recommendation")
            )
            or type(item.get("confidence")) not in (int, float)
            or not 0 <= item["confidence"] <= 1
        ):
            raise GlimmerError("Invalid finding or filename outside the reviewed diff")
        lines = locations[item["file"]]
        side = item.get("side", "RIGHT" if item["line"] in lines["RIGHT"] else "LEFT")
        if side not in ("LEFT", "RIGHT") or item["line"] not in lines[side]:
            raise GlimmerError("Finding refers to a line outside the reviewed diff")
        if side == "LEFT":
            item["side"] = side
    return findings


def review_changes(
    changes: list[Change], context: dict, *, repo: Path | None = None
) -> dict:
    """Use the same local model for review and the evidence-based second pass."""
    client = GlimmerClient()
    system = AUDIT_SYSTEM
    if policy := _instructions("CUSTOM_SECURITY_SCAN_INSTRUCTIONS"):
        system += "\nAdditional review policy\n\n" + policy
    filtering = FindingsFilter(client, _instructions("FALSE_POSITIVE_FILTERING_INSTRUCTIONS"))
    included = [c for c in changes if not is_excluded(c.filename)]
    selected = [c for c in included if not c.skip_reason]
    skipped = [{"file": c.filename, "reason": c.skip_reason} for c in included if c.skip_reason]
    if not selected:
        raise ValueError("No text changes remain after exclusions")

    sources, truncated = load_sources(repo, changes) if repo is not None else ({}, False)
    context_files = set()
    kept, excluded, reports = [], [], []
    for batch in _batches(selected):
        files = [{"filename": c.filename, "status": c.status} for c in batch]
        diff = "".join(c.render() for c in batch)
        prompt = get_security_audit_prompt({**context, "files": files}, diff)
        evidence = {"diff": diff}
        if sources:
            budget = MAX_PROMPT_BYTES - len(system.encode()) - len(prompt.encode())
            snippets, limited = excerpts(sources, batch, budget)
            truncated |= limited
            if snippets:
                prompt += LABEL + json.dumps(snippets, ensure_ascii=False)
                evidence["untrusted_repository_context"] = snippets
                context_files.update(snippets)
        result = client.complete(system, prompt)
        findings = _findings(result, batch)
        _, report, stats = filtering.filter_findings(findings, evidence)
        truncated |= stats.context_truncated
        kept.extend(report["filtered_findings"])
        excluded.extend(report["excluded_findings"])
        reports.append(report["analysis_summary"])

    return {
        "repo": context.get("repo"),
        "pr_number": context.get("number"),
        "head_sha": context.get("head_sha"),
        "model": client.model,
        "findings": kept,
        "analysis_summary": {
            "review_completed": True,
            "files_reviewed": len(selected),
            "files_excluded": len(changes) - len(included),
            "files_skipped": len(skipped),
            "skipped_files": skipped,
            "batches": len(reports),
            **(
                {"context_files": sorted(context_files), "context_truncated": truncated}
                if repo is not None else {}
            ),
            **{
                f"{level.lower()}_severity": sum(f["severity"] == level for f in kept)
                for level in ("HIGH", "MEDIUM", "LOW")
            },
        },
        "filtering_summary": {
            "total_original_findings": len(kept) + len(excluded),
            "kept_findings": len(kept),
            "excluded_findings": len(excluded),
            "excluded_findings_details": excluded,
            "model_errors": sum(r["model_errors"] for r in reports),
            "filter_analysis": reports,
        },
    }


def review_pr(repo_name: str, pr_number: int) -> dict:
    context, changes = GitHubActionClient().get_pr_data(repo_name, pr_number)
    return review_changes(changes, context)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo", type=Path, metavar="DIR", help="Include related committed source in local reviews"
    )
    parser.add_argument("--diff", metavar="FILE", help="Read a git diff from FILE or - for stdin")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 2 for skipped files or filter errors, otherwise 1 for any retained finding",
    )
    args = parser.parse_args(argv)
    try:
        if args.diff is not None:
            if args.diff == "-":
                raw = sys.stdin.buffer.read(MAX_DIFF_BYTES + 1)
            else:
                with Path(args.diff).open("rb") as source:
                    raw = source.read(MAX_DIFF_BYTES + 1)
            if len(raw) > MAX_DIFF_BYTES:
                raise ValueError("Local diff exceeds the 16 MiB input limit")
            output = review_changes(local_changes(raw.decode("utf-8")), {}, repo=args.repo)
        else:
            if args.repo is not None:
                raise ValueError("--repo requires --diff")
            repo = os.getenv("GITHUB_REPOSITORY")
            number = os.getenv("PR_NUMBER")
            if not repo or not number or not number.isdecimal():
                raise ValueError("Use --diff FILE or set GITHUB_REPOSITORY and PR_NUMBER")
            output = review_pr(repo, int(number))
    except (
        ValueError,
        OSError,
        RuntimeError,
        http.client.HTTPException,
        SyntaxError,
        TypeError,
        KeyError,
        AttributeError,
    ) as exc:
        print(json.dumps({"error": str(exc)}))
        return 2
    print(json.dumps(output, indent=2))
    if args.strict:
        if output["analysis_summary"]["files_skipped"] or output["filtering_summary"]["model_errors"]:
            return 2
        return 1 if output["findings"] else 0
    return 1 if output["analysis_summary"]["high_severity"] else 0
