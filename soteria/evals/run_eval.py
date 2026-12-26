"""Run one Soteria PR evaluation and save the report locally."""

import argparse
import json
import re
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

from .eval_engine import EvalCase, run_single_evaluation


def parse_case(value: str) -> EvalCase:
    match = re.fullmatch(r"([A-Za-z0-9-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]*)", value)
    if not match or match[1].split("/")[1] in {".", ".."}:
        raise argparse.ArgumentTypeError("expected OWNER/REPO#NUMBER, e.g. example/repo#123")
    return EvalCase(match[1], int(match[2]), f"Evaluation for {value}")


def save_report(output: Path, report: dict) -> None:
    """Replace even a public file or symlink atomically with a private 0600 file."""
    pending = None
    try:
        with NamedTemporaryFile("w", dir=output.parent, encoding="utf-8", delete=False) as stream:
            pending = Path(stream.name)
            json.dump(report, stream, indent=2)
            stream.write("\n")
        pending.replace(output)
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pr", type=parse_case, metavar="OWNER/REPO#NUMBER")
    parser.add_argument("--output-dir", type=Path, default=Path("eval_results"))
    parser.add_argument("--verbose", action="store_true", help="Show progress and findings")
    args = parser.parse_args(argv)

    case = args.pr
    result = run_single_evaluation(case, verbose=args.verbose)
    filename = f"pr_{case.repo_name.replace('/', '_')}_{case.pr_number}.json"
    output = args.output_dir / filename
    args.output_dir.mkdir(parents=True, exist_ok=True)
    save_report(output, result.to_dict())
    print(f"Saved {output} ({result.runtime_seconds:.1f}s)")
    if not result.success:
        print(result.error_message, file=sys.stderr)
        return 1

    print(f"Findings: {result.findings_count}")
    if args.verbose:
        print(json.dumps(result.full_findings, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
