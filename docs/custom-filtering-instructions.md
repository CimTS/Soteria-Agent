# Customize false-positive filtering

Set `FALSE_POSITIVE_FILTERING_INSTRUCTIONS` to a trusted, nonempty UTF-8 file
of up to 8192 bytes. In the action, use `false-positive-filtering-instructions`
with a file available to the runner. A relative path resolves from the working
directory.

```bash
FALSE_POSITIVE_FILTERING_INSTRUCTIONS=examples/custom-false-positive-filtering.txt \
  python3 -m soteria --diff change.patch
```

This policy replaces the model's default decision criteria. All HIGH findings reach this check.
[Hard exclusions](../soteria/findings_filter.py) may remove lower-severity findings
before the model runs. Describe the
controls that actually apply to the project, and tell the reviewer when to
retain a finding for human review. Check the assumptions in the
[example policy](../examples/custom-false-positive-filtering.txt) before use.

Each second opinion sees one finding and its batch of changes. If the model
fails or returns an invalid decision, Soteria retains the finding and marks
the error in the JSON report.

## Interpreting the scores

The score measures confidence that the finding is real. A clear false positive
scores 1 and a confirmed risk scores 10. A model can keep an uncertain finding
for human review. The default criteria also ask for evidence beyond a filename
before dismissing code as test-only.

Even with custom criteria, `keep_finding: false` with `confidence_score >= 7`
is a failed second opinion. The retained finding's `_filter_metadata` includes
the score, justification and an `error`. This increments
`filtering_summary.model_errors` and makes `--strict` exit 2. The default
exit code still depends on retained HIGH findings.

Each entry in `filtering_summary.filter_analysis` reports `average_confidence`
over valid Pass 2 scores for both retained and excluded findings in that batch.
Hard rules, failed checks and contradictory dismissals contribute no score.
The average is `null` when there are no valid scores. The original Pass 1
`confidence` (0 to 1) stays on the finding.
