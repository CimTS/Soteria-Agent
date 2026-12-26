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
