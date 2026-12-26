# Evaluate Soteria

## Compare local models

From the Soteria checkout, validate the [synthetic Git diff](upstream.diff)
and [expected locations](upstream.py) offline. The check needs only Python.
The pytest suite also checks the case contents and exercises both review
passes with scripted responses.

```bash
python3 -m soteria.evals.benchmark --check
python3 -m pytest -q soteria/test_benchmark.py
```

To measure a model, configure the [local endpoint](../../README.md#connect-to-glimmer).
Leave `EXCLUDE_DIRECTORIES`, `CUSTOM_SECURITY_SCAN_INSTRUCTIONS` and
`FALSE_POSITIVE_FILTERING_INSTRUCTIONS` unset so each model sees the same inputs.
Use a different output path for each run.

```bash
python3 -m soteria.evals.benchmark --output eval_results/baseline.json
SOTERIA_MODEL=YOUR_OTHER_MODEL_ID python3 -m soteria.evals.benchmark --output eval_results/candidate.json
```

The benchmark uses the local diff review pipeline in one batch. No GitHub
token is needed. The model sees only the review prompts and diff. The code
snippets are inert text and the billing credential is fictional.

The fixture covers the ten categories listed in `a036246:README.md` with
19 seeded risks in 18 files. Three additional files check for false positives
on bound SQL parameters, a constant-time comparison and logging only the
presence of an authorization header.

| Category | Expected findings |
| --- | --- |
| Injection | SQL, shell command, LDAP, XPath, NoSQL and XML external entities |
| Authentication and authorization | Deleted invoice ownership check on the LEFT side |
| Data exposure | Embedded billing credential and logging a credential |
| Cryptography | Predictable reset code and unsalted MD5 password hash |
| Input validation | File path traversal and native buffer overflow |
| Business logic | Balance check and debit race |
| Configuration | Reflected Origin with credentials |
| Supply chain | Misspelled dependency on its own |
| Code execution | Untrusted deserialization and expression evaluation |
| Cross-site scripting | Unsafe HTML insertion |

### Read a run

The JSON file records the model ID, fixture SHA-256, elapsed and filter times,
full review and two sets of scores. Compare runs at the same Soteria revision
and fixture hash. Keep the model server settings fixed.

- `pass_1` scores all findings, including hard-rule and model exclusions.
  `pass_2` scores the retained findings. Each `by_category` entry shows
  which seeded cases matched.
- `retention` is the fraction of original findings left after both filtering
  stages. It is `null` for empty or incomplete reviews. `control_findings`
  counts reports on the three clean files separately from all scoring errors.
- `contradictions` counts dismissals scored at least 7. Current reviews keep
  them and include them in `model_errors`. The scorer also counts such votes
  in the excluded findings of older reports, preserving their original error count.
- A hit requires the expected file, side and one of the listed lines, plus
  a matching risk term in the category or description. Check borderline
  matches against the raw review. The patterns can miss synonyms or match
  a term used in another context.
- Recall is the number of distinct hits divided by 19. Precision is distinct
  hits divided by all findings for that pass, or `null` if none were reported.
  Duplicates, control findings and other unmatched reports count as false
  positives and appear in `extra_findings`.
- Exit 0 means the measurement completed, even with missed cases. A failed
  review exits 1. On a filter error, including a contradictory dismissal,
  the report preserves Pass 1 and the full review with `success: false`
  and `pass_2: null`. Retention after a failed check earns no Pass 2 credit.

The default output is `eval_results/benchmark.json`. Each run replaces the
chosen file atomically with a private (0600) report, including on review failure.

## Evaluate a pull request with Glimmer

Run this command from the Soteria checkout with `GITHUB_TOKEN` set for read
access to the target pull request and your local Glimmer endpoint reachable.

```bash
python -m soteria.evals.run_eval example/repo#123 --verbose
```

The [reviewer configuration](../../README.md) applies here too, including
`SOTERIA_CONFIG` (or `~/.config/soteria/config.json`), `SOTERIA_BASE_URL`,
`SOTERIA_MODEL`, `SOTERIA_TIMEOUT_MINUTES` and optional `SOTERIA_HEAD_SHA`.
Soteria fetches the PR through the GitHub API and reviews the diff in memory.
It leaves the target repository untouched and posts no comments.

The command saves `eval_results/pr_example_repo_123.json`. Use `--output-dir PATH`
to choose another directory. Repeating a run atomically replaces the same PR's report with a private (0600) file.
The report includes elapsed time, a preview of up to ten findings, all retained
findings and the analysis and filtering summaries. Treat the report as sensitive.
`--verbose` also prints findings to the terminal.

An exit code of 0 means the evaluation completed, even if it found high-severity
issues. Check `findings_count` for the result. A failed review exits 1 and saves
`success: false` with an error message. Invalid arguments exit 2.
