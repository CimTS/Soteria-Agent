# Evaluate a pull request with Glimmer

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
