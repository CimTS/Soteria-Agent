# Soteria Agent

Soteria reviews Git diffs with a local OpenAI-compatible model endpoint (such
as **Muse Glimmer 1.5 30B** via llama.cpp) and writes one JSON report to
stdout. Local agents need Python 3.10+ and a running model endpoint.
The reviewer uses the Python standard library. Local diff mode needs no GitHub
account, model API key, package installation or repository checkout of its own
beyond the Soteria source.

## Review a local change

The [review skill](SKILL.md) gives local tools a checked Git workflow and
explains how to interpret strict review reports.

Clone Soteria once and point your agent at the checkout. Run the second
command in the repository you want reviewed.

```bash
git clone https://github.com/CimTS/Soteria-Agent.git "$HOME/Soteria-Agent"
git diff --no-ext-diff --no-color HEAD | python3 -I "$HOME/Soteria-Agent" --diff -
```

Use `git diff --cached` for staged changes or `git diff origin/main...HEAD`
for committed branch changes. Git omits untracked files from these diffs.
From the Soteria checkout, `python3 -m soteria --diff change.patch` reads a
saved UTF-8 Git patch. Use a successful Git command and check the reviewer
exit code before acting on the report.

### Optional local repository context

For a trusted local checkout, add `--repo DIR` to `--diff` to include related
source from its committed HEAD. For example, from the target repository root
with a saved patch and a trusted reviewer path, run

```bash
python3 -I "$SOTERIA_DIR" --strict --diff change.patch --repo .
```

Without this option Soteria reviews only the supplied diff. The option is
unavailable in PR mode. The model gets no tools. Git selects regular source
blobs with a clean index and worktree. The reviewer skips changed files,
symlinks, submodules, binary data, hidden paths, excluded directories and
sensitive names such as credential and key files. It also screens for
credential literals. This heuristic cannot recognize every embedded secret.
Check what you authorize the endpoint to see, including the original patch.

The reviewer looks for matching calls, definitions and imports in up to 64
candidate source files of at most 32 KiB each, with a 2 MiB tree listing cap.
It sends untrusted excerpts of up to 2 KiB each and 6 KiB of JSON per batch,
subject to the remaining prompt budget. Only diff lines can receive findings.
`analysis_summary.context_files` lists the paths sent. `context_truncated` is
true if Git failed, a limit cut the search or excerpts short, or a second
opinion had to omit context. An empty list means no context reached the
model. Context limits do not change strict review status or file coverage.

### Connect to Glimmer

Configure your loopback endpoint and model ID in `~/.config/soteria/config.json`
(or set `SOTERIA_CONFIG` to another JSON file). Start from
[`soteria.config.example.json`](soteria.config.example.json):

```bash
mkdir -p "$HOME/.config/soteria"
cp "$HOME/Soteria-Agent/soteria.config.example.json" "$HOME/.config/soteria/config.json"
```

Soteria never reads config files from the current working directory because
reviewed repositories are untrusted. Environment variables override values from
the config file. Both `base_url` and `model` are required via either the config
file or environment variables; the host must remain loopback (`127.0.0.1`,
`::1`, or `localhost`).

If the model runs on another machine, forward its port locally with SSH:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:LOCAL_PORT:127.0.0.1:MODEL_PORT model-host
```

Check the advertised model ID with `curl -fsS http://127.0.0.1:LOCAL_PORT/v1/models`.
On the model host itself, point `base_url` (or `SOTERIA_BASE_URL`) at
`http://127.0.0.1:MODEL_PORT/v1`.

| Environment variable | Config key | Action input | Default |
| --- | --- | --- | --- |
| `SOTERIA_CONFIG` | — | — | `~/.config/soteria/config.json` (optional if env sets URL & model) |
| `SOTERIA_BASE_URL` | `base_url` | `base-url` | Required (no baked-in default) |
| `SOTERIA_MODEL` | `model` | `model` | Required (no baked-in default) |
| `SOTERIA_TIMEOUT_MINUTES` | `timeout_minutes` | `timeout-minutes` | 20 per request (socket timeout) |
| `EXCLUDE_DIRECTORIES` | — | `exclude-directories` | Empty. Accepts comma-separated directories or paths |
| `CUSTOM_SECURITY_SCAN_INSTRUCTIONS` | — | `custom-security-scan-instructions` | Optional [additional scan policy](docs/custom-security-scan-instructions.md) |
| `FALSE_POSITIVE_FILTERING_INSTRUCTIONS` | — | `false-positive-filtering-instructions` | Optional [filter policy](docs/custom-filtering-instructions.md) |
| `SOTERIA_HEAD_SHA` | — | — | Optional PR-mode expected head commit SHA (fails on drift) |

Soteria sends non-streaming JSON chat requests directly to loopback. It
ignores proxy settings, refuses redirects and has no cloud fallback. The
endpoint receives the diff, optional PR metadata and configured instructions.
A tunnel forwards those requests to its destination. Trust both ends.

### Require a clean review in automation

Run `python3 -m soteria --strict --diff change.patch` or use `--strict` alone
in PR mode. The flag changes only the CLI exit status. Keep the JSON report
even when the command exits nonzero.

- **2** means an audit error, skipped file or failed second opinion. This
  takes priority over findings, which remain in the report when available.
- **1** means the review retained at least one finding of any severity.
- **0** means no retained findings, skipped files or filter errors within
  the supplied scope. Configured exclusions remain outside that scope.

### Default exit codes

| Exit | Meaning |
| --- | --- |
| 0 | Review completed without retained HIGH findings. Check `findings` for other severities. |
| 1 | At least one HIGH finding survived filtering. |
| 2 | Invalid input, missing configuration or incomplete audit. Check `error`. |

**Automated callers should inspect the report even on exit 0.** Check
`findings` for MEDIUM and LOW issues, `analysis_summary.files_skipped` for
gaps in coverage and `filtering_summary.model_errors` for failed second opinions.

- `analysis_summary` counts reviewed text files, configured exclusions and
  skipped changes separately. `skipped_files` lists paths and reasons. Local
  patches distinguish `binary` from `metadata_only` changes such as renames,
  mode changes or empty files. In PR mode the reason is `binary_or_metadata`
  when GitHub supplies no patch and zero line changes.
- `findings` identifies each retained file and line and suggests a fix.
  Deleted lines use `side: LEFT`. All HIGH findings go to Glimmer for a second
  opinion. Lower severities can be filtered by category and text. A failed
  second opinion keeps the finding. See `filtering_summary.excluded_findings_details`
  for removals.
- Pass 1 reports `confidence` from 0 to 1. Pass 2 reports `confidence_score` from
  1 to 10 for how likely the finding is real. A dismissal at **7 or higher**
  contradicts that score. Soteria keeps the finding, flags a filter error and
  exits 2 under `--strict`. Each batch's `average_confidence` includes only
  valid second opinions. See [filtering details](docs/custom-filtering-instructions.md).
- The model only sees the supplied text hunks. It cannot browse the tree or
  execute code. Untrusted diffs can influence the output. Inspect the report
  before sharing it or acting on it.

### Review limits

Local diff input and individual GitHub responses are capped at 16 MiB each.
PR mode accepts up to 3,000 changed files. Soteria batches complete file patches
up to 40 KiB and accounts for JSON escaping when combining files. Split larger
individual changes before review. The local config file (`SOTERIA_CONFIG` or
`~/.config/soteria/config.json`) has an 8 KiB (`8192`-byte) limit and accepts
only `base_url`, `model`, and `timeout_minutes`. Each policy file has an 8 KiB
limit. Each model prompt has a 54 KiB UTF-8 limit including the policy and
evidence. Oversized second opinions follow the same retain-and-report rule as
other filter failures.

An audit fails if there are no reviewable text changes, a text patch is missing,
a finding falls outside the supplied lines, or a response omits the expected
model ID or contains invalid JSON.

## Review a GitHub pull request

With a read-capable `GITHUB_TOKEN` in the environment, run the following
from this checkout. Soteria fetches PR metadata and patches through GitHub's
API. The token is used only for GitHub requests. The CLI posts nothing.

```bash
GITHUB_REPOSITORY=owner/repo PR_NUMBER=42 python3 -m soteria
```

The [PR evaluation command](soteria/evals/README.md#evaluate-a-pull-request-with-glimmer)
saves a timed report.

### Optional GitHub Action

Use a trusted private workflow with a dedicated runner that can reach the
loopback endpoint. Keep public pull requests away from private runners.
This project's hosted CI runs offline tests only. See GitHub's
[runner security guidance](https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners).

```yaml
name: Soteria review
on: pull_request
permissions:
  contents: read
  pull-requests: read
jobs:
  review:
    runs-on: [self-hosted, soteria]
    steps:
      - uses: CimTS/Soteria-Agent@main
        id: review
        with:
          base-url: http://127.0.0.1:PORT/v1
          model: YOUR_MODEL_ID
          exclude-directories: vendor,dist
```

Pin the action to a reviewed commit in production. The runner needs Bash and
Python 3.10+. No target checkout is needed unless you supply trusted policy
files. The action reviews each PR event and exposes `findings-count` and
`results-file`. A failed audit or retained HIGH fails the step.

Both publication options default to `false`. Set `comment-pr: true` to post
inline comments with Node 20+, the GitHub CLI and `pull-requests: write`.
Set `upload-results: true` to store the full report on GitHub for seven days.
Reports can contain sensitive findings, including excluded ones. Failed scan
files and temporary comment inputs are removed immediately. The final report
stays available to downstream steps in a private directory under `RUNNER_TEMP`.
On persistent runners, remove it after the last consumer if the runner does
not clean up its temporary directory.

## Development

To compare local models on all ten original review categories, run
`python3 -m soteria.evals.benchmark` from this checkout. The
[benchmark guide](soteria/evals/README.md) explains how to check the fixture
offline and read precision and recall for each pass.

The test suite uses Bash and Node 20+ alongside Python.

```bash
python3 -m pip install pytest==9.2.0 PyYAML==6.0.5
python3 -m pytest -q
node --test scripts/comment-pr-findings.test.js
```

Tests use fixtures for GitHub and model calls. The original copyright notice
is preserved in the [MIT license](LICENSE).
