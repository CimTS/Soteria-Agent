# Soteria Agent

Soteria reviews Git diffs with **Muse Glimmer 1.5 30B** and writes one JSON
report to stdout. Local agents need Python 3.10+ and a running model endpoint.
The reviewer uses the Python standard library. Local diff mode needs no GitHub
account, model API key, package installation or repository checkout of its own
beyond the Soteria source.

## Review a local change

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

### Connect to Glimmer

The default endpoint is `http://127.0.0.1:11450/v1`. An existing local forward
can provide that endpoint. For a model host running llama.cpp on port 11436,
an example forward using an SSH config alias is

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:11450:127.0.0.1:11436 model-host
```

Use your own SSH alias. Skip the forward if the port is already served.
Check the advertised model ID with `curl -fsS http://127.0.0.1:11450/v1/models`.
On the model host itself, set `SOTERIA_BASE_URL=http://127.0.0.1:11436/v1`.

| Environment variable | Action input | Default |
| --- | --- | --- |
| `SOTERIA_BASE_URL` | `base-url` | `http://127.0.0.1:11450/v1` |
| `SOTERIA_MODEL` | `model` | `Muse-Glimmer-1.5-30B` |
| `SOTERIA_TIMEOUT_MINUTES` | `timeout-minutes` | 20 per request (socket timeout) |
| `EXCLUDE_DIRECTORIES` | `exclude-directories` | Empty. Accepts comma-separated directories or paths |
| `CUSTOM_SECURITY_SCAN_INSTRUCTIONS` | `custom-security-scan-instructions` | Optional [additional scan policy](docs/custom-security-scan-instructions.md) |
| `FALSE_POSITIVE_FILTERING_INSTRUCTIONS` | `false-positive-filtering-instructions` | Optional [filter policy](docs/custom-filtering-instructions.md) |

Soteria sends non-streaming JSON chat requests directly to loopback. It
ignores proxy settings, refuses redirects and has no cloud fallback. The
endpoint receives the diff, optional PR metadata and configured instructions.
A tunnel forwards those requests to its destination. Trust both ends.

### Interpret the result

| Exit | Meaning |
| --- | --- |
| 0 | Review completed without retained HIGH findings. Check `findings` for other severities. |
| 1 | At least one HIGH finding survived filtering. |
| 2 | Invalid input, missing configuration or incomplete audit. Check `error`. |

The report includes `model`, `findings`, `analysis_summary` and
`filtering_summary`. Each retained finding identifies a file and line and
suggests a fix. Deleted lines use `side: LEFT`. Hard exclusions run first.
Glimmer then checks each remaining finding against the same batch of changes.
Failed second opinions keep the finding and increment
`filtering_summary.model_errors`. Review `excluded_findings_details` to see
what the filters removed.

The model only sees the supplied text hunks. It cannot browse the tree or
execute code. Soteria groups complete file patches into 40 KiB batches. Split
larger individual changes before review. Binary and metadata-only changes
have no text hunks. Empty input, missing patches for changed text, malformed
replies and findings outside the supplied lines fail the review. Treat model
output as advice and inspect it before sharing or acting on it. Untrusted
diffs can influence a model's output.

## Review a GitHub pull request

With a read-capable `GITHUB_TOKEN` in the environment, run the following
from this checkout. Soteria fetches PR metadata and patches through GitHub's
API. The token is used only for GitHub requests. The CLI posts nothing.

```bash
GITHUB_REPOSITORY=owner/repo PR_NUMBER=42 python3 -m soteria
```

The [evaluation command](soteria/evals/README.md) saves a timed report.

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
          exclude-directories: vendor,dist
```

Pin the action to a reviewed commit in production. The runner needs Bash and
Python 3.10+. No target checkout is needed unless you supply trusted policy
files. The action reviews each PR event and exposes `findings-count` and
`results-file`. A failed audit or retained HIGH fails the step.

Both publication options default to `false`. Set `comment-pr: true` to post
inline comments with Node 20+, the GitHub CLI and `pull-requests: write`.
Set `upload-results: true` to store the full report on GitHub for seven days.
Reports can contain sensitive findings, including excluded ones.

## Development

```bash
python3 -m pip install pytest PyYAML
python3 -m pytest -q
node --test scripts/comment-pr-findings.test.js
```

Tests use fixtures for GitHub and model calls. The original copyright notice
is preserved in the [MIT license](LICENSE).
