# gha-input-check CLI

A single-file MIT-licensed Python CLI that validates GitHub Actions caller workflows against remote `@ref` / `@sha` action definitions (`action.yml`, `action.yaml`) and reusable workflows (`on.workflow_call`).

It catches two classes of contract drift before CI runs:
- **Unknown inputs** passed under `with:` that the target action or reusable workflow does not declare.
- **Missing required inputs** (with no `default:`) omitted by the caller workflow.

## Requirements

- Python 3.9+
- `PyYAML` (zero other external dependencies)

```bash
pip install pyyaml
```

## Usage

Run against a local `.github/workflows` directory:

```bash
python3 gha_input_check.py .github/workflows
```

By default, the script fetches remote action and reusable workflow definitions via GitHub raw URLs. To avoid unauthenticated rate limits or inspect private repositories, pass a token through `GITHUB_TOKEN`:

```bash
GITHUB_TOKEN=ghp_your_token python3 gha_input_check.py .github/workflows
```

## Running in GitHub Actions CI

```yaml
name: Check Action Inputs
on: [pull_request]
jobs:
  check-inputs:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: pip install pyyaml
      - env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: python3 gha_input_check.py .github/workflows
```

The CLI exits with a non-zero status code when unknown or missing required inputs are detected. Run `python3 -m unittest test_gha_input_check.py` to execute the offline unit tests.

## Related Resources

- **Browser checker (no install, runs offline):** <https://clearlinetools.github.io/gha-contract-guard-lab.html>
- **30-update benchmark corpus:** <https://github.com/clearlinetools/clearlinetools.github.io/tree/main/benchmarks/gha-inputs>
- **Engineering note:** <https://clearlinetools.github.io/blog/github-actions-input-drift.html>
