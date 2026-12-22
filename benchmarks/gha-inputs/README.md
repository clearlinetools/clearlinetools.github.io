# Replaying GitHub Actions input changes

We compared the names a workflow passes with the names accepted by the version it calls. The unit is one update in one caller repository. The sample deliberately contains 20 changes that introduced a mismatch and 10 that preserved alignment. This is a diagnostic exercise. It cannot estimate how often CI breaks.

## Run it

We used Python 3.12.3, PyYAML 6.0.1 and a Linux shell. In an isolated working directory, from a checkout of this repository, run the following. Only the installation and the two commands with `--fetch` need connectivity.

```sh
cd benchmarks/gha-inputs
work=$(mktemp -d)
python3 -m venv "$work/env"
. "$work/env/bin/activate"
python -m pip install PyYAML==6.0.1
python -B replay.py "$work/current" --fetch
python -B replay.py "$work/earlier" --fetch --ancestors
python -B verify.py "$work/current" "$work/earlier"
python -B baseline.py "$work/current"/T??
```

[replay.py](replay.py) retrieves a caller and a target on each side of each change. It uses commit URLs and verifies all 152 file hashes per directory. GitHub may rate-limit requests. Rerunning the same command downloads only missing files. [verify.py](verify.py) runs the [Python check](baseline.py) twice and recounts the recorded results for the other methods. The final command prints findings by case and key. These scripts read YAML as data. They never run third-party workflows.

To reproduce the browser logic separately with Node 22, copy the two modules and tables to a temporary directory, install the pinned parser, then run the comparison there. Use the same `work` variable as above.

```sh
mkdir "$work/js"
cp check.mjs check-browser.mjs check.test.mjs *.tsv "$work/js/"
(cd "$work/js" && npm install --ignore-scripts --no-save yaml@2.9.1 && node check.test.mjs && node check-browser.mjs "$work/current")
```

Expected output includes `pairs 38 T findings 45 T issues 20 H issues 3`. We compared all 76 individual versions against the Python results using the matching `uses` value. The JavaScript UI checks one version at a time. In line with the [runner](https://github.com/actions/runner/blob/55f52e57985ab40b2bce0e5747564787525abaae/src/Runner.Worker/ActionRunner.cs#L168-L205), it treats action input names as case-insensitive and recognizes the Docker action keys `args` and `entrypoint`. The small Python script uses exact names. Both matched on these pairs. The browser uses YAML 1.2 and can reject ambiguous flags such as `required: yes`. The replay script checks both.

## What counts

- [results.tsv](results.tsv) covers 30 different caller repositories, T01 to T30. Each `change` is an actual update including some intermediate commits on pull requests. Each old caller is from a parent of that commit. Target metadata is either `action.yml` or a reusable workflow's `on.workflow_call`. We sampled historical upgrades and subsequent fixes. No random sampling or independent holdout accuracy is implied.
- `unknown` lists names under `with` absent from the target. `missing` lists omitted inputs declared required without a default. We matched exact names, used the union of findings across calls to the same reference and subtracted findings already present in the parent. No scoped findings were present in the old versions. We did not check types, permissions, secrets or outputs.
- `affected` records the reference label. `short` is the 27-line PyYAML script. `short_keys` and `gemini_keys` contain the recorded names. The Gemini column is a single reference run with public files only, with labels withheld. Its key names agreed across all 45 recorded findings. Model results may vary. No external model is needed to run this code.
- The 20 affected pairs cover eight families. Four concern first-interaction, four ghaction-github-labeler, three setup-java, three build-push-action, two release-please-action, two codecov-action, one setup-dotnet and one ProjectTemplate. All three missing-input cases involve the same setup-java input. T14 and T20 use reusable workflows. Only five pairs pin both versions by commit. A declaration mismatch alone does not establish an outage.
- [sources.tsv](sources.tsv) records commit-pinned raw URLs, paths, hashes and license links. [history.tsv](history.tsv) replaces ten metadata files whose latest change came after the caller update. For each, we followed that commit's ancestry to the most recent edit of that path by the caller's update time. The actual historical tag pointer may differ. T01–T30 stayed unchanged by key.
- [additional.tsv](additional.tsv) is an extra check of eight setup-node upgrades selected from migration and fix histories. The current snapshot flags H01, H02 and H08. Using the earlier file removes H02. These eight are excluded from the headline totals.

## Rechecking the tool columns

[tools.tsv](tools.tsv) lists the Linux ARM64 archive versions and checksums. We ran each CLI without network access or pre-existing configuration in an isolated, read-only working tree. Each tool could see the same caller and target snapshots. Tools using a built-in registry may ignore neighboring definitions. We only counted diagnostics that named the relevant call and indicated a missing or unknown input.

For each pair, run each command independently from `old/caller` and `new/caller`. Some commands return a nonzero status when they emit diagnostics. Compare key sets between versions. The recorded results concern only input changes. The general usefulness of each linter is outside this test.

```sh
set -- .github/workflows/*.y*ml
actionlint -no-color -shellcheck "" -pyflakes "" -format '{{json .}}' "$1"
arbitre --format json "$1"
zizmor --offline --no-config --no-progress --no-exit-codes --format json "$1"
poutine analyze_local --disable-version-check --quiet --format json .
ghalint exp validate-input
```

Both actionlint and arbitre found the same six cases. Neither zizmor nor poutine flagged these specific input changes. A cold ghalint run needed online lookups, so it was unscored. In a separate test we populated ghalint’s own cache at `GHALINT_ROOT_DIR/actions/<owner>/<repo>/<sha>/` using `action.yaml` or the workflow's path. For tags we also provided the v0.0.3 `.github/workflows/actions.lock` mapping to the commit and public repository and owner IDs. Other dependencies were unresolved. The `cached_ghalint_new` column flags 20 cases and two controls with defaulted `github-token` inputs. Subtracting old warnings gives 20 and zero in `cached_ghalint_delta`.

## 1-command CLI for your own repository

To check your own `.github/workflows/*.yml` files automatically against remote `@ref` / `@sha` `action.yml` and reusable workflow definitions, see the MIT-licensed [`cli/gha_input_check.py`](cli/) utility.

## License and scope

Original code and documentation here are released under the [MIT License](LICENSE). Third-party YAML and executables are retrieved separately and remain under their respective licenses. The optional JavaScript replay uses [yaml](https://github.com/eemeli/yaml) under its ISC license. The measured results refer to the snapshot collected on 21 December 2026.
