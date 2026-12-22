# sigmabench

An open benchmark harness for [Sigma](https://github.com/SigmaHQ/sigma) detection rules. Given a
directory of rules and a set of event logs labelled by MITRE ATT&CK technique and/or tactic (for
example EVTX-ATTACK-SAMPLES), it records which rules fire on which files and writes reproducible
metrics as JSON and Markdown:

- per technique and per tactic: detected or not, and whether any rule for it was even evaluated
  (`rules_available`);
- per rule: hits, firings outside the expected label (`off_target`), firings per pipeline variant,
  and the rule's author and link (attribution required by the DRL).

Not related to other projects that use the name "sigmabench".

## Status

Version 0.1.0, not released. Implemented: labels from the sample path or from a sidecar file,
metrics, JSON/Markdown reports (schema 2.2), the CLI, a real rule engine over the pySigma AST
(`--engine pysigma-ast`, with the Sysmon and Windows audit pipelines) and an EVTX reader
(`--reader evtx`). Rules the engine cannot evaluate faithfully are excluded with a reason and
listed in the report. The defaults (`--engine toy --reader json`) are a toy evaluator over JSON
events: it only exercises the pipeline and says nothing about real Sigma rules.

## Installation

Requires Python 3.13 and [uv](https://docs.astral.sh/uv/). Dependencies are pinned in `uv.lock`:

```
uv sync --frozen
uv run sigmabench --help
```

## Reproducible example (toy fixtures)

The repository ships hand-written toy rules and JSON events under `tests/fixtures/`:

```
uv run sigmabench labels --samples tests/fixtures/samples
uv run sigmabench run --rules tests/fixtures/rules --samples tests/fixtures/samples --out out/toy
```

`out/toy/report.json` and `out/toy/report.md` should match
[docs/informe-ejemplo.json](docs/informe-ejemplo.json) and
[docs/informe-ejemplo.md](docs/informe-ejemplo.md) byte for byte, except for
`inputs.versions.python` if your Python version differs. The toy report is a format demo, not a
result. Without `--out`, the report goes to standard output (JSON by default, Markdown with
`--format md`). Invalid input or a missing optional dependency exits with code 2. Reports are
identical byte for byte regardless of file system order, working directory, time zone, locale,
`PYTHONHASHSEED` or the form of the input paths (tested in `tests/test_reproducibilidad.py`).

## Example with real data

You provide the rules and the samples; neither is included here. `<rules-dir>` is the root of an
extracted SigmaHQ release (the folder that contains `rules/` and `rules-emerging-threats/`), and
`<samples-dir>` is a checkout of EVTX-ATTACK-SAMPLES:

```
uv run sigmabench run --engine pysigma-ast --reader evtx \
  --rules <rules-dir> --samples <samples-dir> \
  --inputs-meta meta.json --out <out-dir>
```

`--inputs-meta` is optional. `meta.json` accepts only these keys, copied into the report as
declared (not verified) values; an unknown key or a bad format exits with code 2:

```json
{
  "rules_release": "r2026-07-01",
  "rules_zip_sha256": "5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085",
  "rules_commit": "552f3fee420ef232a8e5790c4fae591847e32347",
  "dataset_commit": "4ceed2f4706daf601c212a8f91c113dd85349a2c"
}
```

With `rules_commit`, every rule cited in the report links to its file in the SigmaHQ repository
at that commit; without it, only the relative path is given. Per-technique metrics need a sidecar
labels file (`--labels <name>.labels.json`); see [labels/](labels/README.md).

## Comparing two reports

`compare` says what changed between two `report.json` files, for example after moving to another
SigmaHQ release:

```
uv run sigmabench compare before.json after.json --format md
uv run sigmabench compare before.json after.json --out <out-dir> --fail-on-lost
```

It lists the samples that become detected or stop being detected, per tactic and per technique; the
rules whose hits or `off_target` change; and the rules added, removed, or moved between evaluated and
excluded, with the reason. `--out` writes `compare.json` and `compare.md`; the output is
deterministic, like `run`.

- Only a change of rules makes two reports comparable. If the schema, sigmabench version, engine,
  reader, dependency versions, samples or labels differ, the output starts with a **NO COMPARABLES**
  warning (also on standard error) and draws no conclusion.
- A comparison with a provisional report is provisional, and a change in `off_target` is not a change
  in false positives.
- `--fail-on-lost` exits with code 3 if any sample stops being detected, for use in CI. Invalid
  input exits with code 2. Reports that are not comparable do not change the exit code
  by themselves, so exit code 0 with that warning does not mean "no regression".

With the two provisional reports in [docs/resultados/](docs/resultados/), 4 samples become detected
and 1 stops being detected, and the result is "not comparable" because 3 samples changed label
and the report schema is newer.

## Your own benign logs

`--benign <dir>` also runs the rules over logs that you declare benign, and lists which rules fire on
them:

```
uv run sigmabench run --engine pysigma-ast --reader evtx \
  --rules <rules-dir> --samples <samples-dir> --benign <benign-dir> --out <out-dir>
```

It reports counts of files and events per rule, never a false-positive rate: nobody checks that the
logs are benign, and they do not represent any other environment. No benign corpus is included.
Without the option, reports do not change. **Relative paths of your logs go into the report**; rename
them before publishing it if they contain user or host names.

## ATT&CK Navigator layer

```
uv run sigmabench navigator report.json --out <out-dir>
```

writes `navigator.json`, a layer (format 4.5) with the techniques that label at least one sample:
detected, not detected, no rule for it, or not measured. Technique labels come
from `--labels` or from technique IDs in the sample paths; a report without any, such as the published
one of 2026-12-22, exits with code 2. The layer is
marked as provisional when the report is. It has not been opened in Navigator yet.

## What it measures and what it does not

- Detection per technique and per tactic, on labelled attack samples only.
- `off_target` is a firing on a sample whose label does not match the rule. It is a rough noise
  or overlap signal, **not** a false positive: the samples are attacks, and one attack can
  exercise several techniques.
- There is no false-positive rate and no precision: there is no benign corpus
  (`inputs.benign_corpus` is `null` unless you pass `--benign`).
- A report is not official while its labels come from the path alone or from a `draft` sidecar.

A provisional, non-official real report (per tactic, without a sidecar) is kept in
[docs/resultados/](docs/resultados/); it is not a benchmark result.

## Known limits

- **The evaluator was cross-checked, but not by a fully independent one.** A second Sigma evaluator,
  written without pySigma, agrees with it on every pair compared: 1.28 million distinct evaluations
  over the real samples, although 81% of the conditions are never met by those events. Its first version was written without reading this one, but it was then aligned
  on six points, and parts of it were written with knowledge of the expected behaviour. Keywords,
  `neq`, `fieldref` with `cased`, date modifiers and the pipelines were not cross-checked. The second
  evaluator is not in this repository (decision 48 in [docs/decisiones.md](docs/decisiones.md)).
- **Large integers.** `lt`/`lte`/`gt`/`gte` lose precision above 2^53, because pySigma rounds the
  limit written in the rule.
- **DNS Server analytic log.** One rule relies on a channel name that pySigma probably gets wrong. It
  has not been checked on a Windows Server with the DNS role, so that rule may never fire.
- **Registry rules on Windows audit events (4657).** `OperationType` keeps its raw code, because
  translating it made several rules fire wrongly. The audit variant of `registry_event`,
  `registry_set` and `registry_add` rules needs its text, so it can never fire on EVTX files.
- **Partly damaged EVTX files.** If some events can be read but whole chunks are missing, the sample
  is evaluated without a warning. None of the 278 samples is affected.
- **Technique labels are a draft** proposed by an AI agent and not yet reviewed by the maintainer.

The full list is in [docs/metodologia.md](docs/metodologia.md) (Spanish).

## Attribution and licenses

- Code: MIT ([LICENSE](LICENSE)).
- Sigma rules: SigmaHQ, under the
  [Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License). They are
  not redistributed. Reports cite each rule's id, title, relative path, status, level, ATT&CK tags,
  `author` field (as
  required by the DRL, with any e-mail address removed) and, if `rules_commit` is declared, a
  link pinned to that commit, where the full original `author` field can be read. With
  `rules_commit`, `--rules` must be the release root or the run exits with code 2.
- Samples: EVTX-ATTACK-SAMPLES, GPL-3.0, commit `4ceed2f4706daf601c212a8f91c113dd85349a2c`. Not
  redistributed; reports contain only relative paths and counts, never event content.
- Dependencies: pySigma and its two pipelines are LGPL-2.1, `evtx` is MIT. They are installed from
  PyPI, not copied here ([docs/dependencias.md](docs/dependencias.md)).
- `labels/`: MIT, like the code (covered by [LICENSE](LICENSE)). The sidecar and its evidence
  notes are original work: technique IDs per relative path plus short paraphrases. They contain
  no events; at most, a field name or a minimal value.

## Security note

sigmabench parses untrusted input: EVTX files (through the `evtx` Rust parser) and Sigma YAML
rules (through pySigma and `yaml.safe_load`). Samples are only parsed, never executed. Even so,
run it on data you obtained from a source you trust, preferably in an isolated environment, and
treat malware sample collections as hostile. Report security problems privately (GitHub private
vulnerability reporting), not in a public issue.

Robustness against hostile input is audited in [docs/robustez.md](docs/robustez.md): the
tool's own regexes, wildcard matching and readers run in linear time, and deeply nested input is
reported as an error instead of crashing the run. Two risks remain by design:

- a rule's `re` value runs on Python's `re`, which has no timeout and cannot be interrupted, so
  a catastrophic pattern such as `(a+)+$` can hang a run on a long field (exponential time);
- `fieldref` compares every pair of elements when both fields are lists (quadratic time).

Evaluate only rule sets you trust, such as a pinned SigmaHQ release, and wrap runs on untrusted
rules or samples in an external timeout.

## Documentation (Spanish)

- [docs/metodologia.md](docs/metodologia.md): methodology, what is measured and how, each claim tied to its decision.
- [docs/diseno.md](docs/diseno.md): design, metrics, report schema and limits.
- [docs/decisiones.md](docs/decisiones.md): decisions and open questions.
- [docs/reproducir.md](docs/reproducir.md): step-by-step guide to reproduce the provisional real report from scratch.
- [docs/rendimiento.md](docs/rendimiento.md): synthetic performance benchmark (`benchmarks/bench.py`) and its results.
- [docs/dependencias.md](docs/dependencias.md): pinned dependencies, rules and data sources.
- [docs/mutaciones.md](docs/mutaciones.md), [docs/robustez.md](docs/robustez.md) and
  [docs/cobertura.md](docs/cobertura.md): mutation testing, robustness against hostile input and
  line coverage.
- [labels/README.md](labels/README.md): technique labels sidecar.
- [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
