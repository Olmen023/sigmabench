# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0] - unreleased

First version.

### Added

- `sigmabench run` and `sigmabench labels` CLI.
- Labels from the sample path (technique IDs and ATT&CK tactic folders) or from a sidecar file
  (`sigmabench-labels/1`, `draft`/`frozen`), with tactic equivalences after the Defense Evasion
  split.
- `pysigma-ast` engine: own evaluator over the pySigma condition AST, with two pipeline
  variants (Sysmon/native channels and Windows audit), per-variant failures, exclusions with a
  reason and a logsource prefilter.
- `evtx` reader with flattened events and skipped corrupt records.
- Toy engine and JSON reader for tests and demos.
- Deterministic JSON (schema 2.1) and Markdown reports: per-label and per-rule metrics,
  `off_target_rate`, breakdown by origin/status/level, input digests and declared metadata
  (`--inputs-meta`).
- DRL attribution: rule `author` and a link pinned to `rules_commit` for every cited rule.
- Local CI scripts (`scripts/check.sh`, `scripts/check.ps1`) and a GitHub Actions workflow.
