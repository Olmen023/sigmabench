# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.2.0] - unreleased

### Added

- `sigmabench compare`: what changes between two reports (samples detected or lost per label, rules
  added, removed, excluded or with other counts), as JSON (`sigmabench-compare/1`) and Markdown. It
  draws no conclusion when anything other than the rules changed. `--fail-on-lost` exits with code 3
  if a sample stops being detected.
- `run --benign <dir>`: counts which rules fire on logs that the user declares benign. Reports made with
  it use schema 2.3; without it, reports do not change.
- `sigmabench navigator`: per-technique detection as an ATT&CK Navigator layer (format 4.5).

### Changed

- The version now goes up with every change of behaviour, so that `compare` can notice it.
- CI actions updated to Node 24 (`actions/checkout` v6.1.0, `astral-sh/setup-uv` v8.3.2), still pinned
  by commit.

### Fixed

- On Windows, NTFS junctions inside `--rules`, `--samples` or `--benign` were followed: files were
  counted more than once and two junctions to a parent folder could make the scan endless. They are
  now skipped, like symbolic links to folders.
- Skipped links and subfolders that cannot be read are now reported on stderr.

## [0.1.0] - unreleased

First version.

### Added

- `sigmabench run` and `sigmabench labels` CLI.
- Labels from the sample path (ATT&CK tactic folders and technique IDs; an ID in the file name is
  used only when no folder gives a tactic) or from a sidecar file (`sigmabench-labels/1`,
  `draft`/`frozen`), with tactic equivalences after the Defense Evasion split.
- `pysigma-ast` engine: own evaluator over the pySigma condition AST, with two pipeline
  variants (Sysmon/native channels and Windows audit), per-variant failures, exclusions with a
  reason and a logsource prefilter.
- `evtx` reader with flattened events and skipped corrupt records.
- Toy engine and JSON reader for tests and demos.
- Deterministic JSON (schema 2.2) and Markdown reports: per-label and per-rule metrics,
  `off_target_rate`, breakdown by origin/status/level, input digests and declared metadata
  (`--inputs-meta`).
- DRL attribution: rule `author` and a link pinned to `rules_commit` for every cited rule.
- Local CI scripts (`scripts/check.sh`, `scripts/check.ps1`) and a GitHub Actions workflow.
- Markdown "Comparación por variante" section: rules firing only with pipeline variant A, only
  with B, or with both (derived from `rules[].variants`; schema unchanged).
- Methodology document (`docs/metodologia.md`) tying each claim to its design decision.
- Reproducibility tests: reports are byte-identical regardless of file system order, working
  directory, time zone, locale, `PYTHONHASHSEED` and input path form.
- Line and branch coverage of `src/` measured with the standard library (`sys.settrace` and
  `sys.monitoring`, `docs/cobertura.md`), with tests or justifications for what is not covered.
- Manual mutation testing records of the evaluator, metrics, labels, EVTX reader, runner, CLI,
  report and toy engine (`docs/mutaciones.md`); surviving mutants are killed by new tests or
  justified.
- Property-based tests with the standard library (`tests/test_propiedades.py`, fixed seeds).
- Synthetic performance benchmark (`benchmarks/bench.py`, results in `docs/rendimiento.md`) and a
  step-by-step guide to reproduce the published report (`docs/reproducir.md`).
- Rule `author` fields in reports drop e-mail addresses when loaded; `author_email_omitted` flags it.

### Security

- Robustness against hostile input (`docs/robustez.md`): linear-time e-mail removal and wildcard
  matching (previously quadratic and polynomial), and deeply nested JSON reported as invalid
  input instead of crashing the run.
- Removing an e-mail address from `author` can no longer join two fragments into a new address;
  if one would survive, the author is dropped.

### Fixed

- The JSON Lines reader splits records on `\n` only, so U+2028, U+2029 and U+0085 inside JSON
  strings no longer break an event.
- Case-insensitive string comparisons fold character by character (`fold_text`): no more
  context-dependent final sigma or length-changing `İ` from `str.lower`, and wildcards in the
  middle of a value no longer use `re.IGNORECASE` (which matched e.g. `ı` with `I`).
- Rule regexes that RE2 accepts but Python's `re` cannot compile (`OverflowError`,
  `RecursionError`) are excluded as `regex_invalido` instead of `error_pipeline`.
- A rule with an invalid `status` is excluded as `error_parseo` instead of aborting the load of
  the whole rules directory (found by fuzzing, `docs/robustez.md`).
- A corrupt EVTX that yields no records (missing, truncated or zeroed chunks, or a header
  declaring more chunks than the file holds) is reported as a sample error instead of a clean sample with 0 events. A valid empty
  EVTX is still not an error.
- Each entry of `rules[]` lists the rule's `techniques` and `tactics`, so label, per-rule and summary
  metrics can be recomputed from the JSON alone (`rules[].variants` cannot).
- The attribution text now says that e-mail addresses are removed from `author`, and the Markdown
  sample digest is labelled as covering paths only.
- Boolean event values compare as `true`/`false`, as Windows writes them, in `cased` and `re`
  matches.
- Windows rules that could never match, or fired too often, because of the bench itself: Windows
  Defender field names with spaces get an alias (`New Value` -> `NewValue`); channel names that
  pySigma's logsource mapping gets wrong are corrected (DNS client, Security Mitigations, VHDMP,
  Hyper-V Worker, Kernel EventTracing); rule conditions on `Channel` see the cleared log in System
  event 104; and `System/Keywords` is exposed.
- The `evtx` reader adds the English Windows text next to raw `%%nnnn` codes (`[raw, translated]`) in
  the Security `AccessList` and the Defender 1116/1119 `Source Name`, and strips trailing spaces
  from the Security `LogonProcessName`: rules asking for the text no longer count as misses.
- Reports are written through temporary files, so a failed write no longer leaves a truncated
  report.
- Malformed labels files, `--inputs-meta` files and toy rules exit with code 2 and name the file
  instead of a traceback; `--inputs-meta` rejects duplicate keys.
- Markdown percentages are computed from the counts (no double rounding: 14/17 is 82.4 %).
- Rule text and sample errors cannot inject HTML, images or links with custom text into the
  Markdown report, and IDs or paths cannot break its tables and lists.
- Path labelling no longer reads a technique ID glued to letters or digits, nor the parent
  technique when a longer suffix follows (`T1059.0011`).
- `rules[].variants` keeps its documented shape when every sample fails.
