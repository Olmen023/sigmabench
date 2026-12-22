# Contributing

Thanks for your interest. sigmabench is small and pre-release; keep changes focused.

- **Setup:** `uv sync --frozen` (Python 3.13). Do not change `uv.lock` or the `exclude-newer`
  cut-off in the same change as code; dependency bumps go in their own change
  ([docs/dependencias.md](docs/dependencias.md)).
- **Checks:** run `bash scripts/check.sh` (or `pwsh scripts/check.ps1` on Windows). It runs
  pytest, mypy (strict), `ruff check` and `ruff format --check`; CI runs the same script.
- **Tests:** every behaviour change needs a test. Test rules and events are written by hand: do
  not copy SigmaHQ rules or EVTX-ATTACK-SAMPLES content into the repository.
- **Reports:** output must stay deterministic (no timestamps, no absolute paths, LF line
  endings). A change that removes or redefines a report key bumps the major schema version;
  adding keys bumps the minor one ([docs/diseno.md](docs/diseno.md)).
- A change of behaviour bumps the version in `__init__.py`, `pyproject.toml` and `uv.lock`, with a
  CHANGELOG entry (decision 60).
- **Labels:** the technique sidecar in `labels/` is only frozen by the maintainer. Never label
  a sample based on which Sigma rules fire on it (that would be circular).
- **Data and privacy:** no event content, personal names (other than rule authors' names and
  aliases cited for DRL attribution), e-mail addresses (never, not even rule authors'),
  usernames, hostnames, local paths or secrets in code, docs or reports.
- **Decisions:** design decisions are recorded in [docs/decisiones.md](docs/decisiones.md)
  (Spanish).

By contributing you agree that your contribution is licensed under the MIT license.
