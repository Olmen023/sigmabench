# sigmabench

[English](#english) | [Español](#espanol)

## English

An open benchmark harness for [Sigma](https://github.com/SigmaHQ/sigma) rules. Given a directory
of rules and a set of event logs labelled by MITRE ATT&CK technique and/or tactic (for example
EVTX-ATTACK-SAMPLES), it records which rules fire on which files and produces reproducible
metrics in JSON and Markdown:

- per technique and tactic: detected or not (and whether any rule for it was even loaded);
- per rule: hits, and firings outside the expected label (`off_target`).

`off_target` is a rough noise signal, **not** a false-positive rate: the samples are attacks, not
benign traffic. See the limits in [docs/diseno.md](docs/diseno.md).

**Status: second stage.** Implemented: label-from-path and sidecar labels, metrics, JSON/Markdown
reports, CLI, the `RuleEngine`/`EventReader` interfaces, a real rule engine over the pySigma AST
(`--engine pysigma-ast`, with the Sysmon and Windows audit pipelines) and an EVTX reader
(`--reader evtx`). Rules the engine cannot evaluate faithfully are excluded with a reason and
listed in the report. The defaults (`--engine toy --reader json`) are a toy evaluator over JSON
events that only tests the pipeline and says nothing about real Sigma rules. Dependencies and
their pinned versions are in [docs/dependencias-propuestas.md](docs/dependencias-propuestas.md).

Note: EVTX-ATTACK-SAMPLES is organised by tactic and rarely has technique IDs in file names, so
the path alone yields per-tactic metrics; per-technique metrics need a sidecar labels file
(`<name>.labels.json`, format in [docs/diseno.md](docs/diseno.md)), which replaces the path labels
entirely. The report is not an official result while the sidecar status is `draft`. There is no
benign corpus, so no false-positive rate. A toy example report (fixtures only, not a real result)
is in [docs/informe-ejemplo.md](docs/informe-ejemplo.md); a provisional, non-official report also
exists in [docs/resultados/](docs/resultados/).

```
uv run sigmabench labels --samples <samples-dir> [--labels <name>.labels.json]
uv run sigmabench run --rules <rules-dir> --samples <samples-dir> --out <out-dir>

# Real engine and EVTX reader, with declared (unverified) input metadata:
uv run sigmabench run --engine pysigma-ast --reader evtx \
  --rules <sigma-rules-dir> --samples <evtx-samples-dir> \
  --inputs-meta meta.json --out <out-dir>
```

`meta.json` only accepts these keys: `{"rules_release": "r2026-07-01", "rules_zip_sha256":
"<64 hex>", "dataset_commit": "<40 hex>"}`. They are copied to the report as declared values;
an unknown key or a bad format exits with code 2.

Tests: `uv run pytest`, `uv run mypy`, `uv run ruff check .`, `uv run ruff format --check .`.

License: MIT. The datasets (GPL-3.0) and the SigmaHQ rules (DRL 1.1) keep their own licenses and
are not redistributed here.

## Espanol

Banco de pruebas abierto para reglas [Sigma](https://github.com/SigmaHQ/sigma). Dado un
directorio de reglas y un conjunto de logs de eventos etiquetados por técnica y/o táctica de MITRE ATT&CK (por
ejemplo EVTX-ATTACK-SAMPLES), registra qué reglas disparan en qué ficheros y produce métricas
reproducibles en JSON y Markdown:

- por técnica y táctica: detectada o no (y si había alguna regla cargada para ella);
- por regla: aciertos y disparos fuera de la etiqueta esperada (`off_target`).

`off_target` es una señal aproximada de ruido, **no** una tasa de falsos positivos: las muestras
son ataques, no tráfico benigno. Los límites están en [docs/diseno.md](docs/diseno.md).

**Estado: segundo tramo.** Implementado: etiquetado por ruta y por fichero lateral, métricas,
informes JSON/Markdown, CLI, interfaces `RuleEngine`/`EventReader`, un motor real sobre el AST de
pySigma (`--engine pysigma-ast`, con los pipelines de Sysmon y de auditoría de Windows) y un lector
EVTX (`--reader evtx`). Las reglas que el motor no sabe evaluar con fidelidad se excluyen con
motivo y se listan en el informe. Los valores por defecto (`--engine toy --reader json`) son un
evaluador de juguete sobre eventos JSON que solo prueba la tubería y no dice nada sobre reglas
Sigma reales. Las dependencias y sus versiones fijadas están en
[docs/dependencias-propuestas.md](docs/dependencias-propuestas.md).

Nota: EVTX-ATTACK-SAMPLES se organiza por táctica y casi no lleva IDs de técnica en los nombres,
así que la ruta sola da métricas por táctica; para las de técnica hace falta un fichero lateral
(`<algo>.labels.json`, formato en [docs/diseno.md](docs/diseno.md)) que sustituye por completo a las
etiquetas por ruta. Mientras su estado sea `draft` el informe no es un resultado oficial. No hay
corpus benigno, así que no hay tasa de falsos positivos. Un informe de ejemplo de juguete (solo
fixtures, no es un resultado real) está en [docs/informe-ejemplo.md](docs/informe-ejemplo.md); en
[docs/resultados/](docs/resultados/) hay además un informe provisional, no oficial.

```
uv run sigmabench labels --samples <dir-muestras> [--labels <algo>.labels.json]
uv run sigmabench run --rules <dir-reglas> --samples <dir-muestras> --out <dir-salida>

# Motor real y lector EVTX, con metadatos de entrada declarados (no verificados):
uv run sigmabench run --engine pysigma-ast --reader evtx \
  --rules <dir-reglas-sigma> --samples <dir-muestras-evtx> \
  --inputs-meta meta.json --out <dir-salida>
```

`meta.json` solo admite estas claves: `{"rules_release": "r2026-07-01", "rules_zip_sha256":
"<64 hex>", "dataset_commit": "<40 hex>"}`. Pasan al informe como valores declarados; una clave
desconocida o un formato inválido terminan con código 2.

Pruebas: `uv run pytest`, `uv run mypy`, `uv run ruff check .`, `uv run ruff format --check .`.

Licencia: MIT. Los conjuntos de datos (GPL-3.0) y las reglas de SigmaHQ (DRL 1.1) conservan su
licencia y no se redistribuyen aquí.
