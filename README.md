# sigma-bench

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

**Status: first stage (skeleton).** Implemented: label-from-path,
metrics, JSON/Markdown reports, CLI, and the `RuleEngine`/`EventReader` interfaces. The real
pySigma adapter and EVTX reader are not written yet; a toy evaluator over JSON events exists only
to test the pipeline and says nothing about real Sigma rules. The project declares dependencies,
pinned in `uv.lock`, that the code does not import yet; see
[docs/dependencias-propuestas.md](docs/dependencias-propuestas.md).

Note: EVTX-ATTACK-SAMPLES is organised by tactic and rarely has technique IDs in file names, so
the path alone yields per-tactic metrics; per-technique metrics need a sidecar labels file
(`<name>.labels.json`, format in [docs/diseno.md](docs/diseno.md)), which replaces the path labels
entirely. The report is not an official result while the sidecar status is `draft`. There is no
benign corpus, so no false-positive rate. A toy example report (fixtures only, not a real result)
is in [docs/informe-ejemplo.md](docs/informe-ejemplo.md).

```
uv run sigma-bench labels --samples <samples-dir> [--labels <name>.labels.json]
uv run sigma-bench run --rules <rules-dir> --samples <samples-dir> --out <out-dir>
```

Tests: `uv run pytest`, `uv run mypy --strict src tests`, `uv run ruff check`.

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

**Estado: primer tramo (esqueleto).** Implementado: etiquetado por ruta,
métricas, informes JSON/Markdown, CLI e interfaces `RuleEngine`/`EventReader`. Todavía no están el
adaptador real de pySigma ni el lector EVTX; hay un evaluador de juguete sobre eventos JSON solo
para probar la tubería, que no dice nada sobre reglas Sigma reales. El proyecto declara dependencias,
fijadas en `uv.lock`, que el código aún no importa; ver
[docs/dependencias-propuestas.md](docs/dependencias-propuestas.md).

Nota: EVTX-ATTACK-SAMPLES se organiza por táctica y casi no lleva IDs de técnica en los nombres,
así que la ruta sola da métricas por táctica; para las de técnica hace falta un fichero lateral
(`<algo>.labels.json`, formato en [docs/diseno.md](docs/diseno.md)) que sustituye por completo a las
etiquetas por ruta. Mientras su estado sea `draft` el informe no es un resultado oficial. No hay
corpus benigno, así que no hay tasa de falsos positivos. Un informe de ejemplo de juguete (solo
fixtures, no es un resultado real) está en [docs/informe-ejemplo.md](docs/informe-ejemplo.md).

```
uv run sigma-bench labels --samples <dir-muestras> [--labels <algo>.labels.json]
uv run sigma-bench run --rules <dir-reglas> --samples <dir-muestras> --out <dir-salida>
```

Pruebas: `uv run pytest`, `uv run mypy --strict src tests`, `uv run ruff check`.

Licencia: MIT. Los conjuntos de datos (GPL-3.0) y las reglas de SigmaHQ (DRL 1.1) conservan su
licencia y no se redistribuyen aquí.
