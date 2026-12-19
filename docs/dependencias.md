# Dependencias y descargas

Estado a 2026-12-19: dependencias resueltas y fijadas en `uv.lock` (con hashes de cada
distribución) e instaladas con `uv sync`. Las usa el código: `pysigma` y los dos pipelines, el
motor `pysigma-ast` (`src/sigmabench/pysigma_engine.py` y `sigma_eval.py`); `evtx`, el lector
`evtx` (`src/sigmabench/evtx_reader.py`). Se eligen con `--engine pysigma-ast --reader evtx`; la
CLI importa esos módulos solo al crear ese motor o ese lector (importación diferida en
`src/sigmabench/cli.py`), así que los valores por defecto (`toy`/`json`) no importan ninguna y
funcionan aunque no estén instaladas (lo comprueba `tests/test_integracion.py`).

Política de resolución (`[tool.uv]` en `pyproject.toml`):

- `exclude-newer = "2026-12-05T00:00:00Z"`: solo se aceptan distribuciones publicadas antes de esa
  fecha (cuarentena frente a la cadena de suministro). No hay excepciones por paquete.
- `no-build-package = ["evtx"]`: `evtx` solo se instala desde rueda binaria; nunca se compila.

## Runtime

| # | Paquete / recurso | Versión fijada | Licencia | Para qué |
|---|---|---|---|---|
| 1 | `pysigma` (PyPI) | 2.3.0 (`>=2.3,<3`) | LGPL-2.1-only | Parsear reglas Sigma: AST de condiciones y etiquetas `attack.*`. Base del evaluador propio (`RuleEngine`). |
| 2 | `pysigma-pipeline-sysmon` (PyPI) | 3.0.0 | LGPL-2.1-only | Pipeline que adapta los campos de las reglas a Sysmon. |
| 3 | `pysigma-pipeline-windows` (PyPI) | 3.0.0 | LGPL-2.1-only | Pipeline para reglas de logs de Windows. |
| 4 | `evtx` (PyPI; enlace Python del analizador en Rust) | 0.15.0 (`==0.15.0`), solo rueda | MIT (clasificador) | Leer `.evtx` y volcar cada registro a dict. |

Por qué 2.3.0 y 0.15.0: `pysigma` 2.4.0/2.5.0 y `evtx` 0.16.0–0.18.0 se publicaron después del
corte de `exclude-newer`. Subir de versión es un cambio aparte cuando el corte avance, revisando el
changelog y repitiendo las pruebas del lector y del motor.

Notas:

- `pysigma` y los pipelines son LGPL. Se usan como dependencia instalada, sin copiar su código en el
  repositorio, lo que es compatible con publicar `sigmabench` bajo MIT; no se vendorizan.
- No se usa `pysigma-backend-sqlite`.
- Las dependencias transitivas exactas (30 dependencias, 31 entradas en `uv.lock` contando el propio `sigmabench`, entre ellas `pyyaml`, `pyparsing`,
  `requests`, `jinja2`, `jq`, `google-re2`) están en `uv.lock`.

## Desarrollo (grupo `dev`)

| Paquete | Versión fijada | Licencia |
|---|---|---|
| `pytest` | 9.2.0 | MIT |
| `mypy` | 2.4.1 | MIT |
| `ruff` | 0.17.6 | MIT |
| `hatchling` | `>=1.27` (`license` SPDX y `license-files`, PEP 639); probado con 1.33.0 | MIT |

## Reglas

| Recurso | Licencia | Uso |
|---|---|---|
| SigmaHQ `sigma_all_rules.zip`, release `r2026-07-01` (publicada 2026-07-09), 3 172 748 bytes, SHA-256 `5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085` (coincide con el digest publicado en la release) | Detection Rule License (DRL) 1.1 | Corpus de reglas a evaluar. Se guarda fuera del repositorio y no se redistribuye; `core`/`core+` se reconstruyen filtrando por `status`/`level`. |

Qué trae y qué no trae `sigma_all_rules.zip` (corrección de la decisión 8, comprobada sobre el zip
extraído): «all rules» no es todo el repositorio de SigmaHQ.

- Trae: `rules/` y `rules-emerging-threats/`, solo con `level` medium o superior y `status`
  stable, test o experimental.
- No trae: reglas `low` ni `informational`, `rules-threat-hunting`, `rules-placeholder` ni
  `deprecated`.
- Es, por tanto, el superconjunto de los paquetes `core*` de la release, no de todas las reglas
  del repositorio. Las cifras del informe valen para ese subconjunto.

## Datos de evaluación

| Recurso | Licencia | Uso |
|---|---|---|
| EVTX-ATTACK-SAMPLES, commit `4ceed2f4706daf601c212a8f91c113dd85349a2c` | GPL-3.0 | Entrada por argumento. No se copia ni se redistribuye. Los informes no incluyen contenido de los eventos, solo rutas relativas y recuentos. |

## Qué NO se descarga

- Ninguna muestra ni binario adicional. Los `.evtx` nunca se ejecutan, solo se parsean.
- Nada de servicios externos: ni hashes ni datos van a ningún servicio.
