# Reproducir el informe provisional

Guía paso a paso para regenerar desde cero el informe
[`docs/resultados/2026-12-19-tacticas-provisional.json`](resultados/2026-12-19-tacticas-provisional.json)
(y su `.md`) y compararlo con el publicado. Es un informe provisional por táctica, sin fichero de
etiquetas: no es un resultado oficial (ver [metodologia.md](metodologia.md)).

Los marcadores `<rules-dir>`, `<samples-dir>` y `<out>` son rutas tuyas; la guía no depende de
ninguna ruta concreta. Tiempo orientativo de la ejecución: unos 2 minutos en el equipo de
referencia, sin contar las descargas.

## 1. Requisitos

- Python 3.13 (el informe publicado se generó con 3.13.5).
- [uv](https://docs.astral.sh/uv/) 0.11.6.
- Git.
- Desde la raíz del repositorio de sigmabench: `uv sync --frozen --python 3.13.5`. `--frozen`
  instala las versiones de `uv.lock` sin volver a resolverlas, y `--python` fija el intérprete
  (con `requires-python >=3.13` uv podría elegir otro 3.13.x o un 3.14).

## 2. Reglas: SigmaHQ, release r2026-07-01

Descarga `sigma_all_rules.zip` de la release `r2026-07-01` de
[SigmaHQ](https://github.com/SigmaHQ/sigma/releases/tag/r2026-07-01) (licencia DRL 1.1; no se
redistribuye en este repositorio). Antes de extraerlo, comprueba su SHA-256:

```
5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085
```

Windows (PowerShell):

```
Get-FileHash -Algorithm SHA256 sigma_all_rules.zip
```

Linux:

```
sha256sum sigma_all_rules.zip
```

Si la suma no coincide, no sigas: no es el mismo zip. Extráelo en un directorio nuevo y vacío
(`<rules-dir>`). Su raíz contiene `rules/`, `rules-emerging-threats/` y `version.txt`; ese
directorio es el que se pasa a `--rules` (con `rules_commit` declarado, sigmabench exige que sea la
raíz de la release y sale con código 2 si no lo es). `version.txt` registra el commit de la release:

```
552f3fee420ef232a8e5790c4fae591847e32347
```

Su campo `Label` es la salida de `git describe` de ese commit, no el nombre de la release.

## 3. Conjunto: EVTX-ATTACK-SAMPLES

Licencia GPL-3.0. El informe solo cita rutas relativas y recuentos; no incluye contenido de eventos.

```
git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES <samples-dir>
git -C <samples-dir> checkout 4ceed2f4706daf601c212a8f91c113dd85349a2c
```

**Aviso:** son registros de ataques reales, y el repositorio puede traer ficheros ejecutables o
scripts. sigmabench solo parsea los `.evtx`, nunca los ejecuta; tú tampoco ejecutes nada de esa
carpeta. Descárgalo y analízalo preferiblemente en un entorno aislado.

## 4. Ejecución

Crea `meta.json` con las cuatro claves admitidas (valores declarados, no verificados por la
herramienta):

```json
{
  "rules_release": "r2026-07-01",
  "rules_zip_sha256": "5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085",
  "rules_commit": "552f3fee420ef232a8e5790c4fae591847e32347",
  "dataset_commit": "4ceed2f4706daf601c212a8f91c113dd85349a2c"
}
```

Y ejecuta, desde la raíz de sigmabench:

```
uv run --frozen sigmabench run --engine pysigma-ast --reader evtx --rules <rules-dir> --samples <samples-dir> --inputs-meta meta.json --out <out>
```

No pases `--labels`: el informe publicado se hizo sin fichero de etiquetas (por eso solo trae
métricas por táctica). Escribe `<out>/report.json` y `<out>/report.md`; el progreso va a stderr.

## 5. Comprobación

Compara el JSON con el publicado byte a byte.

**Aviso temporal:** el publicado es de esquema 2.1 y la versión actual escribe el 2.2, así que ahora
no coinciden. Difieren solo en `schema_version`, en `rules[].techniques` y `rules[].tactics`, y en
la frase de atribución de `limitations`. Volverán a coincidir cuando se regenere el publicado.

Linux:

```
cmp <out>/report.json docs/resultados/2026-12-19-tacticas-provisional.json
```

Windows (cmd):

```
fc /b <out>\report.json docs\resultados\2026-12-19-tacticas-provisional.json
```

(en PowerShell, `fc` es un alias de `Format-Custom`: usa `cmd /c fc /b ...` o `Get-FileHash` en
ambos ficheros.) Sin diferencias, la reproducción es exacta. Qué puede diferir y por qué:

- **Markdown.** El `.md` publicado es anterior a la sección «Comparación por variante» (decisión
  36). El `report.md` regenerado la añade, así que **no** coincide byte a byte con el publicado; esa
  sección se deriva de datos que ya estaban en el JSON. Comprueba el JSON, no el Markdown.
- **Dependencias.** `inputs.versions` del JSON recoge las versiones de Python, pySigma, los
  pipelines y `evtx`. Con `uv sync --frozen` salen las de `uv.lock`; si cambiaran, el informe
  puede cambiar (y esas versiones, que van en el propio informe, lo delatarían). Python
  (`inputs.versions.python`) es la del intérprete que uses; el informe publicado lleva 3.13.5
  (evtx 0.15.0, pysigma 2.3.0 y los dos pipelines 3.0.0). Un Python distinto sería una diferencia
  esperable, y limitada a ese campo.
- **Sistema operativo.** El informe no debería depender de él: hay pruebas de que sale idéntico
  con otro orden de ficheros, directorio de trabajo, zona horaria, configuración regional,
  `PYTHONHASHSEED` y forma de la ruta (decisión 40, `tests/test_reproducibilidad.py`). Esas pruebas
  usan entradas pequeñas de juguete, no los datos reales: la coincidencia byte a byte con el
  informe real en otro sistema operativo no se ha comprobado en este repositorio.

Si el JSON difiere, mira primero `inputs.rules_digest_sha256` y `inputs.samples_digest_sha256`: si
no coinciden, las entradas no son las mismas (reglas o conjunto distintos) y el resto no es
comparable. Que coincidan no basta para las muestras: `samples_digest_sha256` cubre solo sus rutas
relativas, **no su contenido** (el de las reglas sí cubre el contenido), así que comprueba aparte
que el conjunto está en el commit indicado y sin ficheros modificados.
