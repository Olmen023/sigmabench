# Diseño de sigma-bench

Estado: primer tramo. Está implementado el esqueleto (el código no importa aún ninguna dependencia
de runtime) y un evaluador de juguete. El motor Sigma real y el lector EVTX real son interfaces
todavía sin adaptador.

Motor futuro: un evaluador propio sobre el AST de condiciones de pySigma, con los pipelines
`pysigma-pipeline-sysmon` y `pysigma-pipeline-windows` (no se usa el backend SQLite). Lector
futuro: `evtx` 0.15.0, solo en rueda binaria. Ver `dependencias-propuestas.md`.

## Objetivo

Dado un directorio de reglas Sigma y un conjunto de ficheros de eventos etiquetados por técnica
y/o táctica ATT&CK, calcular métricas reproducibles y dejar un informe en JSON y Markdown:

- por técnica y por táctica: detectada o no;
- por regla: aciertos y disparos fuera de la etiqueta esperada (señal de ruido o
  solapamiento, no falsos positivos; límites en la sección de métricas).

## Flujo

```
muestras + etiquetas -> [lector] -> eventos (dicts) -> [motor] -> reglas disparadas
        (labeling)       (EventReader)                 (RuleEngine)       |
                                                                          v
                                             runner -> metrics -> report (JSON, Markdown)
```

## Módulos (`src/sigma_bench/`)

| Módulo | Responsabilidad | Dependencias externas |
|---|---|---|
| `labeling.py` | Descubre muestras y deduce etiquetas de la ruta; lee el fichero lateral; interpreta las etiquetas `attack.*` de las reglas; compara etiqueta de regla con etiqueta de muestra. | ninguna |
| `interfaces.py` | `RuleEngine` y `EventReader` (Protocol). | ninguna |
| `models.py` | `Sample`, `RuleInfo`, `Event`. | ninguna |
| `runner.py` | Aplica lector y motor a cada muestra; un fichero ilegible queda con `error` y no aborta. | ninguna |
| `metrics.py` | Calcula las métricas por etiqueta y por regla. | ninguna |
| `report.py` | Construye el informe (dict), lo serializa a JSON y a Markdown; huellas SHA-256. | ninguna |
| `cli.py` | `sigma-bench run` y `sigma-bench labels` (argparse). | ninguna |
| `toy.py` | Evaluador de juguete y lector JSON, solo para pruebas. No es Sigma. | ninguna |

Adaptadores futuros (aún no existen): el evaluador sobre el AST de pySigma (implementa `RuleEngine`) y
`evtx_reader.py` (implementa `EventReader`). Se registran en `ENGINES` y `READERS` de `cli.py`.

### Etiquetado (`labeling.py`)

La técnica se deduce de la ruta del fichero relativa al directorio del conjunto:

1. Cualquier segmento con un ID `T####` o `T####.###` aporta una técnica (sin distinguir
   mayúsculas; el ID no puede ir pegado a otras letras o dígitos).
2. Un directorio que se llame como una táctica de ATT&CK Enterprise (`Defense Evasion`,
   `defense-evasion`) aporta una táctica.
3. Opcionalmente, un fichero lateral (sidecar) **sustituye por completo** a las etiquetas por
   ruta; ver «Fichero lateral».

Hallazgo sobre EVTX-ATTACK-SAMPLES (medido listando nombres, sin abrir ficheros): se organiza por
táctica y los nombres de fichero casi nunca llevan un ID de técnica. Sobre sus 278 ficheros `.evtx`,
solo 3 llevan un ID en el nombre y 17 quedan sin etiqueta (carpeta `Other`,
`AutomatedTestingTools` y un fichero suelto), es decir, 261 tienen táctica por ruta. Con ese
conjunto, la ruta sola da métricas por TÁCTICA; las métricas por técnica requieren el sidecar,
etiquetado a mano (propuesto por un agente y firmado solo por el mantenedor; ver dudas en
`decisiones.md`).

### Fichero lateral (sidecar)

Se nombra `<algo>.labels.json` (`.gitattributes` lo marca `-text` para que los saltos de línea no
cambien su huella):

```json
{
  "format": "sigma-bench-labels/1",
  "dataset": {"name": "EVTX-ATTACK-SAMPLES", "commit": "4ceed2f4706daf601c212a8f91c113dd85349a2c"},
  "status": "draft",
  "labels": {"Execution/ejemplo.evtx": ["T1059.001", "execution"]}
}
```

- `format` y `status` (`draft` o `frozen`) desconocidos, un `commit` que no sean 40 caracteres
  hexadecimales o una etiqueta desconocida son error (`ValueError`; la CLI sale con código 2).
- Con sidecar, las etiquetas por ruta se ignoran: una muestra ausente queda sin etiquetar y una
  lista vacía es «sin etiquetar a propósito» (sin aviso).
- Una clave que no case con ninguna muestra descubierta es error y se listan las claves.
- Las muestras ausentes del sidecar avisan en stderr (`aviso: N muestras no figuran en el fichero
  de etiquetas`, más hasta 10 rutas) y se cuentan en `inputs.samples_missing_from_labels`.
- El informe registra la huella SHA-256 de los bytes del fichero, su `status` y el commit del
  conjunto. Un informe con `status` `draft` no es un resultado oficial.

Comparación regla-muestra (`rule_matches_sample`):

- Si la muestra tiene técnicas, se compara solo por técnica. Dos técnicas casan si son iguales o
  una es la padre de la otra (`T1059` casa con `T1059.001`; `T1059.001` no casa con `T1059.003`).
  Una regla sin etiquetas de técnica no es comparable en esa muestra.
- Si la muestra solo tiene tácticas, se compara por táctica.
- Si la muestra no tiene etiquetas, no puntúa.

### Interfaces

```python
class RuleEngine(Protocol):
    name: str

    def load_rules(self, rules_dir: Path) -> Sequence[RuleInfo]: ...
    def match(self, events: Iterable[Event]) -> Mapping[str, int]: ...  # rule_id -> eventos


class EventReader(Protocol):
    name: str
    extensions: tuple[str, ...]

    def read(self, path: Path) -> Iterator[Event]: ...
```

Contrato: `load_rules` es determinista y deja las etiquetas `attack.*` ya convertidas en
`RuleInfo`; `match` devuelve solo reglas con al menos un disparo; el lector aplana el evento al
formato de campos que el motor espera (para Sigma/Windows, los campos de `EventData` más
`EventID`, `Channel`, `Provider_Name`...). Esa aplanación es la parte delicada de la integración
real y se documentará cuando exista el adaptador.

## Métricas

Sea M el conjunto de muestras sin error.

**Por etiqueta** (técnica o táctica por separado): `samples` = todas las muestras con la etiqueta,
también las que dieron error; `samples_errored` = las erróneas (cuentan como no detectadas, así
que una etiqueta cuyas muestras fallan sigue en el denominador de cobertura); `samples_detected` =
las de M que disparan alguna regla que **declara esa etiqueta** (con padre/hijo para técnicas)
**y** es comparable con la muestra (`rule_matches_sample` es `True`; `None` no da crédito, y una
regla de otra técnica no puntúa por la táctica compartida); `detected` = `samples_detected > 0`;
`rules_available` = reglas cargadas que declaran la etiqueta (no depende de la muestra);
`detecting_rules` = qué reglas lo consiguieron. `rules_available = 0` separa «no hay regla» de
«hay regla y no dispara».

**Por regla**, sobre las muestras de M: `hits` = dispara y la etiqueta coincide; `off_target` =
dispara y la etiqueta no coincide; `off_target_opportunities` = muestras etiquetadas de M donde la
regla es comparable y la etiqueta NO coincide (los casos en que un disparo contaría como
off_target, dispare o no); `off_target_rate = off_target / off_target_opportunities`, `null` si el
denominador es 0. Es análoga en forma a una tasa de falsos positivos, pero **no lo es** (es una señal de ruido o
solapamiento): las muestras son ataques, no tráfico benigno. Los disparos en muestras sin etiqueta o no comparables
se cuentan aparte en `unscored`. El informe incluye además `status` y `level` de la regla si los
trae (`null` si no).

**Resumen**: técnicas y tácticas detectadas sobre las presentes en el conjunto, más recuentos de
muestras etiquetadas, sin etiquetar y con error.

### Límites (también van dentro de cada informe, clave `limitations`)

- `off_target` NO es una tasa de falsos positivos. Las muestras son ataques: una regla puede
  disparar con razón en una muestra etiquetada con otra técnica (ataques multitécnica, técnicas
  encadenadas, etiqueta incompleta). Es una señal de ruido o solapamiento.
- No hay corpus benigno (`inputs.benign_corpus` es siempre `null`), así que no hay falsos
  positivos reales ni precisión. Para eso haría falta un conjunto de logs benignos del mismo tipo.
- Un informe con `labels_status` `draft` no es un resultado oficial.
- `detected` solo dice que una regla con la etiqueta correcta dispara en alguna muestra con esa
  etiqueta. No prueba cobertura general de la técnica: una técnica tiene muchos procedimientos y
  el conjunto trae pocos ficheros por técnica.
- Una técnica no detectada puede deberse a falta de regla, a un fallo del adaptador (campos mal
  aplanados) o a una etiqueta de muestra incorrecta.
- Las etiquetas de muestra se toman como verdad; no se verifican.
- Los resultados dependen del motor y del lector (campos `engine` y `reader` del informe). El
  evaluador de juguete no dice nada sobre Sigma real.

## Formato del informe JSON (`schema_version` "2.0")

Salida determinista: claves ordenadas, sin marcas de tiempo, ni rutas absolutas (tampoco en los
textos de error) y siempre con saltos de línea LF (también en Windows), así que la misma entrada
da el mismo fichero byte a byte en Windows y en Linux. Los ficheros se
ordenan por su ruta relativa en texto POSIX, igual en Windows y en Linux.

```json
{
  "schema_version": "2.0",
  "tool": {"name": "sigma-bench", "version": "0.1.0"},
  "engine": "toy",
  "reader": "json",
  "inputs": {
    "rules_count": 4,
    "rules_digest_sha256": "<hex>",       // rutas relativas + contenido de las reglas
    "samples_count": 6,
    "samples_digest_sha256": "<hex>",     // solo las rutas relativas, no el contenido
    "labels_file_used": false,            // sin sidecar (con sidecar: true)
    "labels_digest_sha256": null,         // con sidecar: bytes del fichero
    "labels_status": null,                // con sidecar: "draft" | "frozen"
    "labels_dataset_commit": null,        // con sidecar: 40 hex
    "samples_missing_from_labels": null,  // con sidecar: nº de muestras ausentes
    "benign_corpus": null                 // siempre null: no se mide la tasa de FP
  },
  "summary": {
    "samples_labelled": 4, "samples_unlabelled": 2, "samples_errored": 1,
    "techniques_total": 3, "techniques_detected": 2, "technique_detection_rate": 0.6667,
    "tactics_total": 3, "tactics_detected": 3, "tactic_detection_rate": 1.0
  },
  "labels": [
    {"label": "T1218.011", "kind": "technique", "samples": 1, "samples_errored": 0,
     "samples_detected": 0, "detected": false, "rules_available": 0, "detecting_rules": []}
  ],
  "rules": [
    {"rule_id": "toy-whoami", "title": "whoami", "status": null, "level": null, "hits": 1,
     "off_target": 1, "unscored": 1, "fired_samples": 3, "off_target_opportunities": 3,
     "off_target_rate": 0.3333}
  ],
  "samples": [
    {"path": "Execution/T1059.001_powershell/events.json", "techniques": ["T1059.001"],
     "tactics": ["execution"], "events": 2, "fired_rules": {"toy-ps-enc": 1, "toy-whoami": 1},
     "error": null}
  ],
  "limitations": ["..."]
}
```

La versión 2.0 renombra `scorable_samples` a `off_target_opportunities` (con otro significado),
añade `samples_errored` por etiqueta, `status`/`level` por regla y las claves nuevas de `inputs`.

Reglas de compatibilidad: añadir claves no cambia la versión; quitar o cambiar el significado de
una clave sube la versión mayor. Las tasas son `null` cuando el denominador es 0.
`rules_digest_sha256` cubre los sufijos `.json`, `.yml` y `.yaml` del directorio de reglas.

El informe Markdown contiene el mismo contenido en tablas, más la sección de límites.

### Informe de ejemplo

`informe-ejemplo.md` e `informe-ejemplo.json` se generaron ejecutando la CLI **solo sobre
`tests/fixtures`** (reglas y muestras de juguete, sin sidecar) y no contienen rutas absolutas. Son
una demostración del formato, no un resultado: el motor es de juguete y el informe real esperará a
las etiquetas congeladas y al motor real.

## Reproducibilidad

Mismo conjunto + mismas reglas + mismas etiquetas + misma versión de motor y lector => mismo
informe. Cuando existan adaptadores reales, el informe deberá incluir la versión de pySigma y del lector (campo nuevo en
`engine`/`reader` o en `inputs`, sin romper el esquema).

## Fuera de alcance de este tramo

Evaluador sobre el AST de pySigma, lector EVTX real, propuesta y congelación del sidecar de
técnicas, corpus benigno, comparación entre ejecuciones, CI.
