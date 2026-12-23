# Diseño de sigmabench

Estado: octavo tramo. Además del esqueleto y del evaluador de juguete, están integrados el motor
real `pysigma-ast` (evaluador propio sobre el AST de condiciones de pySigma, con los pipelines
`pysigma-pipeline-sysmon` y `pysigma-pipeline-windows`; no se usa el backend SQLite) y el lector
real `evtx` (`evtx` 0.15.0, solo en rueda binaria). Los valores por defecto de la CLI siguen
siendo `toy`/`json`. El tercer tramo añade la atribución DRL por regla (decisión 31); el cuarto,
la mutación del evaluador (`mutaciones.md`), la «Comparación por variante» del Markdown y la
metodología (decisión 36); el quinto y el sexto, dos rondas más de mutación (decisiones 37 y 38); el
séptimo, la robustez frente a entradas hostiles ([robustez.md](robustez.md), decisión 39); y el
octavo, las pruebas de reproducibilidad y la cobertura de líneas ([cobertura.md](cobertura.md),
decisión 40). Ver `dependencias.md`, las decisiones 16–40 y [metodologia.md](metodologia.md), que
resume qué mide el banco y cita la decisión de cada afirmación.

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

## Módulos (`src/sigmabench/`)

| Módulo | Responsabilidad | Dependencias externas |
|---|---|---|
| `labeling.py` | Descubre muestras y deduce etiquetas de la ruta; lee el fichero lateral; interpreta las etiquetas `attack.*` de las reglas; compara etiqueta de regla con etiqueta de muestra. | ninguna |
| `interfaces.py` | `RuleEngine` y `EventReader` (Protocol), más los opcionales `CountsSkipped`, `ReportsExclusions`, `ReportsVariantHits` y `ReportsVariantFailures`. | ninguna |
| `models.py` | `Sample`, `RuleInfo`, `ExcludedRule`, `VariantFailure`, `Event`. | ninguna |
| `runner.py` | Aplica lector y motor a cada muestra; un fichero ilegible queda con `error` y no aborta. Recoge registros saltados y disparos por variante; avisa del progreso. | ninguna |
| `metrics.py` | Calcula las métricas por etiqueta y por regla, el desglose por origen/status/level y los registros saltados. | ninguna |
| `files.py` | Recorre los directorios de entrada sin entrar en enlaces ni uniones NTFS, y dice qué queda fuera. | ninguna |
| `report.py` | Construye el informe (dict), lo serializa a JSON y a Markdown; huellas SHA-256; atribución. | ninguna |
| `compare_input.py` | Lee y valida un `report.json` ajeno para `compare` (decisión 55). | ninguna |
| `compare.py` | Compara dos informes ya validados: detecciones, reglas, avisos y conclusión. | ninguna |
| `compare_report.py` | Markdown de la comparación. | ninguna |
| `navigator.py` | Capa de ATT&CK Navigator a partir de un `report.json` (decisión 59). | ninguna |
| `cli.py` | `sigmabench run`, `labels`, `compare` y `navigator` (argparse); `--inputs-meta`; versiones. | ninguna directa (importa los adaptadores) |
| `toy.py` | Evaluador de juguete y lector JSON, solo para pruebas. No es Sigma. | ninguna |
| `sigma_eval.py` | Compila condiciones del AST de pySigma a predicados (decisión 19). | `pysigma` |
| `pysigma_engine.py` | Motor `pysigma-ast`: carga, exclusiones con motivo, variantes A/B, fallos por variante y prefiltro (decisiones 18, 20, 24, 28 y 29). | `pysigma`, pipelines |
| `evtx_reader.py` | Lector `evtx`: aplanado (decisión 16) y registros corruptos (decisión 17). | `evtx` |

Los adaptadores reales se registran en `ENGINES` (`toy`, `pysigma-ast`) y `READERS` (`json`,
`evtx`) de `cli.py`; el resto del banco no los importa.

### CLI

```
sigmabench run --rules <reglas> --samples <conjunto> [--labels <algo>.labels.json] \
    [--engine toy|pysigma-ast] [--reader json|evtx] [--inputs-meta <meta.json>] \
    [--benign <registros>] \
    [--out <dir>] [--format json|md|both]
sigmabench labels --samples <conjunto> [--labels <algo>.labels.json] [--reader json|evtx]
sigmabench compare <antes.json> <despues.json> [--out <dir>] [--format json|md|both] [--fail-on-lost]
sigmabench navigator <informe.json> [--out <dir>] [--attack-version <N>]
```

- Por defecto, `--engine toy`, `--reader json` y `--format both`. Con `--out` se escriben
  `report.json` y/o `report.md` en ese directorio según `--format`, y stdout solo lleva el aviso
  `informe escrito en <dir>`. Sin `--out` el informe va a stdout: el Markdown con `--format md` y
  el JSON en otro caso (también con `both`).
- `labels` lista cada muestra con sus etiquetas deducidas (`ruta<TAB>etiquetas`).
- `compare` se describe en «Comparación de dos informes».
- Códigos de salida: 0 si termina; 3 si `compare --fail-on-lost` encuentra muestras que dejan de
  detectarse; 2 si falta una dependencia opcional (`falta sigma`/`falta
  evtx`), si una entrada no es válida (directorio inexistente, sidecar, `--inputs-meta`, regla de
  juguete, un informe de `compare` o `--rules` que no es la raíz de la release con `rules_commit`: `OSError`, `ValueError`
  o `KeyError`, con un mensaje sin rutas absolutas) o si los argumentos no son válidos
  (argparse). Una muestra ilegible no cambia el código: queda con `error` en el informe.

- `--inputs-meta` (decisiones 23 y 31): objeto JSON con lista blanca `rules_release` (nombre
  corto, `[A-Za-z0-9._-]`), `rules_zip_sha256` (64 hex), `rules_commit` (40 hex: commit de
  SigmaHQ al que apunta la release) y `dataset_commit` (40 hex). Clave desconocida, valor que no
  sea texto o formato inválido -> salida 2. Si hay sidecar y su commit difiere del declarado ->
  salida 2. Son valores **declarados, no verificados** (van en `inputs.declared_meta`); lo
  verificado sigue siendo `rules_digest_sha256`.
- Progreso por stderr (`cargando reglas...`, `reglas evaluadas: N; excluidas: M` y
  `[i/n] ruta` por muestra); stdout queda para el informe o el aviso final.

### Etiquetado (`labeling.py`)

Las etiquetas se deducen de la ruta del fichero relativa al directorio del conjunto:

1. Un directorio que se llame como una táctica de ATT&CK Enterprise (`Defense Evasion`,
   `defense-evasion`) aporta una táctica.
2. Un directorio con un ID `T####` o `T####.###` aporta una técnica (sin distinguir mayúsculas;
   el ID no puede ir pegado a otras letras o dígitos, tampoco tras el sufijo). Un ID en el nombre
   del fichero solo cuenta si ningún directorio da una táctica.
3. Opcionalmente, un fichero lateral (sidecar) **sustituye por completo** a las etiquetas por
   ruta; ver «Fichero lateral».

Hallazgo sobre EVTX-ATTACK-SAMPLES (medido listando nombres, sin abrir ficheros): se organiza por
táctica y los nombres de fichero casi nunca llevan un ID de técnica. Sobre sus 278 ficheros `.evtx`,
solo 3 llevan un ID en el nombre (los tres bajo una carpeta de táctica, así que no se usa) y 17
quedan sin etiqueta (carpeta `Other`, `AutomatedTestingTools` y un fichero suelto), es decir, 261
tienen táctica por ruta. Con ese conjunto, la ruta sola da métricas por TÁCTICA; las métricas por técnica requieren el sidecar,
etiquetado a mano (propuesto por un agente y firmado solo por el mantenedor; ver dudas en
`decisiones.md`).

### Fichero lateral (sidecar)

Se nombra `<algo>.labels.json` (`.gitattributes` lo marca `-text` para que los saltos de línea no
cambien su huella):

```json
{
  "format": "sigmabench-labels/1",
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
- Si la muestra solo tiene tácticas, se compara por táctica: dos tácticas casan si son iguales o
  equivalentes según la tabla de abajo (`tactics_match`). Una regla sin etiquetas de táctica no es
  comparable en esa muestra.
- Si la muestra no tiene etiquetas, no puntúa.

Equivalencia de tácticas (decisión 26). ATT&CK dividió Defense Evasion y las reglas de SigmaHQ
r2026-07-01 ya usan `attack.stealth` y `attack.defense-impairment`; ambas están en `TACTICS`. La
tabla `TACTIC_EQUIVALENCES` de `labeling.py` es el único sitio donde se declara la equivalencia,
simétrica y no transitiva: `defense-evasion` <-> {`stealth`, `defense-impairment`}. Así, una
muestra de la carpeta «Defense Evasion» casa con reglas de cualquiera de las dos; una regla
antigua `defense-evasion` casa con muestras de las tres; `stealth` y `defense-impairment` NO
casan entre sí. Toda comparación de tácticas (`rule_matches_sample`, crédito por etiqueta y
`rules_available`) pasa por `tactics_match`. El informe muestra la etiqueta de la muestra y
vuelca la tabla en `inputs.tactic_equivalences`; la cobertura de `defense-evasion` es la unión de
las dos tácticas nuevas y no es comparable con informes sin esa tabla.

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
`EventID`, `Channel`, `Provider_Name`...). El aplanado del lector `evtx` es el de la decisión 16.

Protocolos opcionales (el ejecutor los detecta con `isinstance`):

- `CountsSkipped` (lector): `records_skipped` de la última lectura (decisión 17).
- `ReportsExclusions` (motor): `excluded`, las reglas cargadas pero no evaluadas con su motivo.
- `ReportsVariantHits` (motor): `last_variant_hits`, `{variante: {rule_id: eventos}}` del último
  `match`.
- `ReportsVariantFailures` (motor): `variant_a_failed` y `variant_b_failed`, las reglas
  evaluadas con una sola variante porque la otra falló, con id, tipo de error y motivo
  (decisiones 28 y 29).

### Variantes y fallos por variante (decisiones 20, 28 y 29)

Cada regla `windows` se transforma con dos variantes: A (Sysmon y canales nativos) y B
(auditoría de Windows). Una variante falla si su pipeline lanza una excepción al aplicarse o si
no se puede compilar (`SigmaError`, `Unsupported` o una excepción inesperada); ningún fallo
aborta la carga.

- Si falla una variante y la otra es válida, la regla se evalúa solo con la válida y queda en
  `variant_a_failed` (evaluada con B) o `variant_b_failed` (evaluada con A), con el tipo de error
  (nombre de la excepción) y el motivo (código, como en las exclusiones).
- «B no transforma» (el pipeline de auditoría no cambia el logsource) es un descarte normal de B,
  no un fallo: no entra en ninguna lista.
- Una variante que compila pero no añade condición de `Channel`/`EventID` no es evaluable, pero
  tampoco es un fallo.
- Si no queda ninguna variante evaluable, la regla se excluye con el motivo de A, si A falló
  (`no_soportado`, `keywords`...); si no, con `error_pipeline` (falló B y A no tiene motivo
  propio, o el motivo de A es un error de pipeline); y si no falló ninguna, con
  `logsource_sin_mapeo`.

### Canales (decisión 50)

El motor corrige en su copia del pipeline de logsource los canales que pySigma nombra de forma
distinta a `wevtutil el` (`dns-client`, `security-mitigations`, `vhdmp`, `hyper-v-worker` y
`kernel-event-tracing`); la corrección va indexada por el nombre erróneo, y el prefiltro usa el
corregido. En las condiciones propias de una regla, `Channel` es `EventData.Channel` si el evento
lo trae (en el System 104, el registro borrado); las que añade el pipeline miran el canal de
`System`.

### Lector `evtx` (decisiones 16 y 17)

- Aplanado: `<Data Name=X>` da la clave `X`; los `Data` sin nombre, la lista `Data`. Un
  `<Data Name="Data">` es la clave `Data`, así que se acumula, en orden de documento, en esa misma
  lista (un nombre repetido da lista); el prefijo `EventData.X` queda solo para los choques con
  las claves de System. Una clave de `UserData` igual a una de `EventData` también se acumula en
  lista, como un nombre repetido.
- De `System` salen `EventID`, `Level`, `Task`, `Channel`, `Computer`, `EventRecordID`,
  `Provider_Name` y `Keywords` (la cadena hexadecimal tal como la entrega la biblioteca). Un campo
  de `EventData`/`UserData` con uno de esos nombres queda como `EventData.X` (decisión 50).
- Solo en `Microsoft-Windows-Windows Defender/Operational`, `New Value`, `Old Value`,
  `Source Name`, `Process Name`, `Threat Name` y `Feature Name` se copian además como `NewValue`,
  `OldValue`, `SourceName`, `ProcessName`, `ThreatName` y `Feature_Name`, que son los nombres que
  piden las reglas; no se pisa un campo existente (decisión 50).
- `win_codes.normalize` (decisión 52), antes de los alias: en los canales, `EventID` y campos de su
  tabla, un valor con códigos `%%nnnn` conocidos pasa a ser `[crudo, traducido]`; y en Security,
  `LogonProcessName` pierde los espacios finales. El detalle está en
  [metodologia.md](metodologia.md#valores-crudos).
- Un registro que falla (excepción de la biblioteca o del aplanado) se salta y se cuenta en
  `records_skipped`. Los pánicos de Rust (`pyo3_runtime.PanicException`, que hereda de
  `BaseException`) se tratan igual: en la apertura, `ValueError`; en un registro, registro
  saltado. Nunca se capturan `KeyboardInterrupt`, `SystemExit` ni `GeneratorExit`.
- Tope de fallos consecutivos (`MAX_CONSECUTIVE_FAILURES`): al alcanzarlo el lector lanza
  `ValueError` a mitad de la lectura y la muestra queda **con error**; los eventos ya leídos de
  esa muestra se descartan (no cuentan disparos), igual que si fallasen todos los registros.

## Métricas

Sea M el conjunto de muestras sin error.

**Por etiqueta** (técnica o táctica por separado): `samples` = todas las muestras con la etiqueta,
también las que dieron error; `samples_errored` = las erróneas (cuentan como no detectadas, así
que una etiqueta cuyas muestras fallan sigue en el denominador de cobertura); `samples_detected` =
las de M que disparan alguna regla que **declara esa etiqueta** (con padre/hijo para técnicas y
la tabla de equivalencias para tácticas)
**y** es comparable con la muestra (`rule_matches_sample` es `True`; `None` no da crédito, y una
regla de otra técnica no puntúa por la táctica compartida); `detected` = `samples_detected > 0`;
`rules_available` = reglas evaluadas que declaran la etiqueta, con el mismo casado: padre/hijo
para técnicas y equivalencias para tácticas (no depende de la muestra);
`detecting_rules` = qué reglas lo consiguieron. `rules_available = 0` separa «no hay regla» de
«hay regla y no dispara».

**Por regla**, sobre las muestras de M: `hits` = dispara y la etiqueta coincide; `off_target` =
dispara y la etiqueta no coincide; `off_target_opportunities` = muestras etiquetadas de M donde la
regla es comparable y la etiqueta NO coincide (los casos en que un disparo contaría como
off_target, dispare o no); `off_target_rate = off_target / off_target_opportunities`, `null` si el
denominador es 0. Es análoga en forma a una tasa de falsos positivos, pero **no lo es** (es una señal de ruido o
solapamiento): las muestras son ataques, no tráfico benigno. Los disparos en muestras sin etiqueta o no comparables
se cuentan aparte en `unscored`. El informe incluye además `origin` (carpeta de primer nivel),
`status` y `level` de la regla si los trae (`null` si no) y, con un motor que desglosa por
variante, `variants` = `{"A": {"samples", "events"}, "B": {...}}`: muestras de M y eventos en que
dispara cada variante de pipeline (la regla dispara si casa alguna, sin contar doble; `null` con
el motor de juguete). Una variante que la regla no tiene vale `null` (en el Markdown, «—»), no
`{"samples": 0, "events": 0}`: así se distingue de una variante que existe y no dispara.

Solo cuentan las reglas **evaluadas** (decisión 18): `rules_available`, `rules_count` y todos los
denominadores ignoran las excluidas, que se listan aparte en `inputs.rules_excluded`.

**Resumen**: técnicas y tácticas detectadas sobre las presentes en el conjunto, más recuentos de
muestras etiquetadas, sin etiquetar y con error; `records_skipped` (registros ilegibles saltados,
sumados en todas las muestras, también las erróneas); `samples_partial` (rutas de las muestras sin
error con `records_skipped > 0`); `rules_breakdown` = `{origin|status|level: {valor: {"rules",
"rules_fired", "rules_with_hits"}}}` de las reglas evaluadas (`"(sin valor)"` si la regla no trae
el campo).

### Límites (también van dentro de cada informe, clave `limitations`)

- `off_target` NO es una tasa de falsos positivos. Las muestras son ataques: una regla puede
  disparar con razón en una muestra etiquetada con otra técnica (ataques multitécnica, técnicas
  encadenadas, etiqueta incompleta). Es una señal de ruido o solapamiento.
- No hay corpus benigno (`inputs.benign_corpus` es `null` salvo con `--benign`, cuyos registros aporta el usuario), así que no hay falsos
  positivos reales ni precisión. Para eso haría falta un conjunto de logs benignos del mismo tipo.
- Un informe con `labels_status` `draft` no es un resultado oficial.
- `detected` solo dice que una regla con la etiqueta correcta dispara en alguna muestra con esa
  etiqueta. No prueba cobertura general de la técnica: una técnica tiene muchos procedimientos y
  el conjunto trae pocos ficheros por técnica.
- Una técnica no detectada puede deberse a falta de regla, a un fallo del adaptador (campos mal
  aplanados) o a una etiqueta de muestra incorrecta.
- Las etiquetas de muestra se toman como verdad; no se verifican.
- Las tácticas equivalentes (`inputs.tactic_equivalences`) casan entre sí; la cobertura de
  `defense-evasion` no es comparable con informes sin esa tabla.
- Los resultados dependen del motor y del lector (campos `engine` y `reader` del informe;
  versiones en `inputs.versions`). El evaluador de juguete no dice nada sobre Sigma real.
- Con un motor real se añaden: solo se evalúan reglas `product: windows` que el evaluador
  entiende; la variante B sobredispara porque 4688 no trae algunos campos (decisión 20); y la
  atribución de reglas (SigmaHQ, DRL 1.1, con enlace a la release declarada) y del conjunto
  (GPL-3.0). En el JSON la atribución va en `limitations`; en el Markdown sale una sola vez, en
  la sección «Atribución», y no se repite en «Límites».

### Atribución por regla (decisión 31)

La DRL 1.1 exige conservar el autor de la regla en los mensajes basados en sus coincidencias. Por
eso toda regla citada en el JSON lleva `author` y `url`: las de `rules[]` (evaluadas, disparen o
no), las de `inputs.rules_variant_a_failed.rules`/`rules_variant_b_failed.rules` y las de
`inputs.rules_excluded.rules`.

- `author` es el campo `author` de la regla tal como lo entrega pySigma **sin correos**
  (decisión 34: se quitan al cargar la regla, no se guarda el original y quedan nombres y alias),
  o `null` si la regla no lo trae, si no se pudo leer o si solo tenía un correo.
  `author_email_omitted` (booleano) dice si se quitó algún correo; el campo íntegro se consulta
  en el enlace. Si el YAML trae `author` como lista, se une con «, ». pySigma limpia los
  caracteres de control, así que con `pysigma-ast` un salto de línea del YAML no llega; el motor
  de juguete sí lo conserva en el JSON (en el Markdown pasa a espacio).
- `url` = `https://github.com/SigmaHQ/sigma/blob/<rules_commit>/<ruta codificada>`, con la ruta
  relativa al directorio `--rules` codificada como URL (`quote`, conservando `/`). Supone que
  `--rules` es la raíz de la release (la carpeta que contiene `rules/` y
  `rules-emerging-threats/`). Solo existe si `--inputs-meta` declara `rules_commit`; si no, es
  `null` y queda la ruta relativa (`source`). Con el motor de juguete es siempre `null`. Con
  `rules_commit` declarado y un motor real, toda ruta debe empezar por `rules/` o `rules-*/` (y
  no por `rules*/rules*/`, que indica un nivel de más); si no, salida 2.
- En el Markdown, la tabla «Por regla» de un motor real añade las columnas «Autor» y «Fichero»
  (la ruta, enlazada si hay `url`). En las celdas se escapan `\`, `|`, `<`, `*`, `[` y el
  acento grave, y los saltos de línea pasan a espacio. El JSON guarda el autor ya saneado, sin más cambios.
- Estos nombres de autor son atribución exigida por la licencia: es la única excepción a la regla
  «sin nombres de personas» del repositorio.

## Formato del informe JSON (`schema_version` "2.2")

Salida determinista: claves ordenadas, sin marcas de tiempo, ni rutas absolutas (tampoco en los
textos de error) y siempre con saltos de línea LF (también en Windows), así que la misma entrada
da el mismo fichero byte a byte en Windows y en Linux. Los ficheros se
ordenan por su ruta relativa en texto POSIX, igual en Windows y en Linux.

Ejemplo del motor de juguete (sin atribución ni enlaces; más abajo, lo que añade un motor real):

```json
{
  "schema_version": "2.2",
  "tool": {"name": "sigmabench", "version": "0.2.0"},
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
    "benign_corpus": null,                // null salvo con --benign (2.3)
    "tactic_equivalences": {              // tabla aplicada (decisión 26), simétrica
      "defense-evasion": ["defense-impairment", "stealth"],
      "defense-impairment": ["defense-evasion"], "stealth": ["defense-evasion"]
    },
    "versions": {"python": "3.13.5"},     // + pysigma y pipelines (pysigma-ast), evtx (evtx)
    "rules_excluded": null,               // pysigma-ast: {"count", "by_reason", "rules"}
    "rules_variant_a_failed": null,       // pysigma-ast: {"count", "by_reason", "rule_ids", "rules"}
    "rules_variant_b_failed": null,       // pysigma-ast: igual que el de A (decisión 29)
    "declared_meta": null                 // --inputs-meta: valores declarados, no verificados
  },
  "summary": {
    "samples_labelled": 4, "samples_unlabelled": 2, "samples_errored": 1,
    "techniques_total": 3, "techniques_detected": 2, "technique_detection_rate": 0.6667,
    "tactics_total": 3, "tactics_detected": 3, "tactic_detection_rate": 1.0,
    "records_skipped": 0, "samples_partial": [],
    "rules_breakdown": {"origin": {"(sin valor)": {"rules": 4, "rules_fired": 3,
                                                   "rules_with_hits": 3}},
                        "status": {"...": {}}, "level": {"...": {}}}
  },
  "labels": [
    {"label": "T1218.011", "kind": "technique", "samples": 1, "samples_errored": 0,
     "samples_detected": 0, "detected": false, "rules_available": 0, "detecting_rules": []}
  ],
  "rules": [
    {"rule_id": "toy-whoami", "title": "whoami", "source": "whoami.json", "author": null,
     "author_email_omitted": false, "url": null, "origin": null, "status": null, "level": null,
     "techniques": ["T1033"], "tactics": ["discovery"],
     "hits": 1, "off_target": 1, "unscored": 1, "fired_samples": 3,
     "off_target_opportunities": 3, "off_target_rate": 0.3333, "variants": null}
  ],
  "samples": [
    {"path": "Execution/T1059.001_powershell/events.json", "techniques": ["T1059.001"],
     "tactics": ["execution"], "events": 2, "records_skipped": 0,
     "fired_rules": {"toy-ps-enc": 1, "toy-whoami": 1}, "error": null}
  ],
  "limitations": ["..."]
}
```

Con `pysigma-ast` y `rules_commit` declarado, una regla de `rules[]` y las listas de `inputs`
quedan así (valores ilustrativos; `<commit>` son los 40 hex declarados):

```json
{
  "rules": [
    {"rule_id": "<uuid>", "title": "Ejemplo", "source": "rules/windows/ejemplo regla.yml",
     "author": "Autor de la regla", "author_email_omitted": false, "url":
     "https://github.com/SigmaHQ/sigma/blob/<commit>/rules/windows/ejemplo%20regla.yml",
     "origin": "rules", "status": "test", "level": "high",
     "techniques": ["T1059.001"], "tactics": ["execution"], "hits": 1, "off_target": 0,
     "unscored": 0, "fired_samples": 1, "off_target_opportunities": 9, "off_target_rate": 0.0,
     "variants": {"A": {"samples": 1, "events": 2}, "B": null}}
  ],
  "inputs": {
    "rules_excluded": {"count": 1, "by_reason": {"keywords": 1}, "rules": [
      {"rule_id": "<uuid>", "source": "rules/windows/otra.yml", "reason": "keywords",
       "author": null, "author_email_omitted": false,
       "url": "https://github.com/SigmaHQ/sigma/blob/<commit>/rules/windows/otra.yml"}
    ]},
    "rules_variant_b_failed": {"count": 1, "by_reason": {"error_pipeline": 1},
      "rule_ids": ["<uuid>"], "rules": [
      {"rule_id": "<uuid>", "error_type": "SigmaTransformationError", "reason": "error_pipeline",
       "source": "rules/windows/tercera.yml", "author": "@alias", "author_email_omitted": true,
       "url": "https://github.com/SigmaHQ/sigma/blob/<commit>/rules/windows/tercera.yml"}
    ]},
    "declared_meta": {"rules_commit": "<commit>", "rules_release": "r2026-07-01"}
  }
}
```

`inputs.rules_excluded` es
`{"count": N, "by_reason": {"motivo": n}, "rules": [{"rule_id", "source", "reason", "author",
"author_email_omitted", "url"}]}`, ordenada por ruta relativa; solo ids, rutas relativas y atribución, sin el detalle del
error. `rules_count` cuenta
solo las evaluadas. Motivos: `producto_no_windows`, `error_parseo`, `filtro` (documento de filtro
de Sigma, no es una regla), `correlacion_agregacion`, `status_deprecated`, `status_unsupported`,
`sin_id`, `id_duplicado`, `logsource_sin_mapeo`, `error_pipeline` (no queda ninguna variante
evaluable y al menos una falló con error de pipeline, o A no tiene motivo propio y falló B),
`no_soportado`, `keywords`, `placeholder` y `regex_invalido`.

`inputs.rules_variant_a_failed` e `inputs.rules_variant_b_failed` tienen el mismo formato:
`{"count": N, "by_reason": {"motivo": n}, "rule_ids": [...], "rules": [{"rule_id",
"error_type", "reason", "source", "author", "author_email_omitted", "url"}]}`, ordenados por id. Son reglas que sí se
evalúan, pero solo con la otra variante (A falló: solo B; B falló: solo A). Es un modo degradado
visible, no una exclusión. `rule_ids` se conserva de la decisión 28; `by_reason` y `rules` son
añadidos (decisión 29); `source`, `author`, `author_email_omitted` y `url` salen de la regla evaluada con ese id (`null`
si no figura en `rules[]`). El detalle del error no va al informe, porque puede citar campos o
valores de la regla. En el Markdown, la línea de A lista los ids; la de B, solo el recuento por
motivo.

La versión 2.0 renombra `scorable_samples` a `off_target_opportunities` (con otro significado),
añade `samples_errored` por etiqueta, `status`/`level` por regla y las claves nuevas de `inputs`.
Las claves del motor real (`inputs.versions`, `inputs.rules_excluded`,
`inputs.rules_variant_a_failed`, `inputs.rules_variant_b_failed`, `inputs.declared_meta`,
`summary.records_skipped`, `summary.samples_partial`, `summary.rules_breakdown`,
`rules[].origin`, `rules[].variants`, `samples[].records_skipped`) y `inputs.tactic_equivalences`
(decisión 26) se añadieron sin cambiar la versión.

La versión 2.1 (decisiones 31 y 34) es aditiva: `source`, `author`, `author_email_omitted` y
`url` en `rules[]`; `author`, `author_email_omitted` y `url` en `inputs.rules_excluded.rules[]`;
`source`, `author`, `author_email_omitted` y `url` en `inputs.rules_variant_*_failed.rules[]`; y
`rules_commit` admitido en `inputs.declared_meta`. Un
lector del esquema 2.0 puede leer un informe 2.1 ignorando esas claves.

La versión 2.2 es aditiva: `techniques` y `tactics` en `rules[]`, listas ordenadas (vacías si la
regla no declara ninguna) con las etiquetas `attack.*` que declara la regla, sin aplicar
equivalencias. Con ellas, `samples[]`, `inputs.tactic_equivalences` y las definiciones de este
documento se recalculan `labels`, las cifras de `rules[]` y `summary` sin las reglas originales
(`tests/test_recalculo_json.py`); `rules[].variants` no, porque el JSON no da los disparos de cada
muestra por variante. Las reglas excluidas no llevan esas listas: no entran en ninguna métrica.
Un lector del esquema 2.0 o 2.1 puede leer un informe 2.2 ignorando las claves que no conoce.

La versión 2.3 solo la llevan los informes hechos con `--benign` (decisión 58); los demás siguen en la
2.2. Cambia `inputs.benign_corpus` de `null` a `{"files_count", "events", "files_digest_sha256",
"content_digest_sha256"}` (la primera huella, de las rutas; la segunda, también del contenido) y añade la
clave raíz `benign`:

```json
{
  "summary": {"files": 2, "files_errored": 0, "events": 40, "records_skipped": 0, "rules_fired": 1},
  "files": [{"path": "equipo1/security.evtx", "events": 30, "records_skipped": 0, "error": null}],
  "rules": [{"rule_id": "<uuid>", "files": 1, "events": 3,
             "variants": {"A": {"files": 1, "events": 3}, "B": null}}]
}
```

`benign.rules` solo lista las reglas que disparan, y `events` no cuenta los ficheros con error. Los
textos de `limitations` sobre el corpus benigno cambian con la opción.

Reglas de compatibilidad: añadir claves no sube la versión mayor (desde la 2.1, sube la menor);
quitar o cambiar el significado de una clave sube la mayor. Las tasas son `null` cuando el
denominador es 0; si no, van redondeadas a 4 decimales.
`rules_digest_sha256` cubre los sufijos `.json`, `.yml` y `.yaml` del directorio de reglas.

El informe Markdown contiene el mismo contenido en tablas, más la sección de límites (y, con un
motor real, la de atribución y las columnas «Autor» y «Fichero»). La tabla
por regla solo lista las reglas que disparan en alguna muestra (todas van en el JSON), y las
excluidas solo aparecen como recuento por motivo. Con un motor real y sin un fichero de
etiquetas `frozen`, el Markdown empieza con `# Informe sigmabench — PROVISIONAL / NO OFICIAL` y
una cita que explica por qué (sin sidecar: solo por táctica; con sidecar `draft`: etiquetas sin
firmar).

Con un motor real que desglosa por variante, el Markdown añade tras «Por regla» la sección
«Comparación por variante» (decisión 36): de las reglas que disparan en alguna muestra, cuántas lo
hacen solo con A, solo con B y con ambas, según `rules[].variants` (una variante dispara si su
`samples` es mayor que 0; «ambas» no exige que sea en la misma muestra), con los 10 primeros ids
de cada grupo en orden de id y el número de los que no se listan. Si alguna regla dispara sin
disparos por variante, se cuenta aparte como «sin desglose». No añade claves al JSON ni cambió la
versión del esquema. Con el motor de juguete, o si ninguna regla trae variantes, la sección no aparece.

### Informe de ejemplo

`informe-ejemplo.md` e `informe-ejemplo.json` se generaron ejecutando la CLI **solo sobre
`tests/fixtures`** (reglas y muestras de juguete, sin sidecar) y no contienen rutas absolutas. Son
una demostración del formato, no un resultado: el motor es de juguete y el informe oficial esperará
a las etiquetas congeladas.

`resultados/2026-12-22-tacticas-provisional.{json,md}` es el informe real PROVISIONAL de la
decisión 21 (motor `pysigma-ast`, lector `evtx`, solo por táctica y sin sidecar). No es un
resultado oficial y el README no lo cita como tal. Sustituye como vigente al del 2026-12-19; las diferencias,
muestra a muestra, están en `resultados/2026-12-22-cambios.md`.

## Comparación de dos informes (decisión 55)

`compare` lee dos `report.json` de cualquier esquema 2.x y escribe un JSON con
`"format": "sigmabench-compare/1"` y su Markdown. No evalúa nada: todo sale de los dos informes.

| Clave | Contenido |
|---|---|
| `comparable`, `warnings` | Si solo cambian las reglas, y si no, qué más cambia: `esquema`, `herramienta`, `motor`, `lector`, `versiones`, `muestras`, `conjunto`, `lectura`, `etiquetas`, `equivalencias` o `sin_explicar`, con el valor de cada lado |
| `conclusion` | `no_concluyente` si hay algún aviso; si no, `sin_cambios`, `sin_efecto` (cambian las reglas y nada más), `misma_deteccion`, `solo_ganancias`, `solo_perdidas` o `mixta` |
| `provisional` | Si lo es cualquiera de los dos |
| `inputs`, `totals` | Entradas y recuentos de cada informe; `rules_changed`: si cambia la huella de las reglas |
| `labels` | Solo las etiquetas que cambian: cifras de antes y después, y muestras `gained` y `lost`, con la causa y las reglas que las detectan |
| `samples` | `detection_gained` y `detection_lost`; muestras añadidas, retiradas, con otra etiqueta o leídas de otra forma; disparos que cambian |
| `rules` | `added`, `removed`, `became_excluded`, `became_evaluated`, `exclusion_reason_changed` y `changed` (cifras, muestras o etiquetas); de las oportunidades fuera de etiqueta, solo un resumen |
| `rules_cited`, `limitations` | Autor, título, ruta y enlace de cada regla citada; límites y licencia |

- **Detección de una muestra.** Una regla detecta la etiqueta L en una muestra que la lleva si dispara
  en ella y está en `detecting_rules` de L; si la muestra tiene técnicas, para una táctica se exige
  además que esté en `detecting_rules` de alguna de esas técnicas. Da lo mismo que `metrics.py`, sin
  necesitar las etiquetas de la regla, que faltan antes del esquema 2.2.
- **Causa** de un cambio: `muestra` (solo está en un informe), `etiqueta`, `error` o `disparo`.
- **Simetría.** Invertir el orden intercambia antes y después, y ganancias y pérdidas. De una regla
  que está en los dos se citan la ruta y la atribución del segundo, y también su ID si antes no tenía.
- **Entrada no confiable.** Tope de 64 MiB y de 100 millones de caracteres en las detecciones; se rechazan las claves repetidas, `NaN`, el JSON muy
  anidado, los tipos inesperados, las etiquetas y enlaces con otro formato y los informes cuyas
  cifras no salen de sus propias listas. Lo que no se usa se ignora.

## Capa de ATT&CK Navigator (decisión 59)

`navigator` lee un `report.json` con la misma validación que `compare` y escribe `navigator.json`
(formato de capa 4.5) con una entrada por técnica que etiquete alguna muestra:

| Estado | `score` | Cuándo |
|---|---|---|
| Detectada | 1 | `samples_detected` > 0 |
| No detectada, con reglas | 0 | Alguna regla evaluada la declara (o a su técnica padre o subtécnica) y ninguna acierta en sus muestras |
| No detectada, sin reglas | 0 | `rules_available` = 0 |
| Sin medir | no lleva | Todas sus muestras dieron error |

El comentario de cada técnica da los recuentos. No se citan reglas, así que la capa no necesita
atribución.

## Reproducibilidad

Mismo conjunto + mismas reglas + mismas etiquetas + misma versión de motor y lector => mismo
informe. Las versiones de python, pySigma, los pipelines y `evtx` van en `inputs.versions`
(`engine` y `reader` siguen siendo cadenas). La comprobación de cierre de una ejecución real es
repetirla y comparar los dos JSON y los dos Markdown byte a byte (decisión 24).

`tests/test_reproducibilidad.py` (decisión 40) comprueba, con el motor de juguete y con
`pysigma-ast` sobre las reglas de prueba, que el JSON y el Markdown salen idénticos byte a byte
aunque cambien el orden en que el sistema de ficheros devuelve las entradas (recorrido
barajado), el directorio de trabajo, `TZ` y la configuración regional, `PYTHONHASHSEED` (la CLI
en dos subprocesos) y la forma de la ruta de `--rules`/`--samples` (relativa, absoluta o con `..`).

## Fuera de alcance de este tramo

Congelación del sidecar de técnicas y corpus benigno.
