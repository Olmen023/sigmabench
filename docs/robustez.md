# Robustez frente a entradas maliciosas

Registro del tramo 7 (decisión 39). Tras el coste cuadrático de `clean_author` (commit
`e3fb83b`) se revisó todo lo que lee entrada no confiable: YAML de reglas, EVTX, JSON de juguete,
sidecar de etiquetas, `--inputs-meta`, las regex propias y las regex que traen las reglas (`re` y
comodines).

## Método

- Cada punto se midió en un solo proceso con tamaños crecientes (de 10² a 10⁶ según el caso) y
  un `timeout` externo de 60 s. Los tiempos son de una máquina de escritorio con Windows y
  Python 3.13; valen como orden de magnitud, no como cifra exacta.
- Clasificación: **lineal**; **superlineal** (cuadrático, polinómico o exponencial); **recursión
  con fallo** (`RecursionError`), indicando si se captura.
- Riesgo real: primero una prueba que fallaba, después el arreglo mínimo y la prueba en verde. Las
  pruebas están en `tests/test_robustez.py` y su límite es holgado (2 s frente a milisegundos tras
  el arreglo), para no dar falsos positivos en CI.
- Ningún arreglo cambia resultados. Los dos de rendimiento (puntos 1 y 2) son equivalencias
  exactas, y cada uno lleva una prueba que lo compara con la versión anterior en miles de entradas
  aleatorias. Tres mutantes manuales de esos arreglos hacen fallar esas pruebas: la búsqueda sin
  probar aparte la posición tras un correo, el último tramo atómico y la pérdida del `.*` final.
  El tercer arreglo (punto 3) solo convierte un fallo interno en un error de entrada. El informe de
  ejemplo regenerado es idéntico byte a byte a `docs/informe-ejemplo.*`.

## Tabla

| # | Punto | Entrada | Medición | Clasificación | Prueba | Arreglo o motivo |
|---|---|---|---|---|---|---|
| 1 | `EMAIL_RE` en `clean_author` (`author` de reglas YAML y de juguete) | `"a"*n` sin `@`; `"a"*n+"@!"`; `"a@"+"b"*n` | Antes: 10³ 17 ms, 10⁴ 2,4 s, 3·10⁴ 20 s, 10⁵ > 60 s; regla con `author` de 2·10⁴: 8,8 s. Después: 10⁶ 0,35 s; regla con 10⁵: 0,29 s | Cuadrático → **lineal** | `test_clean_author_lineal_en_tramos_largos` (4 casos; antes 58 s), `test_remove_emails_equivale_a_la_regex` | `remove_emails` (`models.py`): la parte local solo empieza al principio de un tramo `[\w.+-]` (dentro de un tramo, todas las posiciones casan o fallan a la vez); la posición que sigue a un correo se prueba aparte con `EMAIL_RE`. Equivale exactamente a `EMAIL_RE.subn` |
| 2 | Comodines `*`/`?` traducidos a regex (`_string_matcher`) | Regla `*a*…*a*b` contra `CommandLine` de `n` «a» | Antes: `*a*b` 3·10³: 0,12 s; `*a*a*b` 3·10³: > 100 s; seis `*`: 20 → 24 ms, 40 → 2,5 s, 80 > 60 s (≈ n⁷). Después: seis `*` con 10⁶: 29 ms; veinte `*` con 3·10³: 0,3 ms | Polinómico n^(k+1) → **lineal** (O(n·m) con m la longitud del valor) | `test_comodines_sin_retroceso_polinomico` (3 casos), `test_comodines_equivalen_a_la_traduccion_directa` | Cada tramo intermedio entre `*` tiene longitud fija y basta su primera aparición: va en un grupo atómico `(?>.*?tramo)`; el último queda pegado al final (`.*tramo` con `fullmatch`). Mismo lenguaje, con `DOTALL`. Desde el tramo 9, el plegado de mayúsculas es `fold_text` sobre el texto, no `IGNORECASE` |
| 3 | JSON muy anidado: lector `json`/`jsonl`, reglas de juguete, sidecar, `--inputs-meta` | `"["*n+"]"*n` | 10⁴: `RecursionError` en 0,03 s, sin capturar: la muestra abortaba **toda** la ejecución, y el sidecar o `--inputs-meta` salían con traza (código 1) | Recursión con fallo **sin capturar** | `test_lector_json_anidado_es_error_de_la_muestra`, `test_regla_de_juguete_anidada_es_valueerror`, `test_sidecar_anidado_es_valueerror`, `test_inputs_meta_anidado_es_valueerror` | `RecursionError` → `ValueError("…: JSON demasiado anidado")`: error de esa muestra (el runner sigue) o salida 2, como cualquier otra entrada no válida |
| 4 | Lector EVTX: `UserData` muy anidado (`walk`, `json.loads`) | 10⁴ niveles | Registro saltado en 2 ms; `records_skipped` = 1 | Recursión con fallo, **capturada** (`RecursionError` hereda de `RuntimeError`, que ya está en `_RECORD_ERRORS`) | `test_evtx_userdata_muy_anidado_se_salta` | Sin cambio |
| 5 | Lector EVTX: registro con muchos `Data` | `n` `<Data Name="X">` | 10⁴: 39 ms; 10⁵: 0,40 s; 10⁶: 4,0 s | Lineal | — | Sin cambio. `MAX_CONSECUTIVE_FAILURES` ya acota los registros ilegibles seguidos |
| 6 | Condición muy anidada (`not`, `and`/`or` alternados, paréntesis) | `not `×n; `a and (b or (…))`; `(`×n | `not` ≥ 200 y alternados ≥ 180: pySigma lanza `RecursionError` al cargar (0,1–1,8 s) y la regla se excluye con `error_pipeline`. Con 150 niveles, que sí cargan, evaluar cuesta 0,6 ms. Paréntesis: 10³ 1,3 s, 10⁴ 11,5 s (pyparsing, carga) | Recursión con fallo, **capturada**; paréntesis lineal (en pySigma) | `test_condicion_muy_anidada_se_excluye_sin_romper` | Sin cambio. pySigma consume más pila por nivel que `compile_condition` y que la evaluación, así que la regla se excluye antes de que la evaluación pueda desbordarse |
| 7 | Muchas selecciones o valores | `s0 or … or sN`; `contains` con N valores | 10³ selecciones: 5,8 s de carga; 10⁴ valores: 3,7 s de carga y 9 ms por evento | Lineal (coste en pySigma) | — | Sin cambio |
| 8 | YAML de reglas | `[`×n; anclas y alias anidados («billion laughs») | pySigma usa `yaml.safe_load_all` (`sigma/collection.py`). 10³ niveles: `RecursionError` capturado → `error_parseo`. Alias: pySigma corta con «YAML aliases expand to too many nodes» → `error_parseo` en 0,05 s | Recursión con fallo, **capturada**; alias acotados por pySigma | `test_yaml_muy_anidado_se_excluye`, `test_yaml_billion_laughs_se_excluye` | Sin cambio |
| 9 | Modificador `re` de una regla | `^(a+)+$` contra `"a"*n+"!"` | n = 16: 13 ms; 20: 0,19 s; 22: 0,77 s; 24: 3,2 s (×4 cada +2) | **Exponencial, inherente** | — (no se puede interrumpir) | `re` de Python no tiene límite de tiempo y su ejecución no se puede interrumpir desde el mismo proceso. Cerrarlo exige RE2 (dependencia nueva) o un proceso aparte (decisión 39: un solo proceso). Documentado en el README y en `metodologia.md`; ver propuesta 1 |
| 10 | `fieldref` entre dos campos que son listas | `A` y `B` con `n` elementos cada uno | 10²: 7 ms; 10³: 0,78 s; 3·10³: 7,0 s por evento | **Cuadrático, inherente a la semántica** (D19: casa si casa algún par) | — | Cambiarlo exigiría acotar las listas, y eso cambiaría resultados. Ver propuesta 2 |
| 11 | `windash` | Valor con `n` guiones | pySigma admite como mucho 3 guiones (5³ combinaciones); con 4 o más, `SigmaModifiedError` → `error_parseo` | Acotado por pySigma | — | Sin cambio |
| 12 | `base64offset` | Valor de `n` caracteres | 10⁴: 0,12 s; 10⁵: 0,48 s (carga) | Lineal (3 variantes por valor) | — | Sin cambio |
| 13 | Otras regex propias: `_PATH_LIKE`, `_UNKNOWN_MODIFIER`, `_TECH_IN_PATH`, `normalize_tactic`, `_PATH_START`/`_PATH_REST`, formatos de `--inputs-meta` | Cadenas de 10⁵–10⁶ con prefijos que casan a medias (`C:C:…`, `T1T1…`, `'C:\a '`×n…) | 10⁶: 0,15 s, 0,04 s, 2,9 s y 0,05 s; enmascarado de rutas con 10⁵: ≤ 0,35 s; `--inputs-meta` con 10⁵: 0,04 s | Lineal | — | Sin cambio. Las pasadas de `clean_author` tras quitar un correo también son lineales (10⁵ correos: 0,78 s; el tope de 32 pasadas ya estaba) |
| 14 | Sidecar grande | `n` claves con dos etiquetas | 10⁴: 0,24 s; 10⁵: 2,2 s | Lineal | — | Sin cambio |

## Riesgos inherentes que quedan

- **ReDoS en `re` (punto 9).** Una regla con una regex catastrófica puede colgar la ejecución con
  un campo largo. Las reglas de una release fijada de SigmaHQ se revisan antes de publicarse; con
  reglas de terceros hay que usar un `timeout` externo.
- **`fieldref` con listas (punto 10).** Coste proporcional al producto de las longitudes de las
  dos listas. Solo afecta a reglas con `fieldref` sobre campos repetidos de un EVTX hostil.
- Los costes de carga de pySigma (puntos 6 a 8) son lineales, pero no se pueden acotar desde
  sigmabench.

## Propuestas que necesitan una decisión

1. **Excluir al cargar las regex claramente catastróficas.** Sería un motivo de exclusión nuevo,
   por ejemplo `regex_peligroso`, para patrones con un cuantificador anidado sobre un grupo que ya
   se repite (`(a+)+`, `(a*)*`, `(a|a)*`). Cambia el esquema y la lista de exclusiones del informe
   real, así que no se ha hecho. La detección es heurística: no cubre todos los casos y puede
   excluir algún patrón inocuo.
2. **Acotar `fieldref` sobre listas.** Las opciones son un tope de elementos por lista o, solo
   para la igualdad, comparar por intersección de conjuntos. Esta segunda es exacta y lineal, pero
   deja cuadráticos `startswith`, `endswith` y `contains`. Un tope cambiaría resultados.
3. **Un tiempo máximo por muestra** con un proceso aparte. Cerraría los puntos 9 y 10, pero
   choca con la decisión de trabajar en un solo proceso (decisión 24). Diseño escrito y sin
   programar en «Tiempo máximo por muestra: diseño» (decisión 57).

## Tiempo máximo por muestra: diseño

Diseño de la propuesta 3, sin programar (decisión 57).

**Por qué no se programa.** Un límite de reloj no puede garantizar el mismo informe byte a byte: que
una muestra se corte depende de la máquina y de su carga. Solo se puede garantizar que una ejecución
sin cortes sale igual que sin límite. Además:

- `re` retiene el intérprete mientras busca: un hilo no la interrumpe, y `signal.setitimer` no existe
  en Windows. Hace falta un proceso hijo, que contradice la decisión 24.
- En Windows el hijo solo puede arrancar con `spawn`, y ahí se generó el informe publicado.

**Cómo sería.**

- Opción `--sample-timeout <segundos>`, apagada por defecto. Sin ella, el camino actual, intacto.
- Un único hijo con `spawn` carga las reglas y evalúa las muestras en serie. Si una pasa del límite,
  el padre lo mata, lo relanza y sigue con la siguiente. La carga de las reglas va aparte del límite.
- La muestra cortada queda con `error` = «TimeoutError: tiempo máximo por muestra (N s)», con el
  límite pedido y no el tiempo medido, y sin disparos. Cuenta en `samples_errored`: sigue en el
  denominador, pero declarada como error, igual que una muestra ilegible (decisión 11).
- `inputs.sample_timeout` = `{"seconds", "samples_timed_out": [rutas]}`, solo con la opción y subiendo
  la versión menor del esquema.
- Con algún corte, el Markdown lo dice en la cabecera, marca el informe como no reproducible y la
  orden sale con un código propio después de escribirlo.
- La regla culpable no se identifica. Para saberlo habría que repetir la muestra regla a regla.
- `compare` ya lo trataría bien: una muestra que pasa a dar error dispara el aviso `lectura`.

**Mientras tanto**, con reglas de terceros hay que usar un `timeout` externo, que corta la ejecución
entera y no deja informe.

## Comprobaciones tras la revisión Opus

- **JSON anidado justo bajo el límite de `json.loads`** (unos 3000 niveles en CPython 3.13): la
  revisión temía que el `RecursionError` saltara después, al evaluar (`str()` del valor). Se probó
  con profundidades de 1500 a 2993, en un evento y en el valor de `detection` de una regla de
  juguete. La ejecución termina sin error y la muestra se evalúa, así que no se reproduce.
- **Más cobertura de la equivalencia de comodines:** comodines escapados (`\*`, `\?`, `\\`) y
  plegado Unicode (el signo Kelvin, que se pliega a `k`), en
  `test_comodines_con_escapes_y_unicode_equivalen`.

## Fuzzing (tramo 11)

Registro de la decisión 43. Objetivo: que ni un EVTX corrupto ni una regla mutada aborten la
ejecución. Todo debe acabar como error de la muestra (`error` o `records_skipped`) o como regla
excluida con motivo; también se buscan cuelgues y consumos anómalos. El script es
`out/fuzz.py` (no se publica: `out/` está ignorado) y solo usa la biblioteca estándar.

### Método

- **Hijo vigilado.** Un proceso hijo, siempre uno solo, procesa las mutaciones en serie y escribe
  una línea JSON por mutación. El padre detecta un aborto (el hijo muere) y un cuelgue (40 s sin
  respuesta, tras lo cual lo mata), anota el índice culpable y relanza el hijo en la siguiente.
  Con tres cuelgues interrumpiría la campaña. Cada lectura o carga se mide con `perf_counter`; se
  registra la que pasa de 10 s. También se mide el pico del conjunto de trabajo.
- **Semilla.** Cada mutación sale de `Random(f"{semilla}-{campaña}-{i}")`: se reproduce sin
  guardar nada. Semillas usadas: 11 (EVTX y reglas) y 12 (solo EVTX), 2000 mutaciones cada una.
- **EVTX.** Doce muestras de EVTX-ATTACK-SAMPLES, distintas en cada semilla (todas las de menos de 200 KB miden 68 KB: un
  fichero con un chunk), una por carpeta de primer nivel mientras se pudo, copiadas a un
  directorio temporal y leídas como bytes. Se aplican 1 a 3 mutaciones: bits al azar, ceros en la
  cabecera del fichero, en la del chunk o en los registros, truncados, bloques duplicados o
  sobrescritos, longitud de registro alterada (0, 1, valores enormes, ±k), `u32` extremos en las
  cabeceras, chunk duplicado (con y sin tocar el recuento de la cabecera) y bytes aleatorios.
  Cada fichero se lee con `EvtxEventReader().read` y con `runner.run` y el motor `pysigma-ast`
  (cuatro reglas de `tests/fixtures/sigma/rules/windows`).
- **Reglas.** Las cuatro reglas anteriores, con mutaciones de texto (borrar, duplicar, intercambiar
  líneas, indentación, tabuladores, caracteres raros, comillas, separadores de documento,
  truncados) y de estructura sobre el YAML cargado (valores raros de muchos tipos, claves
  borradas, modificadores inexistentes o encadenados, condiciones rotas, listas de hasta 5000
  valores, anidamiento de hasta 1200 niveles, campos con el tipo cambiado). Cada caso va en un
  directorio con una regla vecina válida; se carga con `PySigmaEngine().load_rules` y se evalúa
  con tres eventos (uno con campos nulos, listas y tipos inesperados). Se exige que la vecina
  siga cargada.

### Resultados

| Campaña | Semilla | Mutaciones | Sin error | `records_skipped` > 0 | `ValueError` | `OSError` | Otra excepción | Aborto | Cuelgue / > 10 s |
|---|---|---|---|---|---|---|---|---|---|
| `EvtxEventReader.read`, antes de la decisión 45 | 11 | 2000 | 1425 | 344 | 146 | 85 | 0 | 0 | 0 |
| `EvtxEventReader.read`, antes de la decisión 45 | 12 | 2000 | 1599 | 182 | 154 | 65 | 0 | 0 | 0 |
| `EvtxEventReader.read`, después | 11 | 2000 | 1123 | 344 | 448 | 85 | 0 | 0 | 0 |
| `EvtxEventReader.read`, después | 12 | 2000 | 1296 | 182 | 457 | 65 | 0 | 0 | 0 |

- **La decisión 45 cambia 605 de las 4000 mutaciones** (302 y 303): antes salían sin error y con 0
  eventos, y ahora son «EVTX corrupto». El resto no cambia.
- `runner.run` convierte `ValueError` y `OSError` del lector en `error` de la muestra: después del
  arreglo, 533 = 448 + 85 y 522 = 457 + 65. El lector y el ejecutor coinciden en eventos leídos y
  registros saltados en todos los casos que se leen, y ningún texto de error contiene rutas del
  usuario ni del directorio temporal.
- Los `ValueError` son «EVTX corrupto: …» o «ningún registro EVTX legible (n fallidos)»; los
  `OSError`, el fallo de deserialización de `evtx` al abrir. No hubo pánico de Rust que escapara
  del lector.
- Tiempos EVTX: mediana de lectura más ejecución 9–14 ms, máximo 1,5 s (con el equipo cargado);
  pico de memoria 64 MB.

| Campaña | Semilla | Mutaciones | Cargada | Excluida con motivo | `ValueError` | Otra excepción | Aborto | Cuelgue / > 10 s |
|---|---|---|---|---|---|---|---|---|
| Reglas, antes del arreglo | 11 | 2000 | 463 | 1497 | 0 | **40** | 0 | 0 |
| Reglas, después del arreglo | 11 | 2000 | 463 | 1537 | 0 | 0 | 0 | 0 |

- Motivos de exclusión tras el arreglo: `error_parseo` 1428, `no_soportado` 36, `keywords` 27,
  `producto_no_windows` 18, `logsource_sin_mapeo` 13, `correlacion_agregacion` 9, `sin_id` 6.
- La regla vecina válida se cargó siempre. Mediana de carga más evaluación 45 ms, máximo 3,0 s,
  pico de memoria 93 MB. Ninguna regla pasó de 10 s.
- No hubo ningún `ValueError` de uso en esta campaña: `load_rules` no lo lanza para YAML mutado.

### Hallazgos

1. **Error real, arreglado: un `status` inválido abortaba la carga de todo el directorio.**
   - Síntoma: `AttributeError: 'str' object has no attribute 'name'` (o `int`, `list`, `dict`,
     `date`…) fuera de `load_rules`: 40 de 2000 mutaciones (2 %). Una sola regla con
     `status: bogus` impedía cargar las demás y rompía la ejecución.
   - Causa: con `collect_errors=True`, pySigma deja el valor en bruto en `rule.status` y el error
     en `rule.errors`; `_load_rule` hacía `rule.status.name` antes de mirar `rule.errors`.
   - Caso mínimo: una regla con `status: bogus` (también `5`, `[a]`, `{a: 1}`, `''`, una fecha).
   - Arreglo mínimo en `pysigma_engine.py`: `isinstance(rule.status, SigmaStatus)`. La regla pasa
     entonces por la rama de `rule.errors` y queda excluida con `error_parseo`. Un `level` inválido
     no sufría el mismo fallo, porque se lee después de esa rama. El resultado de las reglas con
     `status` válido no cambia.
   - Prueba: `test_status_invalido_excluye_la_regla_y_sigue` (6 casos), que falla sin el arreglo.
2. **Error real, arreglado: un EVTX corrupto podía pasar por una muestra limpia.** Las 4000
   mutaciones acaban bien o con un error declarado, pero la biblioteca lee en silencio como 0
   registros un fichero sin chunk, con el chunk truncado o a ceros, o con un recuento de chunks
   mayor que el real. La muestra salía con 0 eventos y sin `error`.
   - Arreglo (decisión 45): si no sale ningún registro, `evtx_reader._corruption` mira el
     recuento de la cabecera y todos los chunks presentes, y la muestra queda con «EVTX corrupto: <motivo>». Un EVTX
     válido y vacío de verdad sigue sin error.
   - Pruebas, con bytes sintéticos: `test_evtx_corrupto_sin_eventos_es_error` (9 casos, que
     fallan sin el arreglo), `test_evtx_vacio_legitimo_no_es_error` (4) y
     `test_evtx_ilegible_es_error` (5).
3. **Sin documentar de la biblioteca.** No se observó ningún caso de `evtx` o pySigma que cuelgue o
   aborte el proceso; la cobertura limitada de abajo explica por qué esto no demuestra su ausencia.

### Límites

- **«Sin error» no implica «sin pérdida».** El script no compara los eventos con los de la
  muestra sin mutar. Si se lee al menos un evento, los chunks que falten no se avisan (decisión 45
  y «Dudas abiertas» en `decisiones.md`). No ocurre en las 278 muestras: todas tienen completos
  y firmados los chunks que declaran.
- **Corrupto que pasa por vacío.** Quedan dos casos sin ningún registro que no se distinguen de un
  EVTX vacío (decisión 45): el espacio libre del chunk alterado justo a 512, y una cabecera que
  declara 0 chunks con los chunks a ceros.
- **Formato EVTX.** Los ficheros son de un solo chunk, con lo que no se ejercitan cadenas largas de
  chunks válidos, ni plantillas compartidas entre chunks, ni ficheros grandes. Las mutaciones son
  ciegas (no conocen el BinXML), así que la mayoría de las que tocan registros caen en datos que
  el parser descarta pronto. Los checksums de la cabecera y del chunk no se recalculan, de modo
  que una parte de los casos se rechaza por eso antes de llegar al análisis profundo.
- **Semillas.** Dos semillas EVTX y una de reglas, 2000 mutaciones cada una; no es exhaustivo y
  otras semillas podrían encontrar más. Ninguna se ha repetido en otra máquina.
- **Reglas.** Solo se mutan cuatro reglas escritas a mano. La campaña no cubre las reglas reales de
  SigmaHQ ni la evaluación contra muestras reales, y la evaluación usa solo tres eventos. Las
  regex catastróficas (punto 9) y `fieldref` con listas (punto 10) no se buscan aquí: están ya
  documentadas y siguen pendientes de las propuestas 1 a 3, que no se aplican.
- **No se prueba** el cuelgue real: no apareció ninguno, así que el vigilante de 40 s y el
  reinicio tras un aborto están implementados pero no se han activado. La CLI de extremo a
  extremo se cubre en la sección siguiente. Tampoco se mide el uso de memoria de Rust más allá del
  pico del proceso.

## Fuzzing de la CLI (tramo 14)

`out/fuzz_cli.py` (no publicado) llama a `main()` en el mismo proceso con entradas mutadas de seis
familias: fichero de etiquetas, `--inputs-meta`, reglas del motor de juguete, muestras JSON, estado
de `--out` y opciones (semilla 13). Se exige código 0, o código 2 con `error: …` o el uso de
argparse, sin traza, sin rutas absolutas en los errores propios y sin dejar a medias ni pisar un
informe existente.

| Campaña | Casos | Trazas | Informes a medias |
|---|---|---|---|
| Antes de los arreglos | 600 | **17** | **18** |
| Después | 1200 | 0 | 0 |

Errores reales, arreglados con una prueba en `tests/test_fuzz_cli.py`:

1. Si `report.md` no se podía escribir (por ejemplo, porque era un directorio) o un texto no se podía
   codificar en UTF-8 (`\ud800` en un título), quedaba un informe a medias o truncado que pisaba el
   anterior. Ahora se codifica todo antes, se escribe en temporales y se renombra.
2. `status` del fichero de etiquetas que no es texto (`[]`, `{}`): traza.
3. `dataset.commit` con un salto de línea final: se aceptaba y llegaba al informe.
4. Reglas de juguete no UTF-8, con `tags` que no son una lista de textos o sin `id`: traza o error sin
   nombre de fichero.
5. Fichero de etiquetas o `--inputs-meta` no UTF-8, con BOM o con JSON roto: el error no decía qué
   fichero era.
6. `--inputs-meta` con una clave repetida: ganaba la última en silencio. Se rechaza, como ya hacía
   el fichero de etiquetas.

Límites: una sola semilla y solo en Windows; los dos renombrados finales no son atómicos entre sí
(en Windows, un `report.md` abierto en otro programa impide sustituirlo y queda junto a un
`report.json` nuevo, con salida 2); si el destino es un enlace, se sustituye el enlace; una
interrupción brusca puede dejar un `.report.*.tmp`; argparse repite los argumentos que recibe y el
mensaje de éxito repite `--out`, así que una ruta personal escrita ahí sale por pantalla, no en el
informe; con `--format md` se conserva el `report.json` de una ejecución anterior.

## Fuzzing de `compare`, `navigator` y `--benign`

Con dos guiones de un solo uso, sobre informes sintéticos y el de ejemplo con valores cambiados,
borrados, repetidos o bytes rotos, y sobre directorios `--benign` con ficheros corruptos, enlaces rotos
o en bucle y nombres raros. Se exige código 0, 2 o 3 (el 3 solo con `--fail-on-lost`), sin traza, sin
rutas absolutas y sin dejar un informe a medias.

| Objetivo | Casos | Trazas | Rutas absolutas |
|---|---:|---:|---:|
| `compare` y `navigator`, antes de los arreglos | 21765 | 0 | 0 |
| `compare` y `navigator`, después | 7386 | 0 | 0 |
| `run --benign`, después | 2429 | 0 | 0 |

No encontró errores. Los que hubo salieron de dos revisiones independientes: un informe de 1 MB podía
pedir varios GB de memoria y la huella de `--benign` cargaba cada fichero entero. Una tercera
revisión, de esos arreglos, encontró que el primer tope no contaba la longitud de las rutas. Límites: cuatro
semillas y un minuto escaso cada una, solo en Linux.

Una revisión posterior en Windows (2026-12-23) encontró que las uniones NTFS se recorrían y que un
subdirectorio ilegible se omitía en silencio (decisión 61). Allí las pruebas usan uniones, que no
piden privilegios; las de enlaces simbólicos a ficheros se siguen saltando. El fuzzing no se ha
repetido en Windows.
