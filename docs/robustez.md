# Robustez frente a entradas maliciosas

Registro del tramo 7 (decisión 39). Tras el coste cuadrático de `clean_author` (commit
`04e392e`) se revisó todo lo que lee entrada no confiable: YAML de reglas, EVTX, JSON de juguete,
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
   choca con la decisión de trabajar en un solo proceso (decisión 24).

## Comprobaciones tras la revisión Opus

- **JSON anidado justo bajo el límite de `json.loads`** (unos 3000 niveles en CPython 3.13): la
  revisión temía que el `RecursionError` saltara después, al evaluar (`str()` del valor). Se probó
  con profundidades de 1500 a 2993, en un evento y en el valor de `detection` de una regla de
  juguete. La ejecución termina sin error y la muestra se evalúa, así que no se reproduce.
- **Más cobertura de la equivalencia de comodines:** comodines escapados (`\*`, `\?`, `\\`) y
  plegado Unicode (el signo Kelvin, que se pliega a `k`), en
  `test_comodines_con_escapes_y_unicode_equivalen`.
