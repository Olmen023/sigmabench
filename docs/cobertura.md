# Cobertura de líneas

Registro del tramo 8 (decisión 40 b). No hay herramienta de cobertura en `uv.lock` y no se
descarga ninguna, así que se mide con la biblioteca estándar.

## Método

- Un script auxiliar (fuera del repositorio versionado, en `out/`) ejecuta pytest en el mismo
  proceso con todos los `tests/test_*.py`, bajo `sys.settrace` y `threading.settrace`, y anota
  cada evento `line` de los ficheros de `src/sigmabench/`. Los módulos del paquete se descargan
  antes, para que su nivel de módulo se ejecute ya bajo traza.
- Las líneas ejecutables salen de los objetos de código compilados de cada fichero (`co_lines`,
  recursivo en las constantes de código), como hace `trace`. Porcentaje = líneas ejecutadas /
  líneas ejecutables.
- Un `RecursionError` dentro de la función de traza la desactiva, y eso pasa en las pruebas de
  recursión profunda de `tests/test_robustez.py`. Un plugin de pytest la reinstala antes de cada
  fase de cada prueba (se reinstaló 2 veces). La primera medición, sin ese plugin, daba un
  63,7 % en `sigma_eval.py` porque las pruebas posteriores corrían sin traza.
- Lo que corre en subprocesos no se mide (las pruebas de `PYTHONHASHSEED` y de dependencias
  ausentes en `test_integracion.py`). Por eso la rama `falta sigma` de `cli.py` aparecía sin
  cubrir aunque tenía prueba: ahora también se prueba en el mismo proceso. `__main__.py` no
  tenía ninguna.
- «Antes» incluye ya `tests/test_reproducibilidad.py` (parte a del tramo); «después» añade
  `tests/test_cobertura.py`.

## Porcentaje por módulo

| Módulo | Líneas ejecutables | Antes | Después |
|---|---:|---:|---:|
| `__init__.py` | 2 | 100,0 % | 100,0 % |
| `__main__.py` | 2 | 0,0 % | 100,0 % |
| `cli.py` | 210 | 97,1 % | 100,0 % |
| `evtx_reader.py` | 156 | 97,4 % | 100,0 % |
| `interfaces.py` | 40 | 92,5 % | 92,5 % |
| `labeling.py` | 161 | 99,4 % | 100,0 % |
| `metrics.py` | 154 | 100,0 % | 100,0 % |
| `models.py` | 86 | 100,0 % | 100,0 % |
| `pysigma_engine.py` | 320 | 98,8 % | 100,0 % |
| `report.py` | 435 | 99,3 % | 100,0 % |
| `runner.py` | 103 | 100,0 % | 100,0 % |
| `sigma_eval.py` | 248 | 96,0 % | 100,0 % |
| `toy.py` | 95 | 98,9 % | 100,0 % |
| **Total** | **2012** | **98,3 %** (1978) | **99,9 %** (2009) |

## Líneas que se cubrieron

Las 31 líneas nuevas (30 más la 171 de `pysigma_engine.py`, de la corrección de abajo)
tienen una prueba en `tests/test_cobertura.py` que comprueba el comportamiento de esa rama:

- `sigma_eval.py`: tramos de texto contiguos que se unen; comparación numérica con un valor que
  no es número ni texto; `CompareOperators.NEQ`, que pySigma 2.x no entrega pero existe, se
  excluye con `no_soportado`; expansiones anidadas y de un solo valor; tipo de valor y nodo
  desconocidos; `not` con varios argumentos; `node_key` de `not` y de un nodo desconocido.
- `pysigma_engine.py`: un `or` con un nodo compuesto no es prefiltro; un nodo sin identificador no
  cuenta como añadido por el pipeline (queda en el cuerpo, el lado seguro); condiciones con
  distinto prefiltro se excluyen con `no_soportado`.
- `report.py`: sin `rules_breakdown` no hay sección de desglose; una regla sin desglose por
  variante sale con «-» y no entra en ningún grupo de la «Comparación por variante».
- `cli.py`: falta `sigma` (en el mismo proceso); otro `ImportError` del lector se propaga; el aviso
  de muestras sin etiqueta se corta a 10 rutas y «... y N más»; versión `desconocida` de un
  paquete no instalado; informe por stdout sin `--out` (idéntico al fichero, JSON o Markdown).
- `__main__.py`: `python -m sigmabench` devuelve el código de `main` como estado de salida.
- `labeling.py`, `toy.py` y `evtx_reader.py`: sidecar que no es un objeto; muestra JSON que no es
  una lista; `#attributes` de `EventData` ignorado; `UserData` cuyo primer hijo no es un objeto;
  `UserData` anidado del que se toman las hojas.

## Líneas que quedan sin cubrir

| Fichero:línea | Código | Justificación |
|---|---|---|
| `interfaces.py:25` | `...` (`RuleEngine.load_rules`) | Cuerpo de un método de `Protocol`: solo describe la interfaz y nunca se llama, porque los motores implementan el método. |
| `interfaces.py:29` | `...` (`RuleEngine.match`) | Igual que la anterior. |
| `interfaces.py:40` | `...` (`EventReader.read`) | Igual que la anterior. |

## Corrección tras la revisión Opus

`pysigma_engine.py:171` (`raise Unsupported(NO_SOPORTADO, "detección vacía")`) no era una rama
inalcanzable, como se dijo al principio. pySigma 2.3.0 devuelve `None` desde `parse()` cuando una
transformación (por ejemplo `DropDetectionItemTransformation`) vacía la detección. Con los
pipelines actuales del banco no ocurre, pero ahora la cubre
`test_deteccion_vaciada_por_una_transformacion_es_no_soportada`. Por eso quedan 3 líneas sin
cubrir (las de `Protocol`), 2009 de 2012 (99,9 %).

# Cobertura de ramas

Registro del tramo 10 (decisión 42). Misma restricción que en las líneas: sin `coverage` ni
dependencias nuevas, solo la biblioteca estándar (`sys.monitoring`, `dis`, Python 3.13).

## Método

- Un script auxiliar (en `out/`, no se publica) ejecuta pytest en el mismo proceso con todos los
  `tests/test_*.py` bajo `sys.monitoring` (herramienta `COVERAGE_ID`, evento `BRANCH`). La
  retrollamada recibe `code`, `instruction_offset` y `destination_offset`, y solo anota los de
  los ficheros de `src/sigmabench/`; para los demás devuelve `DISABLE`.
- Los sitios de rama salen de `dis.get_instructions`, recursivo en las constantes de código:
  `POP_JUMP_IF_FALSE/TRUE/NONE/NOT_NONE` y `FOR_ITER`. Cada sitio tiene dos salidas: el salto
  (`argval`) y la caída (la instrucción siguiente). Se comprobó a mano en 3.13.5 que los
  destinos que informa `BRANCH` son esos, con una salvedad: en `FOR_ITER` el agotamiento no cae
  en `END_FOR`, sino dos instrucciones después (salta `END_FOR` y `POP_TOP`). Con ese ajuste,
  los 5,7 millones de eventos de la medición casan con un sitio y un destino esperados (0
  desconocidos).
- Un sitio se identifica por (fichero, línea de la función, `co_qualname`, desplazamiento), y se
  compila con `dont_inherit=True` para obtener el mismo código que ejecuta el intérprete.
- Una rama está cubierta si se vieron sus dos salidas. «Ramas» cuenta sitios (no salidas); el
  listado de las no cubiertas dice qué salida falta y la expresión que decide.
- `with`, `try/except` y las comprensiones: las de lista, conjunto y diccionario van en línea
  desde 3.12 (PEP 709); las expresiones generadoras son objetos de código aparte y el script
  también las recorre. En los dos casos sus `FOR_ITER` y filtros son ramas del código real. De `with`, el compilador genera la
  comprobación «¿suprime la excepción?» (el salto tras `WITH_EXCEPT_START`), pero `src/` no usa
  `with`, así que no aparece. La columna **del compilador** solo tiene los `except
  BaseException`, ver más abajo.
- `sys.monitoring` **no** se apaga con un `RecursionError`, al contrario que `sys.settrace`
  (comprobado con una recursión hasta el límite: tras la excepción la retrollamada sigue
  recibiendo eventos). El script lo vigila al final de cada prueba y no hubo ninguna pérdida
  (0 de 550 pruebas), así que aquí no hace falta reinstalar nada, a diferencia de las líneas.
  Una retrollamada que lance `RecursionError` a profundidad máxima lo propagaría al código
  medido; la de aquí solo hace una operación con conjuntos y no se observó.
- Límites: lo que corre en subprocesos no se mide (las pruebas de `PYTHONHASHSEED` y de
  dependencias ausentes de `test_integracion.py`), igual que en las líneas. Una rama cubierta
  solo ve que se tomó cada salida, no que la prueba compruebe el resultado: por eso cada prueba
  nueva comprueba lo observable. `os.name` hace que `runner.py` tenga una rama solo de Windows
  y otra solo de POSIX; se cubren ambas parcheando `os` en el módulo, no con una ejecución en
  Linux.

## Ramas por módulo

| Módulo | Ramas | Antes | Después | Del compilador |
|---|---:|---:|---:|---:|
| `__init__.py`, `__main__.py`, `interfaces.py` | 0 | - | - | 0 |
| `cli.py` | 49 | 42 (85,7 %) | 48 (98,0 %) | 0 |
| `evtx_reader.py` | 52 | 47 (90,4 %) | 51 (98,1 %) | 2 sin cubrir |
| `labeling.py` | 61 | 56 (91,8 %) | 61 (100 %) | 0 |
| `metrics.py` | 49 | 49 (100 %) | 49 (100 %) | 0 |
| `models.py` | 11 | 11 (100 %) | 11 (100 %) | 0 |
| `pysigma_engine.py` | 91 | 86 (94,5 %) | 91 (100 %) | 0 |
| `report.py` | 122 | 118 (96,7 %) | 122 (100 %) | 0 |
| `runner.py` | 21 | 15 (71,4 %) | 20 (95,2 %) | 0 |
| `sigma_eval.py` | 109 | 97 (89,0 %) | 105 (96,3 %) | 0 |
| `toy.py` | 33 | 32 (97,0 %) | 33 (100 %) | 0 |
| **Total** | **598** | **553 (92,5 %)** | **591 (98,8 %)** | **2** |

«Antes» es la medición con las pruebas del tramo 8 (incluida `test_cobertura.py`); «después»
añade `tests/test_ramas.py`. La columna «del compilador» queda fuera de «Ramas».

## Ramas que se cubrieron

Las 38 ramas nuevas tienen una prueba en `tests/test_ramas.py` de lo observable de esa rama.
Las más relevantes:

- `sigma_eval.py`: valores nulos en `fieldref` y en listas de `null`; campo izquierdo ausente en
  `fieldref`; cadenas `cased` con comodines intermedios; comparación numérica con `inf`/`nan`;
  tramos vacíos en una cadena; `node_key` de `and` y de `or`.
- `cli.py`: un fallo de importación que no es `ImportError` se propaga tal cual y no se traduce a
  «falta una dependencia»; sin muestras huérfanas no hay aviso; `--format json` y `--format md`
  con `--out` escriben solo su fichero; `sys.stdout` que no es `TextIOWrapper` no se reconfigura.
- `labeling.py`: sidecar con `dataset`, `commit` o etiquetas de tipo incorrecto; ficheros de otra
  extensión ignorados al descubrir muestras; más de 10 claves huérfanas se cortan con «(y N más)».
- `evtx_reader.py`: `EventID` nulo; `UserData` sin hijos; fallo de apertura sin mensaje; un error
  que no es de registro (`ZeroDivisionError`) no se esconde como registro saltado.
- `pysigma_engine.py`: regla sin `status`; error de pipeline sin mensaje; un `KeyboardInterrupt`
  en la lectura, en el pipeline y en la compilación aborta la carga (las capturas son de
  `Exception`).
- `report.py`: el resumen de `digest_files` ignora otros sufijos; informe sin exclusiones («-»);
  informe sin `tactic_equivalences`; el motor `toy` nunca imprime la comparación por variante.
- `runner.py`: un error que no es de lectura se propaga; ruta al principio del texto; ruta entre
  comillas con salto de línea; directorio personal sin distinguir mayúsculas solo en Windows y
  directorio personal de 3 caracteres o menos sin enmascarar.
- `toy.py`: regla con UTF-8 inválido se propaga como `UnicodeDecodeError` (un `ValueError`).

## Un error real

`sigma_eval._regex_leaf` solo capturaba `re.error`. RE2 (el motor de validación de pySigma)
acepta patrones que `re` de Python rechaza con `OverflowError` (`a{99999999999}`) o con
`RecursionError` (3000 paréntesis anidados). Con ellos `compile_leaf` lanzaba una excepción que
`pysigma_engine` capturaba en la rama genérica y la regla quedaba excluida como `error_pipeline`
en lugar de `regex_invalido` (la misma clase que `\pL`). No abortaba nada, pero clasificaba mal.
Ahora se capturan las tres y la regla sale `regex_invalido`. Las dos pruebas nuevas
(`test_regex_que_python_no_compila_por_tamano_no_es_error_inesperado`) fallaban antes del arreglo.
El umbral del `RecursionError` depende de la profundidad de pila de quien llama: con un
anidamiento moderado (300–500 niveles) la misma regla podría compilar o salir `regex_invalido`
según el punto de entrada. Con la CLI es determinista, y la prueba usa 3000 niveles. Sin cambio
en el esquema ni en las cifras de `docs/informe-ejemplo.*` ni del informe provisional (ambos
regenerados e idénticos byte a byte).

## Ramas que quedan sin cubrir

Siete de código real y dos del compilador. Ninguna se puede alcanzar con una entrada del
usuario; en las que se pudo, se comprobó empíricamente.

| Fichero:línea | Salida sin ver | Justificación |
|---|---|---|
| `cli.py:222` | `except PackageNotFoundError`: otra excepción | Defensiva: con un nombre no vacío solo saldría otra excepción si los metadatos instalados están corruptos o no se pueden leer (por ejemplo `OSError`), nunca por una entrada del usuario. Los nombres salen de las constantes `ENGINE_PACKAGES` y `READER_PACKAGES`, todas no vacías (con `""` saldría `ValueError`). |
| `evtx_reader.py`, `_to_int` | `except ValueError`: otra excepción | `int(texto, 0)` solo lanza `ValueError`. Se probó con 20.000 textos aleatorios y raros (dígitos Unicode, 5000 dígitos, sustitutos, `\x00`, guiones bajos...): ninguna otra excepción. |
| `sigma_eval.py:232` | `except ValueError` de `ipaddress.ip_address` | Igual: solo `ValueError`, con las mismas entradas. |
| `sigma_eval.py:255` | `except ValueError` de `float(texto)` | Igual: solo `ValueError`, con las mismas entradas (`float("1e999")` da `inf`, no excepción, y lo cubre la prueba de números no finitos). |
| `sigma_eval.py:219` | `except (re.error, OverflowError, RecursionError)`: otra excepción | Solo quedan `MemoryError` y las interrupciones, que deben propagarse. |
| `sigma_eval.py:170` | el filtro `if isinstance(p, str)` del `join` | Inalcanzable: está dentro de la rama `all(isinstance(p, str) for p in parts)`, así que todo `p` es `str`. El filtro solo estrecha el tipo para mypy. |
| `runner.py:105` | `rest` es `None` | Inalcanzable: `_PATH_REST` admite la cadena vacía, así que `match` siempre devuelve un objeto. Lo fija `test_el_resto_de_una_ruta_siempre_casa`: si el patrón dejara de admitir lo vacío, la prueba falla y la rama pasa a necesitar la suya. |
| `evtx_reader.py`, `read` y `_events` | del compilador | `except BaseException` atrapa todo, así que la salida «no coincide» (el `RERAISE` del compilador) no existe. Lo que sí es código, el `raise` si no es `Exception` ni pánico de Rust, está cubierto. |

Las capturas `except Exception` de `pysigma_engine.py` también tienen un «no coincide» posible
(`BaseException` que no es `Exception`, como `KeyboardInterrupt`), y ese caso sí está probado:
ver las pruebas de interrupción.
