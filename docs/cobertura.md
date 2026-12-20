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

Las 30 líneas nuevas tienen una prueba en `tests/test_cobertura.py` que comprueba el
comportamiento de esa rama:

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
