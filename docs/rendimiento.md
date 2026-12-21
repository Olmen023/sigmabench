# Rendimiento

Banco de rendimiento con datos sintéticos (decisión 41, apartado c): `benchmarks/bench.py`. No
usa datos reales ni EVTX (no hay escritor EVTX), no se ejecuta en la CI ni en `scripts/check.*`
(solo se le pasa ruff). Los números valen como orden de magnitud en una máquina concreta, no como
garantía.

```
uv run --frozen --no-sync python benchmarks/bench.py           # completo
uv run --frozen --no-sync python benchmarks/bench.py --quick   # escalones pequeños
```

## Método

- Reglas y eventos se generan en un directorio temporal con una semilla fija: el contenido es el
  mismo en cada ejecución. Solo biblioteca estándar más el propio paquete.
- Antes de cronometrar, una pasada fuera del cronómetro comprueba que ninguna muestra acaba con
  `error` y que se leen todos los eventos (`runner.run` convierte un fichero ilegible en `error`
  sin abortar, y si no se comprobara se mediría el camino de error). En la serie C se comprueba
  además que la CLI escribe `report.json`.
- Cada medida es la **mejor de 3 repeticiones** con `time.perf_counter`.
  - Series A, B, D, E y F: miden `runner.run` (lectura de los ficheros JSON Lines y evaluación)
    con las reglas ya cargadas. La carga de reglas no entra.
  - Serie C: mide la CLI completa (`sigmabench run`) en el mismo proceso, con la carga de reglas,
    los digests y el informe JSON y Markdown.
- Las reglas de juguete **nunca disparan**, que es el caso habitual: casi todo es evaluar y
  descartar. Cada una compara primero `CommandLine|contains`, y después `EventID` e
  `Image|endswith`. El motor de juguete corta en el primer fallo, así que **cada regla recorre
  siempre el campo `CommandLine` entero**.
- Series:
  - **A.** De 1 a 10⁴ reglas de juguete, con 200 eventos fijos.
  - **B.** De 10³ a 10⁵ eventos, con 20 reglas de juguete.
  - **C.** La CLI completa, de 10³ a 10⁵ eventos, con 10 reglas de juguete.
  - **D.** `CommandLine` de 10 KB, de 100 a 3000 eventos, con 20 reglas.
  - **F.** Longitud de `CommandLine` creciente (1, 10 y 100 KB), con 300 eventos y 20 reglas.
  - **E.** `pysigma-ast` sobre las 8 reglas evaluables de `tests/fixtures/sigma/rules`, con
    eventos JSON sintéticos de creación de proceso, de 10³ a 10⁵ eventos.
    - Depende de los fixtures de las pruebas: si cambian, cambia la serie.
    - Con el prefiltro por logsource, cada evento solo se evalúa contra las reglas de su grupo,
      no contra las 8.
- Linealidad: para cada par de escalones consecutivos se calcula el exponente
  `k = log(razón de tiempos) / log(razón de tamaños)`.
  - Un tiempo lineal da `k` cerca de 1.
  - El veredicto que imprime el banco usa el **último** escalón, porque en los pequeños dominan
    los costes fijos y una media taparía un final superlineal.
  - El banco solo imprime: no falla.

## Máquina

Windows 11, Python 3.13.5 y 20 núcleos lógicos, de los que el banco usa uno solo. Equipo de
escritorio en reposo; no se controlaron el antivirus ni la caché del sistema de ficheros.

## Resultados (ejecución completa del 2026-12-21, 419 s en total)

| Serie | Reglas | Eventos | Tamaño | Tiempo (s) | Eventos/s |
|---|---:|---:|---|---:|---:|
| A | 1 | 200 | 1 regla | 0,0045 | 44327 |
| A | 10 | 200 | 10 reglas | 0,0132 | 15134 |
| A | 100 | 200 | 100 reglas | 0,0516 | 3879 |
| A | 1000 | 200 | 1000 reglas | 0,561 | 357 |
| A | 10000 | 200 | 10⁴ reglas | 5,346 | 37 |
| B | 20 | 1000 | | 0,0554 | 18051 |
| B | 20 | 10000 | | 0,536 | 18674 |
| B | 20 | 100000 | | 6,215 | 16091 |
| C | 10 | 1000 | | 0,106 | 9415 |
| C | 10 | 10000 | | 0,381 | 26218 |
| C | 10 | 100000 | | 3,440 | 29067 |
| D | 20 | 100 | 10 KB | 0,0469 | 2133 |
| D | 20 | 300 | 10 KB | 0,145 | 2075 |
| D | 20 | 1000 | 10 KB | 0,494 | 2026 |
| D | 20 | 3000 | 10 KB | 1,411 | 2126 |
| F | 20 | 300 | 1 KB | 0,0349 | 8585 |
| F | 20 | 300 | 10 KB | 0,142 | 2114 |
| F | 20 | 300 | 100 KB | 1,304 | 230 |
| E | 8 | 1000 | | 0,0360 | 27803 |
| E | 8 | 10000 | | 0,306 | 32723 |
| E | 8 | 100000 | | 2,373 | 42150 |

Exponente `k` de cada escalón (el tamaño crece x10 en todas las series salvo en D, donde crece
x3 o x3,3):

| Serie | Exponentes | Último |
|---|---|---:|
| A (reglas) | 0,47; 0,59; 1,04 | 0,98 |
| B (eventos) | 0,99 | 1,06 |
| C (CLI) | 0,56 | 0,96 |
| D (eventos con 10 KB) | 1,03; 1,02 | 0,96 |
| F (longitud del campo) | 0,61 | 0,96 |
| E (pysigma-ast) | 0,93 | 0,89 |

## Conclusión

En los escalones grandes el tiempo crece **de forma aproximadamente lineal** con:
- el número de reglas (A);
- el número de eventos (B, C, D y E);
- la longitud del campo que se recorre (F).

Ningún último escalón pasa de `k` = 1,06.

Los exponentes bajos de los primeros escalones de A, C y F se deben a los costes fijos de cada
pasada: abrir y leer los ficheros y, en C, cargar las reglas y escribir el informe. Esos costes
pesan mucho cuando el trabajo es pequeño.

En E el coste por evento baja algo al crecer: de 27 800 a 42 150 eventos/s. No se ha
investigado; no cambia la conclusión.

No hay banco con datos reales. La ejecución real (el informe provisional) tarda unos 2 minutos en
el equipo de referencia (ver [reproducir.md](reproducir.md)).

## Límites

- Son datos sintéticos, con reglas de juguete (A a D y F) o con ocho reglas Sigma (E). No
  representan la distribución de las 2528 reglas evaluadas de SigmaHQ ni sus modificadores
  costosos.
- No se mide la carga de reglas Sigma (pySigma) ni el lector EVTX.
- Es una sola máquina, con una sola semilla y sin fijar la afinidad ni la frecuencia de la CPU.
  Además, quedarse con la mejor de 3 repeticiones oculta la variabilidad.
- Una primera ejecución (2026-12-20) se hizo con la máquina cargada por otra tarea y salió de 2 a
  5 veces más lenta. Además, aquella versión del banco nunca recorría el campo largo. Se ha
  descartado.
- Los casos patológicos (expresiones regulares catastróficas en `re`, `fieldref` entre listas
  largas) **no** son lineales y este banco no los cubre: ver [robustez.md](robustez.md).
- La ejecución completa tarda unos 7 minutos; la mayor parte es generar y escribir los ficheros
  sintéticos (10⁴ ficheros de regla y hasta 10⁵ eventos). `--quick` acaba en unos 25 s.
