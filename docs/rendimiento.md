# Rendimiento

Banco de rendimiento con datos sintéticos (decisión 41, apartado c): `benchmarks/bench.py`. No
usa datos reales ni EVTX (no hay escritor EVTX), no se ejecuta en la CI y no forma parte de
`scripts/check.*`. Los números valen como orden de magnitud en una máquina concreta, no como
garantía.

```
uv run --frozen --no-sync python benchmarks/bench.py           # completo
uv run --frozen --no-sync python benchmarks/bench.py --quick   # escalones pequeños
```

## Método

- Reglas y eventos se generan en un directorio temporal con una semilla fija: el contenido es el
  mismo en cada ejecución. Solo biblioteca estándar más el propio paquete.
- Cada medida es la **mejor de 3 repeticiones** con `time.perf_counter`. Los tiempos de las series
  A, B, D y E son de `runner.run` (lectura de los ficheros JSON Lines y evaluación) con las reglas
  ya cargadas; la carga de reglas no entra. La serie C es la CLI completa (`sigmabench run`, en el
  mismo proceso, con carga de reglas, digests e informe JSON y Markdown).
- Las reglas de juguete casi nunca disparan (el caso habitual: casi todo es evaluar y descartar).
  Cada una compara `EventID`, `Image|endswith` y `CommandLine|contains`.
- Series:
  - **A.** De 1 a 10⁴ reglas de juguete con 200 eventos fijos.
  - **B.** De 10³ a 10⁵ eventos con 20 reglas de juguete.
  - **C.** La CLI completa, de 10³ a 10⁵ eventos con 10 reglas de juguete.
  - **D.** Campos largos: `CommandLine` de 10 KB, de 100 a 3000 eventos, 20 reglas.
  - **E.** `pysigma-ast` sobre las 8 reglas evaluables de `tests/fixtures/sigma/rules` con eventos
    JSON sintéticos de creación de proceso, de 10³ a 10⁵ eventos.
- Linealidad: para cada par de escalones consecutivos se calcula el exponente
  `k = log(razón de tiempos) / log(razón de tamaños)`. Un tiempo lineal da `k` cerca de 1; los
  escalones pequeños dan `k` menor porque dominan costes fijos (arranque, apertura de ficheros).

## Máquina

Windows 11, Python 3.13.5, 20 núcleos lógicos (el banco usa uno solo). Escritorio, sin otra carga
deliberada; los antivirus y la caché del sistema de ficheros no se controlaron.

## Resultados (ejecución completa)

| Serie | Reglas | Eventos | Tiempo (s) | Eventos/s |
|---|---:|---:|---:|---:|
| A | 1 | 200 | 0,013 | 15052 |
| A | 10 | 200 | 0,040 | 4958 |
| A | 100 | 200 | 0,220 | 909 |
| A | 1000 | 200 | 1,441 | 139 |
| A | 10000 | 200 | 13,493 | 15 |
| B | 20 | 1000 | 0,270 | 3702 |
| B | 20 | 10000 | 2,764 | 3618 |
| B | 20 | 100000 | 26,089 | 3833 |
| C | 10 | 1000 | 0,238 | 4194 |
| C | 10 | 10000 | 1,676 | 5965 |
| C | 10 | 100000 | 15,455 | 6471 |
| D | 20 | 100 | 0,105 | 949 |
| D | 20 | 300 | 0,268 | 1120 |
| D | 20 | 1000 | 0,730 | 1371 |
| D | 20 | 3000 | 1,495 | 2007 |
| E | 8 | 1000 | 0,084 | 11921 |
| E | 8 | 10000 | 0,776 | 12888 |
| E | 8 | 100000 | 5,658 | 17673 |

Razón entre escalones (tamaño x10 salvo en D, x3 o x3,3):

| Serie | Razones de tiempo | Exponente medio |
|---|---|---:|
| A (reglas) | x3,0; x5,5; x6,6; x9,4 | 0,75 |
| B (eventos) | x10,2; x9,4 | 0,99 |
| C (CLI) | x7,0; x9,2 | 0,91 |
| D (campo de 10 KB) | x2,5; x2,7; x2,0 | 0,78 |
| E (pysigma-ast) | x9,2; x7,3 | 0,91 |

## Conclusión

El tiempo crece **de forma aproximadamente lineal** tanto con el número de eventos (B, C, E) como
con el número de reglas (A, con razón x9,4 en el último escalón) y con la longitud de los campos
(D, donde el coste por evento con 10 KB por `CommandLine` y 20 reglas es de 0,5 a 1 ms). Ningún
escalón muestra crecimiento superlineal; los exponentes por debajo de 1 en los escalones pequeños
se explican por costes fijos. Con datos reales no se ha medido nada: el informe provisional tarda
unos 2 minutos en el equipo de referencia (ver [reproducir.md](reproducir.md)).

## Límites

- Son datos sintéticos y reglas de juguete (A a D) o ocho reglas Sigma (E): no representan la
  distribución de las 2528 reglas evaluadas de SigmaHQ ni sus modificadores costosos.
- No se mide la carga de reglas Sigma (pySigma) ni el lector EVTX.
- Una sola máquina, una sola semilla y sin fijar la afinidad ni la frecuencia de la CPU. La mejor
  de 3 repeticiones oculta la variabilidad.
- Los casos patológicos (expresiones regulares catastróficas en `re`, `fieldref` entre listas
  largas) **no** son lineales y no los cubre este banco: ver [robustez.md](robustez.md).
- La ejecución completa tardó unos 18 minutos en total (1086 s); la mayor parte no es medida, sino
  generar y escribir los ficheros sintéticos (10⁴ ficheros de regla y hasta 10⁵ eventos). Es más
  de lo previsto; `--quick` acaba en unos 25 s.
