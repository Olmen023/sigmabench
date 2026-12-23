# Decisiones y dudas abiertas

## Decisiones del primer tramo

1. **Fixtures en JSON, no YAML.** El evaluador de juguete lee reglas JSON; no pretende ser Sigma ni
   necesita una librería YAML.
2. **Técnica y táctica se puntúan por separado**, y una muestra con técnicas se compara solo por
   técnica. Evita premiar una regla por acertar la táctica con otra técnica.
3. **Padre/hijo casan; hermanas no.** `T1059` casa con `T1059.001`, pero `T1059.001` no con `.003`.
4. **`off_target` en vez de «falso positivo».** Sin corpus benigno el nombre honesto es otro.
5. **Informe determinista**: sin fecha ni rutas absolutas, con huellas de entradas.
6. **Un fichero ilegible no aborta**: queda con `error` (sin rutas absolutas), cuenta en su etiqueta
   como no detectado y se lista en el informe.
7. **Licencia MIT** del código; el conjunto de datos (GPL-3.0) y las reglas (DRL 1.1) no se
   redistribuyen.

## Decisiones del 2026-12-19

1. **Puntuación por táctica ahora; por técnica vía sidecar.** 261 de 278 ficheros de
   EVTX-ATTACK-SAMPLES tienen táctica por ruta; la técnica se etiqueta a mano en un sidecar,
   propuesto por un agente y firmado (el commit que pasa `status` a `frozen`) solo por el
   mantenedor. Así ninguna etiqueta de técnica llega al informe oficial sin revisión humana.
2. **Cualquier sidecar sustituye a la ruta.** Tanto `draft` como `frozen` sustituyen a las
   etiquetas por ruta; solo un sidecar `frozen` da un resultado oficial. Una sola fuente de verdad
   por muestra, con huella
   SHA-256 de los bytes del fichero (`.gitattributes` evita que los saltos de línea la cambien).
3. **Evaluador propio sobre el AST de pySigma, no backend SQLite.** Más control sobre los
   modificadores y sin volcar los eventos a tablas; con los pipelines `sysmon` y `windows`.
4. **`evtx` solo como rueda binaria** (`no-build-package`): no se compila código nativo
   al instalar. La versión elegida era 0.18.0, pero se publicó después del corte de
   `exclude-newer` (ver decisión 14).
5. **Sin tasa de falsos positivos**: `benign_corpus` es `null` en el informe. Sin corpus benigno
   cualquier cifra de FP sería inventada.
6. **Python >=3.13** (y `ruff` con objetivo `py313`).
7. **Informe de ejemplo solo con los fixtures de juguete** (`docs/informe-ejemplo.*`); el informe
   real espera a las etiquetas congeladas.
8. **Reglas: un único `sigma_all_rules.zip` de la release SigmaHQ r2026-07-01**, superconjunto
   guardado fuera del repositorio con su SHA-256; `core`/`core+` se reconstruyen filtrando por
   `status` y `level`. El informe deberá desglosar por `status`/`level` cuando exista el motor real.
   Corrección del 2026-12-19, comprobada sobre el zip extraído: «all rules» no es todo el
   repositorio de SigmaHQ. Trae solo `rules/` y `rules-emerging-threats/`, con nivel medium o
   superior y estados stable/test/experimental. No trae `low`/`informational`,
   `rules-threat-hunting`, `rules-placeholder` ni `deprecated`. Es el superconjunto de los
   paquetes `core*` de la release, no de todas las reglas.
9. **`off_target_rate = off_target / off_target_opportunities`**: el denominador cuenta las
   muestras donde un disparo sería off_target, como en una tasa de falsos positivos, y no depende
   de cuántas muestras tenga cada etiqueta. No es una tasa de FP (ver `diseno.md`).
10. **El crédito por etiqueta exige que la regla la declare y que `rule_matches_sample` sea
    `True`**; una regla de otra técnica no puntúa por la táctica compartida.
11. **Las muestras con error cuentan en su etiqueta** (`samples_errored`): la etiqueta sigue en el
    denominador de cobertura como no detectada, no desaparece.
12. **Las claves huérfanas del sidecar son un error** (código de salida 2): una errata en una ruta
    dejaría una muestra sin etiquetar sin que nadie se enterase. Las muestras ausentes del sidecar
    solo avisan.
13. **Esquema del informe 2.0**, por el cambio de `scorable_samples` a `off_target_opportunities` y
    la sustitución de las etiquetas.
14. **El corte `exclude-newer = 2026-12-05` manda, sin excepciones por paquete**: `evtx==0.15.0`
    y `pysigma` 2.3.0 (`>=2.3,<3`), las últimas publicadas antes del corte. Una rueda binaria
    opaca con días de vida es justo lo que la cuarentena protege. Se subirá a versiones nuevas en
    un cambio aparte, cuando avance el corte, revisando el changelog y repitiendo las pruebas.

15. **Informes escritos siempre con LF** (ficheros y salida estándar), para que sean idénticos
    en todos los sistemas.

## Decisiones del 2026-12-19 (tramo 2: lector, evaluador e informe real)

16. **Evento aplanado del lector EVTX.** Claves planas de System: `EventID`, `Level`, `Task`
    (siempre `int`, aunque venga con `Qualifiers`), `Channel`, `Provider_Name`, `Computer`,
    `EventRecordID`. Cada `<Data Name=X>` de EventData da la clave `X`; los `Data` sin nombre van
    en lista bajo `Data`; un nombre repetido da lista; `UserData` aporta las hojas de su primer
    hijo. Si una clave de EventData/UserData choca con una de esas 7 de System, gana System y la
    otra se guarda como `EventData.X`. Un `<Data/>` vacío (`None`) pasa a `""`; el resto se deja
    tal cual (str/int/bool). No se trocea `Hashes` ni se añaden campos hasta que una regla los pida.
17. **Registros corruptos.** Fichero que no se abre -> `ValueError` (muestra con error). Registros
    sueltos que fallan -> se saltan y se cuentan (`records_skipped` por muestra y en el resumen);
    la muestra no es error pero se lista como parcial. Si fallan todos -> `ValueError`. 0 registros
    y 0 fallos es válido (salvo EVTX corrupto, decisión 45). El lector itera con `next()` manual
    dentro de `try`, con tope de fallos consecutivos, y convierte las excepciones propias de la librería en `ValueError`; el runner no
    amplía su `except`. Ningún texto de error lleva rutas absolutas.
18. **Alcance de reglas.** Se cargan todas y solo se evalúan las de `logsource.product: windows`.
    Las demás se excluyen con motivo y se listan (id y motivo) en el informe: producto distinto o
    ausente, error de parseo, correlación/agregación, modificador o nodo no soportado,
    `keywords`, `status` deprecated/unsupported, placeholders (`|expand`), id duplicado,
    `logsource_sin_mapeo`. Una regla que falla no aborta. `rule_id` es el `id` UUID de Sigma.
    `rules_available` y los denominadores por etiqueta cuentan solo reglas evaluadas. Se desglosa
    por carpeta de origen, `status` y `level`.
19. **Semántica del evaluador (Sigma estándar).** Texto sin distinguir mayúsculas salvo
    `cased`/`re`; comodines `*` y `?` (con `*` cruzando saltos de línea); sin comodines, cadena
    completa; números como texto salvo `gt/gte/lt/lte`; campo ausente: toda comparación positiva
    es falsa (y bajo `not`, verdadera); `null` casa con ausente o `""`, `''` solo con `""`; valor
    lista: casa si casa algún elemento; `re` con `re.search` (patrón que no compila -> regla
    excluida); `cidr` con `ipaddress` (valor no IP no casa); `exists`; `fieldref`.
    Keywords (valores sin campo) -> excluida (`keywords`): EVTX no trae el mensaje renderizado.
    Lo no soportado se excluye con motivo, nunca se convierte en un falso «no dispara». Un test por
    modificador con reglas escritas a mano.
20. **Dos variantes de pipeline por regla.** A = `sysmon_pipeline()` + `windows_logsource_pipeline()`;
    B = `windows_audit_pipeline()` + `windows_logsource_pipeline()` (mapea process_creation a 4688
    y registry a 4657). La regla dispara si casa alguna variante (unión de eventos, sin contar
    doble) y el informe desglosa disparos por variante; si B no transforma, se descarta B, no la
    regla. Si ningún pipeline añade condición sobre `Channel`/`EventID`, la regla se excluye por
    `logsource_sin_mapeo`. Límite: 4688 no trae `ParentCommandLine`, `Hashes`, `OriginalFileName`
    ni `IntegrityLevel`, así que en B los filtros `not` sobre esos campos no filtran y B sobredispara,
    como en un SIEM real.
21. **Informe real provisional por táctica**, sin sidecar, en
    `docs/resultados/2026-12-19-tacticas-provisional.{json,md}`. Enmienda la decisión 7: existe
    pero es PROVISIONAL, no oficial, y el README no lo cita como resultado. `engine` y `reader`
    siguen siendo cadenas (`"pysigma-ast"`, `"evtx"`); las versiones van en `inputs.versions`.
    Se añaden `inputs.rules_excluded`, `summary.records_skipped` y la atribución (DRL 1.1, con
    enlace a la release de SigmaHQ; GPL-3.0 del conjunto). Solo ids/títulos de regla, rutas
    relativas y recuentos, nunca contenido de eventos.
22. **Borrador del sidecar de técnicas** en `labels/evtx-attack-samples.labels.json` (`draft`), con
    técnica y táctica para las 278 rutas, y `labels/evtx-attack-samples.evidencia.md` con técnica,
    confianza y razón por fichero. Fichero dudoso -> solo la táctica de la ruta; lista vacía solo
    para los que no tienen táctica. Subtécnica solo con evidencia. Prohibido etiquetar según qué
    reglas Sigma disparan (sería circular); sí se puede mirar el contenido del evento, citándolo.
    Con técnicas se compara solo por técnica, así que sus cifras por táctica no son comparables con
    las del informe provisional.
23. **`--inputs-meta <json>` opcional** con lista blanca: `rules_release`, `rules_zip_sha256`
    (64 hex), `dataset_commit` (40 hex). Clave desconocida o formato inválido -> salida 2; si hay
    sidecar y su commit difiere -> salida 2. Son valores declarados, no verificados; lo verificado
    sigue siendo `rules_digest_sha256`. (Ampliada por la 31 con `rules_commit`.)
24. **Un solo proceso con prefiltro por logsource**: la condición de `Channel`/`EventID` de cada
    grupo se evalúa una vez por evento y solo se recorren las reglas de ese grupo; los regex se
    compilan al cargar. Un test compara contra la evaluación sin prefiltro. Progreso por stderr y
    dos ejecuciones seguidas idénticas byte a byte como comprobación de cierre.

25. **Nombre público `sigmabench`** (elegido por el mantenedor). Se renombra todo: distribución
    (`name` en pyproject), paquete importable (`src/sigmabench`), comando de consola
    (`sigmabench`), `tool.name` del informe y textos. Sin alias del nombre antiguo: no hay release
    ni usuarios. El esquema sigue en 2.0: solo cambia el valor de un campo, no la estructura.
    Antes del primer release hay que comprobar que `sigmabench` está libre en PyPI.

26. **Equivalencia de tácticas tras la división de Defense Evasion en ATT&CK.** Las reglas de
    SigmaHQ r2026-07-01 usan `attack.stealth` y `attack.defense-impairment` en lugar de
    `attack.defense-evasion`. Se añaden ambas a `TACTICS` y una tabla explícita y simétrica, en un
    único sitio de `labeling.py`: `defense-evasion` <-> {`stealth`, `defense-impairment`}. Una
    muestra de la carpeta «Defense Evasion» casa con reglas de cualquiera de las dos; una regla
    antigua `defense-evasion` casa con muestras de las tres. El informe muestra la etiqueta de la
    muestra y vuelca la tabla aplicada en sus metadatos; la cobertura de `defense-evasion` es la
    unión de dos tácticas y no es comparable con informes sin esa tabla. Reetiquetar esas 36
    muestras por fichero queda como refinamiento opcional vía sidecar.
27. **`.gitattributes`: `docs/resultados/** text eol=lf` y `docs/informe-ejemplo.* text eol=lf`**,
    para que los informes versionados conserven LF tras un checkout en Windows y coincidan byte a
    byte con lo que escribe la CLI.

28. **Si la variante A falla en el pipeline y B se construye, la regla se evalúa solo con B**, en
    modo degradado, y queda en `variant_a_failed` (lista de ids y recuento visibles en el
    informe). Es simétrico con el descarte de B y no sesga la cobertura por un fallo de la
    herramienta. `error_pipeline` queda para cuando fallan las dos variantes. Una prueba fuerza el
    fallo de A.

29. **Fallos por variante, simétricos (matiza la 28).**
    - Si B falla con error de pipeline o al compilar (`SigmaError`, `Unsupported` o una excepción
      inesperada) y A es válida, la regla sigue con A y queda en `variant_b_failed`, con ids,
      recuento y tipo de error por id, visible en el informe.
    - Simétricamente, si falla A y B es válida, la regla queda en `variant_a_failed` y se evalúa
      con B.
    - «B no transforma» (decisión 20) es un descarte normal y no entra en esa lista.
    - Si no queda ninguna variante evaluable, se excluye la regla con el motivo de A, si lo tiene
      (`no_soportado`, etc.). Si no, con `error_pipeline`, que significa «no queda ninguna
      variante evaluable, al menos una falló y A no tiene motivo propio» (incluye el caso de A
      sin mapeo y B con `no_soportado`). Cuando la regla se excluye entera, las listas de
      variantes quedan vacías y solo cuenta el motivo de exclusión.
    - Los motivos de la decisión 18 incluyen también `error_pipeline` y `filtro`.
30. **Dependencias opcionales ausentes.** El `ImportError` se captura solo alrededor de la
    importación diferida del motor o del lector, y solo si la raíz de `e.name` es exactamente `sigma` o `evtx` (así un
    `sigmabench.*` ausente no se confunde con una dependencia sin instalar). Entonces
    sale `error: falta <módulo> (instala las dependencias: uv sync)` por stderr, con código 2.
    Cualquier otro `ImportError` se relanza para no tapar errores propios.

## Decisiones del 2026-12-19 (tramo 3: atribución y publicabilidad)

31. **Atribución DRL 1.1.** El zip de la release no trae el texto de la licencia; se leyó en el
    repositorio público `SigmaHQ/Detection-Rule-License`. Al usar las reglas sobre datos, los
    mensajes basados en sus coincidencias deben conservar el autor (campo `author`). Por eso:
    - Toda regla citada en el informe (las que disparan, las de variante fallida y las excluidas
      del JSON) lleva `author` tal como lo entrega pySigma, o `null` si la regla no lo trae.
      pySigma quita los caracteres de control, así que el escape de saltos de línea se prueba con
      una prueba unitaria.
    - También lleva un enlace a su ruta en la release, fijado por commit:
      `https://github.com/SigmaHQ/sigma/blob/<rules_commit>/<ruta codificada>`.
    - `rules_commit` (40 hex) entra en la lista blanca de `--inputs-meta`. Sin él no hay enlace,
      solo la ruta relativa. El tag `r2026-07-01` apunta al commit
      `552f3fee420ef232a8e5790c4fae591847e32347` (comprobado en la API pública de GitHub; coincide
      con el `version.txt` del zip).
    - En el Markdown se escapan `|` y los saltos de línea.
    - Sube el esquema a 2.1, porque el cambio es aditivo.
    - Estos nombres de autor son atribución exigida por la licencia: es una excepción explícita a
      la regla «sin nombres de personas» del repositorio. Cubre nombres y alias, nunca correos
      (decisión 34).
32. **Mínimo para que sea publicable (sin publicar).**
    - README principal en inglés, con enlaces a los docs en español, ejemplo reproducible con los
      fixtures, sección de atribuciones (DRL, GPL-3.0 del conjunto con su commit, licencia de
      `labels/`) y una nota de seguridad: la herramienta parsea EVTX y YAML no confiables.
    - CONTRIBUTING y CHANGELOG 0.1.0 breves.
    - `pyproject` con `license = "MIT"` (SPDX) y `license-files`, más los classifiers. Sin
      `[project.urls]` hasta que el nombre del repositorio sea definitivo.
    - `scripts/check.ps1` y `scripts/check.sh` como CI local. `.github/workflows/ci.yml` llama a
      esos scripts, con matriz ubuntu/windows, `permissions: contents: read`, acciones fijadas por
      SHA y versión de uv fijada.
    - Verificar `uv build` (contenido del sdist y la rueda) e instalarlo en un entorno limpio para
      ejecutar el ejemplo de juguete.
    - `docs/dependencias-propuestas.md` pasa a `docs/dependencias.md` (hecho).
    - Las etiquetas de `labels/` se publican con licencia MIT, igual que el código: son trabajo
      propio que solo cita rutas del conjunto, sin copiar sus eventos.
    - El SHA de las acciones del CI queda como `TODO` en el workflow, porque sin red no se puede
      consultar; hay que fijarlo antes del primer push.
33. **Contenido de eventos en `labels/evtx-attack-samples.evidencia.md`.** Se revisa para quitar
    usuarios, equipos o textos del conjunto (GPL-3.0) que no hagan falta, dejando solo el campo y
    un valor mínimo o una paráfrasis.

## Decisiones del 2026-12-19 (tramo 3: revisión y datos personales)

34. **Sin correos en los informes.** Regla del mantenedor: no se publica ningún dato personal.
    Esto anula la propuesta de conservar `author` íntegro. La excepción de atribución cubre
    nombres y alias de autores, nunca correos. Los correos se eliminan al cargar la regla
    (`clean_author`) y no se conserva el original en ningún campo. Para quitarlos se aplica la
    regex `(?:mailto:)?<?[\w.+-]+@[\w-]+(?:\.[\w-]+)+>?`, que no toca un «@alias» suelto.
    Después se borran los paréntesis vacíos, se normalizan espacios y comas, y «(@alias)» queda
    como «@alias». Si el campo queda vacío, el autor es `null` en el JSON y «-» en el Markdown.
    El booleano `author_email_omitted` indica si se quitó algo. La atribución que pide la
    DRL 1.1 la completa el enlace fijado por commit, que lleva al campo íntegro en SigmaHQ.
    En r2026-07-01 había 3 reglas afectadas. Una prueba impide que los informes de `docs/`
    lleven correos; los nombres de fichero `.evtx` del conjunto no cuentan. El historial no
    tenía correos de terceros: la primera versión del informe aún no llevaba `author`.
35. **Menores de la revisión Opus del tramo 3.**
    - Con `rules_commit` y un motor real, `--rules` tiene que ser la raíz de la release: rutas que
      empiezan por `rules/` o `rules-*/`, pero no por `rules*/rules*/`. Si no, salida 2.
    - El CI fija Python 3.13 en `setup-uv`, ejecuta `push` solo en `main` y tiene
      `timeout-minutes: 20`.
    - En las celdas del Markdown se escapa `\` antes que `|`.
    - Queda pendiente cotejar `rules_commit` con `<rules>/version.txt`: antes hay que confirmar su
      formato, porque un código 2 falso bloquearía usos legítimos.

## Decisiones del 2026-12-19 (tramo 4: solidez del evaluador)

36. **Tramo 4: solidez del evaluador, sin datos nuevos.** Se hace sin red, sin dependencias nuevas
    y sin decisiones del mantenedor.
    - (a) Mutación manual guiada de `sigma_eval.py` y de la unión de variantes (al menos 20
      mutantes). Cada mutante que sobreviva queda con una prueba que lo mata o con su equivalencia
      justificada. El registro va en `docs/mutaciones.md`, que se versiona: no en
      `docs/revision/`, que queda fuera del repo.
    - (b) El Markdown añade una «Comparación por variante» (solo A, solo B o ambas), derivada de
      `rules[].variants`. El esquema sigue en 2.1.
    - (c) `docs/metodologia.md`: cada afirmación cita su decisión y el README la enlaza.
    - No se tocan `labels/` ni `docs/resultados/`. Si aparece un error que altere cifras, se
      documenta y el informe se regenera con fecha nueva, sin sobrescribir el anterior.

## Decisiones del 2026-12-20 (tramo 5: mutación de métricas, etiquetas y lector)

37. **Tramo 5: segunda tanda de mutación, sobre el cálculo de cifras.** Lo decide el
    orquestador, con el criterio de la 36.
    - Al menos 30 mutantes manuales sobre `metrics.py` (casamiento, equivalencia de tácticas,
      `off_target` y su denominador, tasas, `null` con denominador 0), `labeling.py` (etiquetas
      por ruta y por sidecar, validación del sidecar) y `evtx_reader.py` (registros corruptos,
      `records_skipped`).
    - Cada superviviente queda con una prueba que lo mata o con su equivalencia justificada. El
      registro se añade a `docs/mutaciones.md` como ronda 3.
    - No se cambia el comportamiento. Si aparece un error real, se documenta y se para sin
      corregirlo: corregirlo cambiaría cifras.
    - Sin tocar `labels/`, `docs/resultados/` ni el esquema.

38. **Tramo 6: ronda 4 de mutación, sobre la cadena de entrada y salida.** Lo decide el
    orquestador, con el mismo criterio que la 37. Al menos 30 mutantes repartidos así:
    - `runner.py`: orden, errores por muestra, `records_skipped`, progreso;
    - `cli.py`: lista blanca y formatos de `--inputs-meta`, el cotejo con el sidecar, códigos de
      salida y la importación acotada (decisión 30);
    - `report.py`: Markdown, atribución, `check_rules_root`, cabecera PROVISIONAL, orden y LF;
    - `pysigma_engine.py`: cascada de motivos de exclusión, prefiltro por logsource y ruta
      relativa.

    Las condiciones de la 37 siguen igual: no se cambia `src/` y un error real se documenta y
    detiene el tramo.

39. **Tramo 7: auditoría de robustez frente a entradas maliciosas.** Lo decide el orquestador,
    a propuesta del coordinador. Tras el coste cuadrático de `clean_author`, se buscan costes
    superlineales, ReDoS y recursión profunda en todo lo que lee entrada no confiable: YAML de
    reglas, EVTX y JSON de juguete, sidecar, `--inputs-meta`, regex propias y regex de las reglas
    (`re`, comodines).
    - Cada caso lleva una prueba con límite de tiempo holgado (sin falsos positivos en CI).
    - Si el riesgo es real: primero la prueba que falla y luego el arreglo mínimo, sin cambiar
      cifras con datos reales; si las cambiara, se para y se documenta.
    - Los riesgos inherentes que no se pueden cerrar sin dependencias nuevas (por ejemplo, el ReDoS
      de una regex escrita por el autor de la regla, que Python no puede interrumpir) se
      documentan en la nota de seguridad del README y en `docs/metodologia.md`.
    - El registro va en `docs/robustez.md`.

40. **Tramo 8: reproducibilidad, cobertura de líneas y coherencia de la documentación.** Lo
    decide el orquestador. No hay herramienta de cobertura en el lock y no se descarga ninguna, así
    que la cobertura de líneas se mide con el módulo `trace` de la biblioteca estándar, con
    scripts en `out/`.
    - (a) **Reproducibilidad:** pruebas de que el informe es idéntico byte a byte aunque cambien
      el orden en que el sistema de ficheros devuelve las entradas, el directorio de trabajo, la
      zona horaria, la configuración regional, `PYTHONHASHSEED` y la forma de la ruta de entrada
      (relativa, absoluta o con `..`).
    - (b) **Cobertura:** las líneas de `src/` que ninguna prueba ejecuta reciben una prueba o una
      justificación, registradas en `docs/cobertura.md`.
    - (c) **Coherencia:** se audita el README, `diseno.md`, `metodologia.md`, `robustez.md`,
      CONTRIBUTING y CHANGELOG frente al código y se corrige lo desfasado. El CHANGELOG recoge los
      tramos 4 a 8 en «Unreleased».
    - Sin cambios de esquema ni de cifras. Si alguna prueba destapa un fallo real, se arregla
      primero con una prueba que falle y luego con el cambio mínimo, sin cambiar los resultados
      con datos reales.

## Decisiones del 2026-12-20 (tramo 9)

41. **Tramo 9: propiedades, mutación del motor de juguete, rendimiento y guía de reproducción.**
    Lo decide el orquestador a petición del coordinador.
    - (a) Pruebas de propiedades con la biblioteca estándar: `random` con semilla fija, sin
      hypothesis. Cubren el evaluador, las métricas, `clean_author` y el informe.
    - (b) Ronda 5 de mutación sobre `toy.py`, el único módulo con lógica que no ha pasado ninguna
      ronda.
    - (c) Banco de rendimiento con muestras sintéticas grandes, generadas en el momento y sin datos
      reales: `benchmarks/bench.py` y los resultados en `docs/rendimiento.md`. No entra en la CI.
    - (d) `docs/reproducir.md`: guía paso a paso para reproducir el informe provisional desde cero
      (zip de reglas con su SHA-256, commit del conjunto, `--inputs-meta`, comparación byte a byte).
    - Sin cambios de esquema ni de cifras; un error real se arregla con una prueba que falle
      primero.

**Estado del tramo 9 al parar (2026-12-20, 23:00, por orden del mantenedor): commit WIP, SIN
revisión Opus.**
- (c) y (d) están terminados por su programador: `benchmarks/bench.py`, `docs/rendimiento.md`,
  `docs/reproducir.md` y los enlaces del README y de la metodología. Falta la revisión.
- (a) y (b) quedaron a medias, porque se paró al programador. El trabajo está en
  `tests/test_propiedades.py`, que no pasa ruff, y en `tests/test_toy.py`. Hay además un cambio
  en `clean_author` (`models.py`): por lo que se ve, una prueba de propiedades encontró que
  quitar un correo podía juntar dos mitades en otro correo nuevo, y el cambio lo evita. No está
  verificado ni revisado. `toy.py` se devolvió a HEAD porque quedaron aplicados dos mutantes de
  la ronda 5. La ronda 5 no está registrada.
- Para retomarlo: confirmar que el cambio de `clean_author` corrige un error real (con su prueba
  que falla antes) y que los informes no cambian; terminar o recortar `test_propiedades.py`;
  hacer la ronda 5 sobre `toy.py`; pasar ruff, mypy y pytest; revisión Opus y commit definitivo.

**Retomado el 2026-12-21 (13:48–14:30, un solo subagente):**
- **`clean_author`: error real confirmado.** En la versión de `f454102`,
  `x@<persona@ejemplo.org>ejemplo.org` daba `x@ejemplo.org`, es decir, dejaba un correo en el
  informe. Hay dos casos nuevos en `tests/test_integracion.py` que fallan con la versión
  anterior y pasan con la nueva.
- **`toy.py`: de los dos cambios que había, uno era un error real y el otro un mutante.**
  - El error real: JSONL separado con `splitlines`, que corta en U+2028, U+2029 y U+0085 dentro
    de cadenas JSON válidas. Se arregla separando solo por `\n` y lo cubre
    `test_jsonl_separa_solo_por_salto_de_linea`.
  - El mutante: `_opt_str`. Una prueba de la ronda 5 lo mata y queda revertido.
- **Los informes no cambian:** `docs/informe-ejemplo.*` y el JSON provisional, regenerados con
  los dos arreglos, salen idénticos byte a byte.
- **`tests/test_propiedades.py`** ya pasa ruff, mypy y pytest. Ninguna propiedad tarda más de
  1,2 s.
- **Ronda 5 sin terminar:** 34 mutantes en `toy.py`. En la primera etapa murieron 12 y la
  segunda solo comprobó 5. Faltan por comprobar K19 a K47 frente a las pruebas nuevas de
  `test_toy.py`, y K18 («author sin pasar a texto») sigue vivo. Los datos están en
  `out/mutantes7-*.json` y `out/mutar7*.log`, que no se publican. `docs/mutaciones.md` todavía
  no tiene la ronda 5.
- **Banco y guía (c y d): la revisión Opus encontró un error y varios medios, ya aplicados.**
  - El error: las reglas de juguete cortaban en `Image|endswith` y no llegaban a recorrer nunca
    el campo largo.
  - Los medios:
    - el veredicto «lineal» salía de la media de los exponentes;
    - el resultado de `run` no se comprobaba, de modo que se podía cronometrar el camino de
      error;
    - la ejecución completa de la primera tabla se hizo con la máquina cargada.
  - Lo aplicado:
    - `CommandLine|contains` primero;
    - `checked_run` fuera del cronómetro;
    - el veredicto por el último escalón;
    - la serie F, con la longitud del campo creciente;
    - la tabla, rehecha en reposo (419 s);
    - los menores de redacción en `rendimiento.md` y `reproducir.md`, este último con
      `uv sync --frozen --python 3.13.5`.
  - Segunda revisión Opus de estos arreglos y de los dos de `src/`: sin errores. Dio dos
    hallazgos, ya aplicados:
    - la serie C no hacía la pasada `checked_run`;
    - un `ImportError` de una versión incompatible de pySigma se tomaba como dependencia
      ausente.
- **Al parar (14:25):**
  - commit WIP;
  - todas las comprobaciones en verde (499 pruebas, mypy y ruff);
  - informes idénticos byte a byte.
- **Lo que falta para cerrar el tramo 9:**
  - terminar la ronda 5 (K18 a K47) y escribirla en `docs/mutaciones.md`;
  - una revisión Opus propia de `tests/test_propiedades.py` y de las pruebas de la ronda 5 en
    `tests/test_toy.py`, que todavía no las ha revisado nadie;
  - después, el commit definitivo.

**Cierre del tramo 9 (2026-12-21).**
- **Ronda 5 completa:** 47 mutantes. Murieron 44 (K18 incluido), K40 y K41 se matan endureciendo
  `test_robustez.py` y K05 es equivalente (`docs/mutaciones.md`, ronda 5).
- **Revisión Opus de las pruebas nuevas.** Encontró que el generador de propiedades nunca ponía
  comodines en medio. Al añadirlos salió un **tercer error real**: el camino por expresión
  regular de `_string_matcher` plegaba con `re.IGNORECASE` («ı»~«I») y los atajos con
  `str.lower`.
  - La segunda revisión Opus vio que `str.lower` sobre la cadena entera tampoco basta: depende
    del contexto (la sigma final, «ΑΣ*» contra «ΑΣx») y alarga «İ» (`?`).
  - Ahora todos los caminos y `fieldref` pliegan con `fold_text`: `lower` carácter a carácter,
    sin contexto, conservando la longitud, con ς→σ y con el texto ASCII por `str.lower`.
  - «İ» solo casa consigo misma, no con «i». Antes, `contains: i` casaba con un evento que
    tuviera «İ».
  - Hay 8 casos nuevos en `test_sigma_eval.py`. Contra `fc2ac1f` fallan 3 (`ΑΣ*`, `*ΑΣ*` y
    `a*ı`). Contra el plegado intermedio con `str.lower`, que no llegó a commit, fallaban 6.
  - Números y booleanos también pliegan con `fold_text`.
  - La referencia de propiedades implementa la regla aparte.
  - Los informes no cambian.
- **Endurecido tras la revisión:**
  - el ID esperado en `normalize_technique`;
  - `once == name` en las tácticas;
  - los límites de `_TECH_IN_PATH` y dos IDs en una misma parte;
  - dominios `ejemplo.org`.
- **Sin aplicar, por economía:** quitar las propiedades algebraicas, que son redundantes con la
  referencia. Las pidió la decisión 41a y cuestan poco.

## Decisiones del 2026-12-21 (tramo 10)

42. **Tramo 10: cobertura de ramas con la biblioteca estándar.** Lo decide el orquestador.
    - Se mide con `sys.monitoring` (Python 3.12+), sin `coverage`, que no está instalado y no se
      añade:
      - los sitios de rama salen de `dis` (saltos condicionales y `FOR_ITER`);
      - el evento `BRANCH` dice qué destino se tomó en cada ejecución.
    - Una rama queda cubierta si sus dos salidas se han visto.
    - El script va en `out/` (no se publica); el método y los resultados, en `docs/cobertura.md`
      (sección nueva).
    - Cada rama sin cubrir en `src/` lleva una de estas dos cosas:
      - una prueba que la recorra;
      - una justificación, como en las líneas del tramo 8: defensiva, inalcanzable comprobada, o
        generada por el compilador sin equivalente en el código.
    - Un error real se arregla con una prueba que falle primero.
    - Sin cambios de esquema ni de cifras.

43. **Tramo 11: fuzzing de entradas con la biblioteca estándar.** Lo decide el orquestador.
    - **Lectura de EVTX corruptos:**
      - se toma una docena de muestras de EVTX-ATTACK-SAMPLES, solo como datos y copiadas a un
        directorio temporal;
      - se les aplican mutaciones de bytes con semilla fija: invertir bits, truncar, duplicar
        bloques y poner ceros en la cabecera, en los chunks y en los registros;
      - se leen con `EvtxReader` y con el runner, cada lectura con su tiempo.
    - **Reglas mutadas:** reglas YAML de `tests/fixtures/sigma/rules` mutadas a nivel de texto y
      de estructura, que se cargan con `PySigmaEngine`.
    - **Qué se busca:** la ejecución nunca aborta, y todo termina como error de muestra
      (`error`/`records_skipped`) o como regla excluida con motivo. También se buscan cuelgues y
      consumos anómalos.
    - **Qué no se hace:**
      - los ficheros del conjunto de muestras (GPL-3.0) no entran en el repo (MIT). Las pruebas de
        regresión usan bytes sintéticos mínimos;
      - un cuelgue no se arregla con un timeout por muestra en otro proceso, porque esa
        propuesta sigue pendiente del mantenedor. Se documenta y se avisa.
    - **Resultados:** van en `docs/robustez.md`, en una sección nueva. Un error real se arregla
      con una prueba que falle primero.

44. **Tramo 12: ronda 6 de mutación sobre el código nuevo de los tramos 9 a 11.** Lo decide el
    orquestador. Ese código no ha pasado ninguna ronda:
    - `sigma_eval.fold_text`, `_fold_char` y su uso en `_string_matcher`, `fieldref`, números y
      booleanos;
    - las excepciones capturadas en `_regex_leaf`;
    - la guarda de `status` en `pysigma_engine._load_rule`;
    - `models._tidy` y el bucle de `clean_author`;
    - `toy.JsonEventReader` con `split("\n")`.

    Se sigue el método de siempre: un mutante cada vez, con restauración de bytes. Cada
    superviviente se mata con una prueba o se justifica como equivalente. Va en
    `docs/mutaciones.md`, ronda 6.

45. **Un EVTX corrupto que no da ningún evento es un error de la muestra, no 0 eventos.**
    Decidido por el mantenedor el 2026-12-21 («sí, que marque error»). El criterio lo fija el
    orquestador.
    - Solo se comprueba cuando la lectura acaba sin ningún registro, ni válido ni saltado. La
      muestra queda con `error` = «ValueError: EVTX corrupto: <motivo>» si:
      - el fichero tiene menos chunks completos (65536 bytes) de los que declara la cabecera;
      - un chunk declarado no tiene la firma `ElfChnk`;
      - un chunk firmado, declarado o no, dice tener registros (su espacio libre empieza después
        del byte 512) y no se lee ninguno, o ese desplazamiento cae dentro de su cabecera.
    - Una cabecera de fichero incompleta (menos de 4096 bytes) o sin firma ya era error: la
      biblioteca no la abre.
    - **Vacío legítimo**, sin error: todos los chunks declarados están completos, firmados y sin
      registros, o se declaran 0 chunks y ninguno de los presentes dice tener registros. Tener
      más chunks de los declarados no es corrupción: pasa en 19 de las 278 muestras, y los de más
      no tienen firma.
    - **Límite:** no se distinguen de un vacío un chunk con registros cuyo espacio libre se haya
      alterado justo a 512, ni una cabecera que declare 0 chunks con los chunks a ceros.
    - Con al menos un evento leído no cambia nada. Un fichero truncado del que se leen los
      primeros chunks conserva sus eventos **sin aviso** (ver «Dudas abiertas»).
    - Ninguna de las 278 muestras cumple el criterio y el informe provisional no cambia.

46. **Tramo 13: errores menores de una auditoría de las métricas.** Un recálculo independiente del
    informe provisional, escrito sin mirar `metrics.py`, no encontró ninguna diferencia en las
    cifras. Sí estos errores, arreglados con una prueba que fallaba antes (`test_auditoria.py`):
    - Los porcentajes del Markdown salen de los recuentos, no de la tasa ya redondeada (14/17
      salía 82,3 %).
    - Los textos de las reglas y los errores de las muestras no son de confianza: en el Markdown
      se escapa lo que abriría HTML, imágenes o enlaces con texto propio, y los ID y las rutas no
      pueden salir de su tramo de código. Las URL sueltas siguen siendo enlazables (algunos
      autores las ponen) y `_`, `~` y `&` no se escapan. Límite: con el motor de juguete, un ID
      que lleve `\|` aún puede partir su fila.
    - Un ID de técnica en la ruta no puede ir pegado a letras o dígitos, ni dar la técnica padre
      si le sigue un sufijo de tres dígitos y algo más (`T1059.0011`, o una fecha:
      `T1059.20210101`). Con uno o dos dígitos (`T1059.01`) se sigue leyendo la padre. Las 278
      rutas dan lo mismo que antes.
    - `variants` conserva la forma documentada aunque ninguna muestra sea válida.
    - `samples_digest_sha256` cubre solo las rutas; `metodologia.md` y `reproducir.md` daban a
      entender que cubría el contenido.

47. **Tramo 14: fuzzing de la CLI y escritura de los informes.** Lo decide el orquestador.
    - Los informes se codifican enteros, se escriben en temporales y solo entonces sustituyen a los
      anteriores: ningún informe queda a medias. Si falla la segunda sustitución (en Windows, por
      tener `report.md` abierto en otro programa), queda un `report.json` nuevo y el `report.md`
      anterior, con salida 2.
    - Los errores de lectura y de formato nombran el fichero. `--inputs-meta` rechaza las claves
      repetidas, igual que el fichero de etiquetas.
    - Campaña, errores y límites en `docs/robustez.md`.

48. **Tramo 15: contraste con un segundo evaluador.** Otra implementación de Sigma, sin pySigma, cuya
    primera versión se escribió sin leer `sigma_eval.py` ni sus pruebas. Tras alinearla, las dos
    coinciden en todo lo comparado, sin aplicar pipelines en ninguna: 83,6 millones de pares
    regla-evento con las reglas de Windows y los eventos reales (1128 disparos; 1,28 millones de
    evaluaciones distintas, ponderadas por repetición) y 503 537 pares sintéticos.
    - **Alcance de la independencia.** Antes de las cifras finales se alineó en seis puntos, dos de
      ellos con la decisión 19; el plegado de «İ» y de la sigma final se conocía por el encargo;
      `windash` y `base64offset` se escribieron conociendo pySigma; y los eventos sintéticos los
      genera el segundo evaluador, así que heredan su interpretación.
    - **Error arreglado.** Lo encontró una sonda escrita a mano, no el contraste: un booleano del
      evento se comparaba como `True` y no como `true`, que es como lo escribe Windows. Afecta a
      `cased` y a `re`; ninguna regla actual cambia de resultado.
    - **Se dejan como están:** `lt`/`gt` con enteros en texto mayores que 2^53 se comparan redondeados
      (con un entero nativo solo se redondea el límite), porque pySigma ya redondea el límite de la regla (hacer exacto solo el lado del evento rompe
      la igualdad); `cidr` ignora los espacios alrededor de la dirección; una red IPv4 no casa con
      una IPv4 mapeada en IPv6 (`::ffff:10.0.0.1`); y `lt`/`gt` aceptan los textos que Python lee
      como número (`1_0`).
    - **Límites.** Los pares con eventos reales son el 88 % del total (tope por regla), y el 81 % de
      las condiciones nunca se cumple en ellos. Sin contrastar: keywords, `neq`, `fieldref` con
      `cased`, los modificadores de fecha y los pipelines.

49. **Esquema 2.2: etiquetas de cada regla en el informe (decisión del mantenedor, 2026-12-22).**
    `rules[]` lleva `techniques` y `tactics` (listas ordenadas, posiblemente vacías) para que un
    tercero recalcule `labels`, las cifras por regla y `summary` solo con el JSON.
    - Es aditivo, como la 2.1. Las reglas excluidas no los llevan: no entran en ninguna métrica.
    - `rules[].variants` sigue sin poder recalcularse: el JSON no da los disparos por variante de
      cada muestra. El criterio de casado y el redondeo a 4 decimales están en `docs/diseno.md`.
    - En la misma versión se corrige que el autor no va «tal cual» (se quitan los correos, decisión
      34) y que la huella de las muestras del Markdown es la de sus rutas, no la de su contenido.
    - `tests/test_recalculo_json.py` recalcula las métricas sin usar las funciones del paquete.

50. **Tramo 16: nombres de campo y de canal que falseaban reglas de Windows.** Una auditoría de
    campos y canales encontró 18 reglas mal evaluadas por culpa del banco: 15 no podían disparar y
    3 disparaban de más. Con prueba previa para cada caso:
    - En `Windows Defender/Operational`, el lector copia `New Value`, `Old Value`, `Source Name`,
      `Process Name`, `Threat Name` y `Feature Name` a los nombres que piden las reglas, sin quitar
      el original ni pisar un campo existente (8 reglas). Dos de ellas piden el texto de
      `SourceName`, que en el EVTX es un código `%%nnnn`: las arregla la decisión 52.
    - El motor corrige en su copia del pipeline los canales que pySigma nombra mal: `dns-client` (5
      reglas), `security-mitigations` (2), `vhdmp`, `hyper-v-worker` y `kernel-event-tracing` (sin
      reglas hoy). Verificado con `wevtutil el` en un Windows 11. La corrección va indexada por el
      nombre erróneo, así que deja de actuar si pySigma lo arregla.
    - En las condiciones propias de una regla, `Channel` es `EventData.Channel` si el evento lo trae
      (en System 104, el registro borrado; 2 reglas). El pipeline y el prefiltro miran el canal de
      System.
    - `System/Keywords` se expone como `Keywords` (1 regla), con el criterio de choques de
      `SYSTEM_KEYS`.
    - El JSON provisional no cambia: ninguna de las 278 muestras cambia de resultado, y el efecto
      está probado solo con eventos inventados.

51. **Con táctica en la carpeta, el ID de técnica del nombre del fichero no etiqueta (decisión del
    mantenedor, 2026-12-22).** Eran 3 de las 278 muestras de EVTX-ATTACK-SAMPLES (T1098, T1178 y
    T1186; las dos últimas, retiradas en ATT&CK), que se comparaban por técnica en un informe que
    dice ser por táctica. Los ID en carpetas, y los de nombres sin carpeta de táctica, siguen
    contando. El fichero de etiquetas no cambia.
    - Efecto medido sobre el provisional: privilege-escalation pasa de 44 a 45 de 66 (la regla de
      SID History pasa a contar como acierto) y desaparecen las filas de técnicas (1 de 3). Como
      esas 3 muestras pasan a compararse por táctica, `off_target_opportunities` varía entre -3 y
      +3 en 1785 reglas. Los disparos de cada muestra no cambian.
    - Coste: la muestra del cambio de contraseña DSRM (carpeta Credential Access) deja de constar
      como detectada. Su regla dispara, pero declara persistence y privilege-escalation, así que
      cuenta como fuera de etiqueta. El recuento de credential-access no cambia (19 de 39).

52. **Valores crudos del EVTX (decisión del mantenedor, 2026-12-22).** Algunas reglas piden el texto
    que muestra Windows y el EVTX guarda un código `%%nnnn`, o un valor con espacios de relleno, así
    que contaban como «no detecta» por el formato.
    - El lector añade la traducción al inglés y conserva el crudo (`[crudo, traducido]`), con una
      tabla fija por canal, EventID y campo (`win_codes.py`): `AccessList` en Security y `Source
      Name` en Defender 1116 y 1119. Quita los espacios finales de `LogonProcessName` en Security.
    - Los textos son los de los recursos en-US de Windows, comprobados uno a uno, y no se adaptan a
      ninguna regla. El banco no lee ninguna DLL, para que sea determinista.
    - Condición del mantenedor: no crear detecciones falsas. Por eso queda fuera `OperationType` del
      4657: traducido, varias reglas de registro dispararían de más en la variante B, porque sus
      filtros miran el nombre del valor o el formato de Sysmon. En `AccessList`, 16 códigos en 8
      EventID contra las reglas reales solo dan disparos nuevos en 5145.
    - Efecto en las 278 muestras: 6 pares regla-muestra nuevos y ninguno perdido; Lateral Movement
      pasa de 11 a 14 de 47. En `privexchange_dirkjan`, la regla de Pass the Hash dispara según su
      texto, aunque el ataque es otro, y cuenta como fuera de etiqueta.
    - Quedan como límites el `%{guid}` de `ObjectType` (4662), las reglas que piden `Message` y el
      resto de códigos. Con el motor de juguete, un campo traducido se compara como lista.

53. **Informe provisional regenerado una sola vez, con fecha 2026-12-22.** Recoge las decisiones 49,
    51 y 52 y sustituye como informe vigente al del 2026-12-19, que se conserva (decisión 36). Cambian 9
    de las 278 muestras; `docs/resultados/2026-12-22-cambios.md` explica cada una. Dos ejecuciones
    dan el mismo JSON y el mismo Markdown, byte a byte.

54. **Preparación para publicar (decisión del mantenedor, 2026-12-22; todavía sin publicar).**
    - El nombre es `sigmabench`. Existe otro repositorio GitHub con ese nombre, de otro autor; el
      README aclara que no están relacionados.
    - Los commits llevan la dirección `noreply` de GitHub como autor y committer. Al reescribirlos no
      cambiaron fechas ni mensajes, ni más contenidos que los del punto siguiente, pero sí los hashes. Los que citan los documentos están
      corregidos en la versión actual; las versiones antiguas del historial citan los anteriores.
    - Se revisó todo el historial, no solo el último estado: sin secretos, correos de terceros ni
      rutas de usuario, y sin usuarios, equipos ni dominios de las muestras. La primera versión de
      `labels/evtx-attack-samples.evidencia.md` citaba valores sueltos y fragmentos de líneas de
      comandos (GPL-3.0), y la primera del informe provisional citaba reglas sin su autor (DRL 1.1).
      Se corrigieron en `0202b4e` y se retiraron del historial antes de publicar: los tres ficheros
      aparecen por primera vez en ese commit.
    - Las acciones del CI quedan fijadas por SHA (`actions/checkout` v4.4.0 y `astral-sh/setup-uv`
      v6.8.0).
    - El README declara los límites conocidos.

55. **`sigmabench compare <antes.json> <despues.json>` (pedida por el mantenedor; los detalles los
    decidió el agente que la programó y él los confirmó el 2026-12-22).**
    - **Un solo formato propio**, `sigmabench-compare/1`, en JSON y Markdown. El informe de `run` no
      cambia. Se escribe en `compare.json` y `compare.md`.
    - **Detección por muestra sin las etiquetas de las reglas.** Se deduce de
      `labels[].detecting_rules` y `samples[].fired_rules`, así que sirve para todo el esquema 2.x y
      no solo desde la 2.2. Se comprueba que cada informe sea coherente consigo mismo (recuentos por
      etiqueta, aciertos y disparos por regla); si no lo es, no se compara (salida 2).
    - **Comparable** es que solo cambien las reglas. Cualquier otra diferencia (esquema, versión de
      sigmabench, motor, lector, versiones, muestras, lectura de las muestras, etiquetas o
      equivalencias) se avisa arriba del informe y en stderr, y la conclusión pasa a ser
      `no_concluyente`. También si todo consta igual y los resultados cambian: el código cambió sin
      cambiar de versión, o el contenido de las muestras.
    - **Una muestra deja de detectarse** si estaba detectada y ya no lo está con ninguna etiqueta
      (también si ya no está en el informe), o si deja de estarlo en una etiqueta que conserva. Si
      cambia de etiqueta y sigue detectada, no cuenta.
    - **`--fail-on-lost` sale con código 3** en ese caso. El 2 es «entrada no válida» y el 1 es lo que
      da Python con un fallo interno. El mensaje dice la causa. Que los informes no sean comparables
      avisa, pero no cambia el código: un 0 con ese aviso no significa que no haya regresión.
    - **Límite señalado por el asesor:** los dos informes publicados dicen `0.1.0` aunque el código
      cambió. Si además cambian las reglas, `compare` no puede notarlo. Se declara en cada
      comparación; evitarlo pide subir la versión en cada cambio de comportamiento
      (decisión 60).
    - **Reglas:** se emparejan por id; las excluidas sin id propio, por ruta. Misma ruta con otro id
      es otra regla. Toda regla citada lleva autor y enlace (decisión 31); un enlace que no tenga la
      forma del de `run` es entrada no válida.
    - Si cambian las reglas y nada más, la conclusión es `sin_efecto`, no `sin_cambios`. Una regla
      también sale como cambiada si solo cambian sus etiquetas o las muestras en las que acierta.
    - Tope de 100 millones de caracteres en las detecciones (muestras x etiquetas x reglas, con sus
      rutas e ids): la salida crece con ellas y un informe de 1 MB podía pedir varios GB.
    - Contrastada con `docs/resultados/2026-12-22-cambios.md`, escrito antes a mano: coinciden todas
      las cifras y muestras (`tests/test_compare.py`).

56. **El repositorio ya es público (2026-12-22) y el CI pasa a Node 24.** La decisión 54 se escribió
    antes de publicar y se deja como estaba. No hay ninguna versión publicada.
    - `actions/checkout` v6.1.0 y `astral-sh/setup-uv` v8.3.2 sustituyen a las de la decisión 54, que
      usaban Node 20. Los hashes se comprobaron con `git ls-remote` contra las etiquetas de cada
      repositorio oficial, y el `action.yml` de cada commit declara `node24`.
    - No se eligieron las más nuevas (v7.0.1 y v10.4.2): se busca salir de Node 20 con el menor salto,
      en versiones con meses de uso. La v8.3.2 trae además la suma de comprobación de uv 0.11.6, la
      versión fijada.
    - El workflow solo se ejecuta en `main` y en los PR, así que en la rama no se ha probado.

57. **Tiempo máximo por muestra: solo el diseño (propuesto por el asesor y confirmado por el
    mantenedor el 2026-12-22).** Un límite de reloj no puede dar siempre el mismo informe, y la única
    forma de aplicarlo es otro proceso, que contradice la decisión 24. El diseño y sus motivos están en
    `docs/robustez.md`. El riesgo ya estaba documentado, con un `timeout` externo como remedio.

58. **`run --benign <dir>`: qué reglas saltan en registros que el usuario declara benignos (propuesto
    por el asesor y confirmado por el mantenedor el 2026-12-22).**
    - Es opcional. Sin ella, el informe es idéntico byte a byte al de antes, con esquema 2.2. Con ella,
      el esquema es 2.3: el informe declara la versión mínima que lo describe.
    - Se dan recuentos de ficheros y eventos por regla, y ninguna tasa. No se llaman falsos positivos:
      nadie comprueba que los registros sean benignos, y no representan a ningún entorno. Una regla
      sin disparos tampoco queda probada como silenciosa.
    - `inputs.benign_corpus` pasa de `null` a un objeto con dos huellas, la de las rutas y la del
      contenido. Es el único punto que no es añadir una clave: cambia el tipo de una que siempre valía
      `null`.
    - No toca `labels`, `rules`, `samples` ni `summary`. Un fichero ilegible se declara y no aborta. Un
      directorio vacío, inexistente o que comparta algún fichero con `--samples` (también por enlaces) es
      salida 2. Los subdirectorios que son enlaces no se recorren, y se avisa.
    - La huella del contenido se calcula antes de evaluar: si un registro cambia durante la ejecución,
      no corresponde a lo evaluado.
    - El repositorio no incluye ningún corpus ni recomienda uno.
    - `compare` no compara estos disparos, y un informe con la opción frente a otro sin ella da el aviso
      `esquema`.

59. **`sigmabench navigator <informe.json>`: capa de ATT&CK Navigator (propuesto por el asesor y
    confirmado por el mantenedor el 2026-12-22).**
    - Formato 4.5, comprobado en el repositorio oficial `mitre-attack/attack-navigator`. La capa se
      genera, pero no se ha abierto en Navigator.
    - Solo se pintan las técnicas que etiquetan alguna muestra. Ni las que declaran las reglas ni todas
      las de una táctica: eso afirmaría una cobertura que no se ha medido.
    - Un informe sin técnicas, como el publicado el 2026-12-22, es salida 2: una capa vacía se leería
      como «nada cubierto». Las técnicas salen del fichero de etiquetas o de los ID de las rutas.
    - Cuatro estados: detectada, no detectada con reglas, no detectada sin ninguna regla y sin medir
      (todas sus muestras con error). Este último no lleva puntuación.
    - Si el informe es provisional, lo dicen el nombre, la descripción y los metadatos de la capa.
    - Las tácticas van como texto en la descripción. No se fija el campo `tactic` de cada técnica.
    - Navigator no muestra las técnicas retiradas y el banco no puede saber cuáles son: la descripción
      lista todas las exportadas. La versión de ATT&CK solo se declara con `--attack-version`.

60. **La versión sube con cada cambio de comportamiento (confirmado por el mantenedor el
    2026-12-22).** `compare` distingue el código por la versión que consta en el informe.
    - Se empieza con 0.2.0, que añade `compare`, `navigator` y `--benign`. Un cambio que altere los
      resultados o las órdenes sube la versión en `__init__.py`, `pyproject.toml` y `uv.lock`, y se
      anota en el CHANGELOG. Los cambios de documentación o de pruebas no la suben.
    - No implica publicar: no hay etiqueta ni versión publicada. Los informes de `docs/resultados/`
      conservan la suya, 0.1.0.

61. **Los enlaces a directorios y las uniones NTFS no se recorren en ninguna entrada (2026-12-23).**
    - En Windows, `Path.rglob` entra en las uniones: con una que apunta a su propio directorio, un
      fichero contaba como 64, y con dos el recorrido no terminaba. Contradecía la decisión 58 y
      afectaba también a `--samples` y `--rules`. En POSIX el recorrido no cambia, salvo
      que el motor de juguete, como ya hacía `pysigma-ast`, pasa por alto un directorio o un enlace
      roto con nombre `.json` en `--rules`, que antes era salida 2.
    - Un aviso en stderr dice cuántos enlaces quedan fuera y qué subdirectorios no se pueden leer, que
      antes se omitían en silencio. El informe no los recoge y el código de salida no cambia.
    - Pendiente del mantenedor: si un subdirectorio ilegible debe ser un error (salida 2) en lugar de
      un aviso.

## Dudas abiertas

- `dns-server-analytic`: pySigma usa `Microsoft-Windows-DNS-Server/Analytical` y Windows Server
  parece registrar `Microsoft-Windows-DNSServer/Analytical` (1 regla). Falta comprobarlo en un
  Windows Server con ese rol (decisión 50). A favor: una de las muestras contiene ese segundo nombre
  y ninguna el primero.
- Firma del borrador del sidecar de técnicas por el mantenedor.
- Cotejar `rules_commit` con `version.txt` (decisión 35).
- EVTX con pérdida parcial (decisión 45): si se lee algún evento pero faltan chunks declarados,
  la muestra sale sin aviso. Marcarla como error descartaría los eventos leídos; avisar sin
  descartarlos pediría un campo nuevo en el esquema. No ocurre en ninguna de las 278 muestras.
