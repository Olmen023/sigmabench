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
    y 0 fallos es válido. El lector itera con `next()` manual dentro de `try`, con tope de fallos
    consecutivos, y convierte las excepciones propias de la librería en `ValueError`; el runner no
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
    sigue siendo `rules_digest_sha256`.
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

## Dudas abiertas

- Si DRL 1.1 exige citar al autor de cada regla en un informe publicado (comprobar antes de
  publicar el informe provisional).
- Firma del borrador del sidecar de técnicas por el mantenedor.
- Nombre del repositorio público.
