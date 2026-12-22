# Metodología de sigmabench

Este documento resume cómo mide el banco y qué significan sus cifras. Cada afirmación cita entre
corchetes su decisión de [decisiones.md](decisiones.md): «[D9]» es la decisión 9 de la numeración
continua que empieza en «Decisiones del 2026-12-19», y «[P2]» es la decisión 2 de la lista
«Decisiones del primer tramo», que se numera aparte. Los detalles del esquema y de los módulos
están en [diseno.md](diseno.md).

## Qué mide y qué no

- Mide si las reglas Sigma disparan sobre muestras de ataque **etiquetadas** por técnica o por
  táctica de ATT&CK: por etiqueta, si está detectada y cuántas reglas evaluadas la declaran
  (`rules_available`); por regla, aciertos, disparos fuera de etiqueta y disparos por variante de
  pipeline [D10, D18, D20].
- No mide falsos positivos ni precisión: no hay corpus benigno y `inputs.benign_corpus` es
  `null` salvo con `--benign`, que cuenta disparos en registros aportados por el usuario y no da
  ninguna tasa [D5, D58].
- «Detectada» solo dice que una regla con la etiqueta correcta dispara en alguna muestra con esa
  etiqueta; no prueba que la regla cubra la técnica en general [D10].
- Las etiquetas de las muestras se toman como verdad. Salen de la ruta o de un fichero lateral
  (sidecar), que sustituye por completo a la ruta; solo un sidecar `frozen` da un resultado
  oficial [D1, D2]. En la ruta, un ID de técnica del nombre del fichero solo cuenta si ninguna
  carpeta da una táctica [D51]. Sin sidecar, el conjunto EVTX-ATTACK-SAMPLES da métricas por táctica
  [D1].
- Una muestra con error no aborta la ejecución y cuenta en su etiqueta como no detectada
  (`samples_errored`); no desaparece del denominador [P6, D11].

## Casamiento por táctica y por técnica

- Técnicas y tácticas se puntúan por separado. Si la muestra tiene técnicas, se compara solo por
  técnica; si solo tiene tácticas, por táctica; sin etiquetas, no puntúa [P2].
- Dos técnicas casan si son iguales o una es la padre de la otra: `T1059` casa con `T1059.001`,
  pero `T1059.001` no casa con `T1059.003` [P3].
- Una regla sin etiquetas al nivel de la muestra no es comparable con ella; sus disparos ahí van a
  `unscored` (`diseno.md`) [P2].
- El crédito por etiqueta exige que la regla declare esa etiqueta **y** que case con la muestra;
  una regla de otra técnica no puntúa por la táctica que comparte [D10].
- Equivalencia de tácticas: las reglas de SigmaHQ r2026-07-01 usan `stealth` y
  `defense-impairment` en lugar de `defense-evasion`. La tabla `TACTIC_EQUIVALENCES` de
  `labeling.py` declara, en un único sitio, `defense-evasion` <-> {`stealth`,
  `defense-impairment`}: es simétrica y no transitiva (`stealth` y `defense-impairment` no casan
  entre sí). El informe muestra la etiqueta de la muestra y vuelca la tabla en
  `inputs.tactic_equivalences`; la cobertura de `defense-evasion` es una unión y no es comparable
  con informes sin esa tabla [D26].

## `off_target`

- `off_target` es un disparo en una muestra etiquetada y comparable cuya etiqueta no casa con la
  de la regla. No es un falso positivo: las muestras son ataques y un ataque puede ejercitar
  varias técnicas [P4].
- `off_target_rate = off_target / off_target_opportunities`. El denominador cuenta las muestras
  sin error, etiquetadas y comparables donde un disparo sería `off_target`, dispare o no la regla;
  vale `null` si es 0 [D9].

## Variantes A y B, y su unión

- Cada regla `windows` se transforma con dos variantes de pipeline: A = `sysmon_pipeline()` +
  `windows_logsource_pipeline()`; B = `windows_audit_pipeline()` + `windows_logsource_pipeline()`
  (eventos 4688 y 4657) [D20].
- B solo existe si el pipeline de auditoría cambia el logsource de la regla; si no, se descarta B
  y no la regla [D20, D29].
- La regla dispara en un evento si casa alguna variante, sin contar doble el evento. El informe
  da, por regla, muestras y eventos por variante en `rules[].variants`; una variante que la regla
  no tiene vale `null` [D20; formato en `docs/diseno.md`].
- Si una variante falla (al aplicar su pipeline o al compilarla) y la otra es válida, la regla se
  evalúa solo con la válida y queda en `variant_a_failed` o `variant_b_failed`, con el tipo de
  error y el motivo [D28, D29].
- Con un motor real, el Markdown añade la «Comparación por variante»: de las reglas que disparan,
  cuántas lo hacen solo con A, solo con B o con ambas, derivado de `rules[].variants`, sin claves
  nuevas en el JSON [D36].
- B sobredispara: el evento 4688 no trae `ParentCommandLine`, `Hashes`, `OriginalFileName` ni
  `IntegrityLevel`, así que los filtros `not` sobre esos campos no filtran en B [D20].
- Tampoco trae `Description`, `Product`, `Company`, `FileVersion`, `CurrentDirectory`, `User` ni
  `ParentUser`. Además de disparar de más, B no puede casar ninguna condición positiva sobre
  estos campos ni sobre los del punto anterior.
- La variante B de registro (4657; `registry_event`, `registry_set` y `registry_add`) exige
  `OperationType` con el texto de Windows («New registry value created», «Existing registry value
  modified») y el EVTX trae un código `%%nnnn`, así que esas variantes no pueden disparar sobre un
  EVTX. El código no se traduce a propósito, porque dispararían de más: en el 4657, `ObjectName` es
  la clave sin el nombre del valor (que va en `ObjectValueName`) y `NewValue` no usa el formato de
  Sysmon (`DWORD (0x…)`, `Binary Data`), así que los filtros `not` sobre ellos no filtran y una
  regla que acaba en la clave casa con cualquiera de sus valores [D52]. EVTX-ATTACK-SAMPLES no tiene
  ningún 4657: que `OperationType` llegue como código se deduce de otros eventos, no se ha observado.

## Valores crudos

El EVTX guarda códigos donde el visor de Windows muestra texto, y algunas reglas piden el texto.
Para que no cuenten como «no detecta» por el formato, el lector [D52]:

- Añade la traducción al inglés, sin quitar el valor crudo (el campo pasa a ser `[crudo,
  traducido]`), en `AccessList` de Security (4656, 4659, 4661, 4662, 4663, 4691, 5140 y 5145;
  derechos estándar 1537-1541 y de fichero 4416-4424) y en `Source Name`/`SourceName` de Defender
  1116 y 1119 (818 y 897).
- Quita los espacios finales de `LogonProcessName` en Security (el valor crudo no se conserva).

Es una tabla fija: los textos son los de `msobjs.dll.mui` y `MpEvMsg.dll.mui` en-US de Windows 11,
sin adaptarlos a ninguna regla (una que pide `WriteDAC` sigue sin casar con `WRITE_DAC`). Los
demás códigos y campos se quedan crudos, así que las reglas que piden su texto no casan. No se ha
contrastado con los ficheros de otras versiones de Windows. Como en el texto de Windows, un
`contains: 'DELETE'` casa también con `DeleteChild`.

## Exclusiones y sus motivos

- Se cargan todas las reglas y solo se evalúan las de `logsource.product: windows` que el
  evaluador entiende. Las demás se excluyen con motivo, se listan en `inputs.rules_excluded` y no
  cuentan en `rules_available` ni en ningún denominador [D18].
- Motivos: producto distinto o ausente, error de parseo, documento de filtro, correlación o
  agregación, `status` deprecated o unsupported, sin id, id duplicado (gana la primera por ruta),
  `logsource_sin_mapeo`, `error_pipeline`, `no_soportado`, `keywords`, `placeholder` y
  `regex_invalido` [D18, D29; lista completa en `docs/diseno.md`].
- `keywords` (valores sin campo) se excluye porque EVTX no trae el mensaje renderizado [D19].
- Lo que el evaluador no sabe evaluar se excluye con motivo; nunca se convierte en un falso «no
  dispara» [D19].
- Si no queda ninguna variante evaluable, la regla se excluye con el motivo de A si A falló con
  motivo propio; si no, con `error_pipeline`; y si no falló ninguna, con `logsource_sin_mapeo`
  [D29].

## Semántica del evaluador

Evaluador propio sobre el AST de condiciones de pySigma, sin backend SQLite, con los pipelines
`sysmon` y `windows` [D3]. Sigue la semántica estándar de Sigma [D19]:

- texto sin distinguir mayúsculas salvo `cased` y `re`; comodines `*` y `?`, que cruzan saltos de
  línea (D19 lo fija para `*`; el código lo aplica también a `?`); sin comodines, cadena completa;
- números como texto, salvo `gt`, `gte`, `lt` y `lte`;
- campo ausente: toda comparación positiva es falsa (bajo `not`, verdadera); `null` casa con
  ausente o `""`;
- si el valor del evento es una lista, casa si casa algún elemento;
- `re` con `re.search` (un patrón que Python no compila excluye la regla con `regex_invalido`),
  `cidr` con `ipaddress`, `exists` y `fieldref`.

La solidez del evaluador se comprobó con mutación manual guiada; el registro está en
[mutaciones.md](mutaciones.md) [D36, D37, D38]. La cobertura de líneas de `src/` y la
justificación de las que ninguna prueba ejecuta están en [cobertura.md](cobertura.md) [D40].

## Prefiltro

Todo se evalúa en un solo proceso. La condición de `Channel`/`EventID` que añade el pipeline se
evalúa una vez por evento y por grupo de reglas con esa misma condición, y solo se recorren los
cuerpos de las reglas de los grupos que pasan; los regex se compilan al cargar. Una prueba compara
el resultado con la evaluación sin prefiltro [D24].

## Determinismo

- El informe no lleva fecha ni rutas absolutas y registra dos huellas SHA-256 de las entradas
  [P5]: `rules_digest_sha256` cubre la ruta relativa y el contenido de las reglas;
  `samples_digest_sha256` cubre **solo las rutas relativas** de las muestras, no su contenido, así
  que no detecta un fichero modificado que conserve el nombre. Ningún texto de error lleva rutas
  absolutas [P6, D17].
- Se escribe siempre con LF, también en Windows [D15], y `.gitattributes` conserva LF en los
  informes versionados [D27].
- La comprobación de cierre de una ejecución real es repetirla y comparar los dos JSON y los dos
  Markdown byte a byte [D24].
- Unas pruebas comprueban que el informe no cambia ni un byte aunque cambien el orden del sistema
  de ficheros, el directorio de trabajo, la zona horaria, la configuración regional,
  `PYTHONHASHSEED` o la forma de la ruta de entrada (relativa, absoluta o con `..`) [D40].
- Las versiones de las dependencias quedan fijadas en `uv.lock`, con el corte
  `exclude-newer = 2026-12-05` de `pyproject.toml` (`evtx` 0.15.0, `pysigma` 2.3.0) y se registran en `inputs.versions` [D14, D21].

## Comparar dos informes

`sigmabench compare` solo da una conclusión si lo único que cambia son las reglas. Si cambia algo más
(etiquetas, muestras, motor, lector, versiones o esquema), lista las diferencias y dice que no se
puede concluir mejora ni empeoramiento [D55]. Un cambio en `off_target` no es un cambio en falsos
positivos [P4], y con un informe provisional la comparación es provisional [D21, D55].

## Atribución y correos

- Toda regla citada en el informe lleva su `author` y, si se declara `rules_commit` en
  `--inputs-meta`, un enlace a su fichero en SigmaHQ fijado por ese commit, como pide la DRL 1.1
  [D31].
- Los correos se quitan del `author` al cargar la regla y no se conserva el original; queda
  `author_email_omitted` para indicar que se quitó algo. El campo íntegro se consulta en el
  enlace [D34].
- Con `rules_commit` y un motor real, `--rules` debe ser la raíz de la release; si no, salida 2
  [D35].
- Ni las reglas (DRL 1.1) ni el conjunto (GPL-3.0) se redistribuyen: el informe solo cita ids,
  títulos, rutas relativas, autores, enlaces, recuentos y, por muestra, un error de lectura corto
  sin rutas absolutas; nunca contenido de eventos [P7, D21].

## Límites

- Sin corpus benigno no hay tasa de falsos positivos [D5]; `off_target` no lo es [P4, D9].
- El juego de reglas es el `sigma_all_rules.zip` de r2026-07-01, que no trae reglas `low` ni
  `informational`, ni `rules-threat-hunting` [D8].
- El informe real por táctica de `docs/resultados/` es PROVISIONAL, no oficial [D21]; el sidecar
  de técnicas es un borrador sin firmar [D22].
- La variante B sobredispara [D20] y los registros ilegibles se saltan y se cuentan
  (`records_skipped`) [D17].
- Los valores de `--inputs-meta` son declarados, no verificados; lo verificado es
  `rules_digest_sha256` [D23].
- El evaluador se contrastó con otro escrito sin pySigma, que no es del todo independiente: se
  alineó en seis puntos y no cubre keywords, `neq`, `fieldref` con `cased`, fechas ni pipelines
  [D48].
- `lt`, `lte`, `gt` y `gte` pierden precisión con enteros mayores que 2^53 [D48].
- Una regla del canal analítico de DNS Server puede no disparar nunca: falta comprobar el nombre
  del canal en un Windows Server con ese rol [D50].
- Un EVTX que se lee en parte, con chunks perdidos, se evalúa sin aviso [D45].
- La cobertura de `defense-evasion` no es comparable con informes sin la tabla de equivalencias
  [D26].
- Entradas hostiles [D39]: las regex propias, los comodines y los lectores tienen coste lineal, y
  la entrada muy anidada se declara como error (de la muestra, o salida 2) o excluye la regla.
  Quedan dos riesgos inherentes. Una regex `re` catastrófica escrita en una regla, como
  `(a+)+$`, tiene coste exponencial y Python no puede interrumpirla. `fieldref` entre dos campos
  que son listas tiene coste cuadrático. Con reglas o muestras de terceros hay que usar un
  `timeout` externo. El registro está en [robustez.md](robustez.md).

## Cómo reproducirlo

1. Instalar con las versiones fijadas: `uv sync --frozen` [D14].
2. Ejemplo de juguete, que debe coincidir byte a byte con `docs/informe-ejemplo.*` salvo
   `inputs.versions.python` [D7]:

   ```
   uv run sigmabench run --rules tests/fixtures/rules --samples tests/fixtures/samples --out out/toy
   ```

3. Ejecución real, con la raíz de la release de SigmaHQ y un checkout de EVTX-ATTACK-SAMPLES
   [D8, D23, D31]:

   ```
   uv run sigmabench run --engine pysigma-ast --reader evtx \
     --rules <raiz-release> --samples <conjunto> --inputs-meta meta.json --out <salida>
   ```

4. Repetir la ejecución y comparar ambos informes byte a byte [D24].

Guía completa paso a paso del informe provisional real: [reproducir.md](reproducir.md).
