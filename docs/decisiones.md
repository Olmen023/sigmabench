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

## Dudas abiertas

- Propuesta del sidecar de técnicas: pendiente de redactar a partir de los metadatos del conjunto
  (`EVTX_ATT&CK_Metadata/`; falta confirmar si traen el ID de técnica por fichero) y de la revisión
  del mantenedor antes de congelarlo.
- Nombre del repositorio público.
