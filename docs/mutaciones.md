# Mutación manual guiada del evaluador (decisión 36a)

Método: cada mutante es un cambio de una línea o de un bloque corto que se aplica solo, se ejecutan
las pruebas pertinentes y se restauran los bytes originales del fichero; `git diff src/` queda
vacío entre mutantes y al final. Ronda 1, con las pruebas de antes de este tramo: `test_sigma_eval.py`,
`test_pysigma_engine.py` y `test_integracion.py` (columna «Pruebas»: «E+M+I»). Ronda 2, solo para
los supervivientes: se reaplica cada mutante contra el fichero donde va su prueba nueva
(`test_sigma_eval.py` = «E», `test_pysigma_engine.py` = «M»).

Resumen: 48 mutantes; 35 matados en la ronda 1; 13 supervivientes, de los que 11 quedan matados
por una prueba nueva y 2 son equivalentes. Ninguna prueba nueva falló sobre el código sin mutar:
no apareció ningún error real del evaluador.

`sigma_eval.py` = `E.py`; `pysigma_engine.py` = `P.py`. En «Mata», `[caso]` es un caso de
`test_modificador` de `test_sigma_eval.py`.

| Id | Fichero:función | Cambio | Pruebas | Resultado | Mata |
|---|---|---|---|---|---|
| M01 | E.py:_string_matcher | literal sin comodines: no pliega el evento (`t == literal`) | E+M+I | matado | `[igual-ignora-mayusculas]` |
| M02 | E.py:_string_matcher.fold | `fold` no pliega el texto de la regla | E+M+I | matado | `[igual-ignora-mayusculas]` |
| M03 | E.py:_string_matcher | `cased`: compara el evento en minúsculas | E+M+I | matado | `[cased-si]` |
| M04 | E.py:_string_matcher | `endswith` sin plegar el evento | E+M+I | matado | `[endswith]` |
| M05 | E.py:_string_matcher | `contains` sin plegar el evento | E+M+I | matado | `[contains]` |
| M06 | E.py:_string_matcher | `cased` + `startswith`: pliega el evento | E+M+I | matado | `[cased-startswith-si]` |
| M07 | E.py:_string_matcher | `*` solo: no casa con `""` | E+M+I | matado | `[comodin-total-presente-vacio]` |
| M08 | E.py:_string_matcher | `*` -> `.+` (no admite vacío) | E+M+I; E | superviviente; matado con prueba nueva | `[comodin-multi-admite-vacio]` (nueva) |
| M09 | E.py:_string_matcher | `?` -> `.?` (admite vacío) | E+M+I | matado | `[comodin-simple-no-es-vacio]` |
| M10 | E.py:_string_matcher | literal sin `re.escape` en el regex de comodines | E+M+I; E | superviviente; matado con prueba nueva | `[comodin-metacaracteres-no-son-regex]` (nueva) |
| M11 | E.py:_string_matcher | sin `DOTALL` | E+M+I | matado | `[comodin-multi-cruza-saltos]` |
| M12 | E.py:_string_matcher | regex de comodines sin `IGNORECASE` | E+M+I; E | superviviente; matado con prueba nueva | `[comodin-en-medio-ignora-mayusculas]` (nueva) |
| M13 | E.py:_string_matcher | `fullmatch` -> `search` | E+M+I; E | superviviente; matado con prueba nueva | `[comodin-es-cadena-completa]` (nueva) |
| M14 | E.py:_regex_leaf | flags `i/m/s` de la regla ignorados | E+M+I | matado | `[re-flag-i]` |
| M15 | E.py:_regex_leaf | `re.search` -> `re.match` | E+M+I | matado | `[re-busca]` |
| M16 | E.py:_cidr_leaf | quita la comprobación de versión IP | E+M+I; E | **equivalente** | ninguna (ver nota 1) |
| M17 | E.py:_cidr_leaf | sin `strip()` del texto | E+M+I; E | superviviente; matado con prueba nueva | `[cidr-con-espacios]` (nueva) |
| M18 | E.py:_COMPARE | `gte` -> `gt` | E+M+I | matado | `[gte-igual]` |
| M19 | E.py:_COMPARE | `lt` -> `le` | E+M+I | matado | `[lt-igual-no]` |
| M20 | E.py:_as_number | booleanos tratados como números | E+M+I | matado | `[gt-booleano-no-es-numero]` |
| M21 | E.py:_as_number | admite texto infinito (`"inf"`) | E+M+I; E | superviviente; matado con prueba nueva | `[gt-infinito-no-es-numero]` (nueva) |
| M22 | E.py:_fieldref_leaf | `fieldref` pliega solo con `cased` (invertido) | E+M+I | matado | `[fieldref-igual]` |
| M23 | E.py:_fieldref_leaf | `fieldref` + `contains`: `a in b` | E+M+I | matado | `[fieldref-contains]` |
| M24 | E.py:_fieldref_leaf | lista del evento: `any` -> `all` | E+M+I; E | superviviente; matado con prueba nueva | `[fieldref-lista-alguno]` (nueva) |
| M25 | E.py:_null_leaf | `null` no casa con `""` | E+M+I | matado | `[null-vacio]` |
| M26 | E.py:_null_leaf | `null` no casa con campo ausente | E+M+I | matado | `[null-ausente]` |
| M27 | E.py:_null_leaf | lista del evento: `any` -> `all` | E+M+I; E | superviviente; matado con prueba nueva | `[null-lista-con-vacio]` (nueva) |
| M28 | E.py:compile_leaf | `exists` ignora `true`/`false` | E+M+I | matado | `[exists-false-ausente]` |
| M29 | E.py:compile_leaf | expansión (`windash`, `base64offset`): `any` -> `all` | E+M+I | matado | `[base64offset-desplazamiento-0]` |
| M30 | E.py:_expansion_values | no aplana expansiones anidadas | E+M+I; E | **equivalente** | ninguna (ver nota 2) |
| M31 | E.py:_on_text | lista del evento: `any` -> `all` | E+M+I | matado | `[lista-evento-alguno]` |
| M32 | E.py:_on_text | campo ausente casa | E+M+I | matado | `[vacio-ausente-no-casa]` |
| M33 | E.py:_on_elements | lista numérica: `any` -> `all` | E+M+I | matado | `[lista-evento-numeros]` |
| M34 | E.py:compile_condition | NOT sin negar | E+M+I | matado | `[neq-niega]` |
| M35 | E.py:compile_condition | AND -> OR (afecta a `all`) | E+M+I | matado | `[contains-all-no]` |
| M36 | E.py:compile_condition | OR -> AND (afecta a listas de valores) | E+M+I | matado | `[lista-regla-alguno]` |
| M37 | E.py:compile_leaf | número: igualdad -> subcadena | E+M+I | matado | `[numero-no-es-prefijo]` |
| M38 | E.py:compile_leaf | booleano sin plegar a minúsculas | E+M+I | matado | `[booleano]` |
| P01 | P.py:PySigmaEngine.match (prefiltro) | unión con lista: cuenta doble el evento | E+M+I | matado | `test_union_de_variantes_sin_contar_doble[True]` |
| P02 | P.py:PySigmaEngine.match (sin prefiltro) | unión con lista: cuenta doble el evento | E+M+I; M | superviviente; matado con prueba nueva | `test_union_de_variantes_sin_contar_doble[False]` (nueva) |
| P03 | P.py:PySigmaEngine._variants | conserva B cuando el pipeline de auditoría NO transforma | E+M+I | matado | `test_variante_b_solo_cuando_el_pipeline_de_auditoria_transforma` |
| P04 | P.py:PySigmaEngine._variants | acepta variantes sin `Channel`/`EventID` | E+M+I | matado | `test_reglas_evaluadas_en_orden_de_ruta` |
| P05 | P.py:PySigmaEngine._load_rule | excluye con el motivo de A aunque sea `error_pipeline` | E+M+I | matado | `test_fallo_de_a_evalua_solo_con_b_y_queda_visible` |
| P06 | P.py:PySigmaEngine._load_rule | fallo de B anotado en `variant_a_failed` | E+M+I | matado | `test_variantes_de_cada_regla` |
| P07 | P.py:_build_variant | guardia sin exigir que el pipeline añadiera la condición | E+M+I; M | superviviente; matado con prueba nueva | `test_eventid_propio_de_la_regla_no_cuenta_como_mapeo` (nueva) |
| P08 | P.py:_build_variant | lista de condiciones: `any` -> `all` | E+M+I; M | superviviente; matado con prueba nueva | `test_lista_de_condiciones_dispara_si_casa_alguna` (nueva) |
| P09 | P.py:PySigmaEngine.match (prefiltro) | disparos por variante anotados siempre en A | E+M+I | matado | `test_variante_b_solo_cuando_el_pipeline_de_auditoria_transforma` |
| P10 | P.py:PySigmaEngine._variants | fallo del pipeline de B no se registra | E+M+I | matado | `test_variantes_de_cada_regla` |

Cobertura pedida: plegado de mayúsculas (M01–M06, M12, M22, M38); comodines y escapes (M07–M13);
regex y flags (M14, M15); `cidr` (M16, M17); `lt/lte/gt/gte` (M18–M21); `fieldref` (M22–M24);
`null`/`exists` (M25–M28); expansión de modificadores: `contains`/`startswith`/`endswith` son los
caminos rápidos de M04–M06, `all` es M35, `windash`/`base64offset` son M29 y M30 (`base64` sin
`offset` lo convierte pySigma en un literal, cubierto por M01/M02); any/all de listas (M24, M27,
M31, M33, M36); NOT/AND/OR (M34–M36); unión y clasificación de variantes (P01–P10).

## Notas sobre los equivalentes

1. **M16.** `ipaddress` ya devuelve `False` en `dirección in red` si las versiones difieren
   (`_BaseNetwork.__contains__` lo comprueba antes que nada, Python 3.13), así que quitar
   `address.version == network.version` no cambia ningún resultado. Comprobado: `::1` en
   `10.0.0.0/8`, `10.0.0.1` en `::/0` y `::ffff:10.0.0.1` en `10.0.0.0/8` dan `False`. Se deja la
   comprobación explícita por claridad.
2. **M30.** Si `_expansion_values` no aplana, `compile_leaf` recibe la expansión anidada y la
   compila otra vez con `_any` (su primera rama es `SigmaExpansion`); un `any` de `any` es el mismo
   `any` plano, así que el predicado es idéntico.

# Ronda 3: métricas, etiquetas y lector EVTX (decisión 37)

Mismo método, con el script auxiliar `out/mutar5.py`, que queda fuera del repo. Primera pasada
con las pruebas de antes de este tramo: `test_metrics.py`, `test_labeling.py`,
`test_evtx_reader.py`, `test_runner.py`, `test_integracion.py` y `test_report_cli.py` (columna
«Pruebas»: «6»). Segunda pasada, solo para los supervivientes: se reaplica cada mutante contra
`test_metrics.py` («Me»), `test_labeling.py` («La») y `test_evtx_reader.py` («Ev»), donde van las
pruebas nuevas. Las tasas (`_rate`) viven en `report.py`, no en `metrics.py`, así que R01–R03 mutan
`report.py`. `git diff src/` quedó vacío tras cada mutante y al final.

Resumen: 72 mutantes; 52 matados en la primera pasada; 20 supervivientes, de los que 18 quedan
matados por una prueba nueva y 2 son equivalentes. Ninguna prueba nueva falló sobre el código sin
mutar: no apareció ningún error real en métricas, etiquetas ni lector.

`metrics.py` = `Me.py`, `labeling.py` = `La.py`, `evtx_reader.py` = `Ev.py`, `report.py` = `Re.py`.
En «Mata», una prueba sin fichero está en el de pruebas del mutante (`Me.py` -> `test_metrics.py`,
`La.py` -> `test_labeling.py`, `Ev.py` -> `test_evtx_reader.py`).

| Id | Fichero:función | Cambio | Pruebas | Resultado | Mata |
|---|---|---|---|---|---|
| X01 | Me.py:_rule_hits_label | técnica y táctica intercambiadas | 6 | matado | `test_label_metrics_detected_and_missed` |
| X02 | Me.py:_rule_hits_label | técnica: igualdad exacta (sin padre/hija) | 6; Me | superviviente; matado con prueba nueva | `test_parent_technique_rule_counts_and_detects_subtechnique` (nueva) |
| X03 | Me.py:_rule_hits_label | táctica: igualdad exacta (sin equivalencias) | 6 | matado | `test_split_defense_evasion_tactics_count_and_detect` |
| X04 | Me.py:_label_metrics | crédito sin exigir que regla y muestra casen | 6 | matado | `test_rule_of_another_technique_gives_no_credit` |
| X05 | Me.py:_label_metrics | no salta las muestras con error | 6; Me | superviviente; matado con prueba nueva | `test_errored_sample_gives_no_credit_even_with_hits` (nueva; ver nota 6) |
| X06 | Me.py:_label_metrics | `samples_errored` cuenta las muestras sin error | 6 | matado | `test_label_with_only_errored_samples_stays_as_undetected` |
| X07 | Me.py:_label_metrics | `rules_available` = nº de muestras | 6 | matado | `test_label_metrics_detected_and_missed` |
| X08 | Me.py:_label_metrics | `detected` con `>= 0` | 6 | matado | `test_label_metrics_detected_and_missed` |
| X09 | Me.py:_label_metrics | `detecting_rules` en orden inverso | 6 | matado | `test_split_defense_evasion_tactics_count_and_detect` |
| X10 | Me.py:_label_metrics | etiquetas en orden de aparición | 6 | matado | `test_report_cli.py::test_informe_de_ejemplo_identico_byte_a_byte` |
| X11 | Me.py:compute | oportunidades cuentan también lo no comparable | 6 | matado | `test_rule_metrics_off_target_is_not_counted_as_hit` |
| X12 | Me.py:compute | reglas sobre todas las muestras (también con error) | 6 | matado | `test_errored_samples_are_not_off_target_opportunities` |
| X13 | Me.py:compute | veredicto también en muestras sin etiquetar | 6; Me | **equivalente** | ninguna (ver nota 3) |
| X14 | Me.py:compute | `off_target` absorbe lo no comparable | 6 | matado | `test_rule_metrics_off_target_is_not_counted_as_hit` |
| X15 | Me.py:compute | `fired_samples` solo cuenta lo comparable | 6 | matado | `test_rule_metrics_off_target_is_not_counted_as_hit` |
| X16 | Me.py:compute | `samples_errored` = muestras sin error | 6 | matado | `test_broken_sample_is_reported_and_excluded` |
| X17 | Me.py:compute | `samples_labelled` solo sobre muestras sin error | 6; Me | superviviente; matado con prueba nueva | `test_errored_labelled_sample_counts_as_labelled` (nueva) |
| X18 | Me.py:compute | cobertura de tácticas con la de técnicas | 6 | matado | `test_label_metrics_detected_and_missed` |
| X19 | Me.py:compute | `records_skipped` sin las muestras con error | 6 | matado | `test_integracion.py::test_registros_saltados_en_resumen_y_muestras_parciales` |
| X20 | Me.py:compute | `samples_partial` incluye muestras con error | 6 | matado | `test_integracion.py::test_registros_saltados_en_resumen_y_muestras_parciales` |
| X21 | Me.py:_variants | cuenta la muestra aunque la variante no dispare | 6 | matado | `test_integracion.py::test_run_real_claves_nuevas_del_informe` |
| X22 | Me.py:_variants | variante que la regla no tiene: `0/0` en vez de `None` | 6 | matado | `test_integracion.py::test_regla_sin_variante_b_no_muestra_cero` |
| X23 | Me.py:compute | variantes sobre todas las muestras (también con error) | 6; Me | superviviente; matado con prueba nueva | `test_errored_sample_gives_no_credit_even_with_hits` (nueva; ver nota 6) |
| X24 | Me.py:compute | variantes aunque el motor no las desglose | 6 | matado | `test_integracion.py::test_motor_de_juguete_sin_atribucion` |
| X25 | Me.py:_breakdown | `rules_with_hits` cuenta reglas que disparan | 6; Me | superviviente; matado con prueba nueva | `test_breakdown_rules_with_hits_ignores_off_target_fires` (nueva) |
| X26 | Me.py:_breakdown | valor ausente como `'None'` en vez de `(sin valor)` | 6 | matado | `test_integracion.py::test_motor_de_juguete_sin_atribucion` |
| R01 | Re.py:_rate | redondeo a 2 decimales | 6 | matado | `test_report_cli.py::test_rates_computed_by_hand` |
| R02 | Re.py:_rate | denominador 0 da `0.0` en vez de `null` | 6 | matado | `test_report_cli.py::test_rates_are_null_when_denominator_is_zero` |
| R03 | Re.py:build_report | `off_target_rate` sobre `fired_samples` | 6 | matado | `test_report_cli.py::test_rates_computed_by_hand` |
| L01 | La.py:_symmetric | tabla de equivalencias en un solo sentido | 6 | matado | `test_metrics.py::test_split_defense_evasion_tactics_count_and_detect` |
| L02 | La.py:_TACTIC_EQUIVALENT_PAIRS | equivalencia transitiva (`stealth` ~ `defense-impairment`) | 6 | matado | `test_metrics.py::test_split_defense_evasion_tactics_count_and_detect` |
| L03 | La.py:tactics_match | solo igualdad | 6 | matado | `test_metrics.py::test_split_defense_evasion_tactics_count_and_detect` |
| L04 | La.py:techniques_match | la hija no casa con el padre | 6 | matado | `test_technique_matching_parent_child_but_not_siblings` |
| L05 | La.py:techniques_match | prefijo sin punto | 6; La | **equivalente** | ninguna (ver nota 4) |
| L06 | La.py:labels_from_path | técnica de la ruta sin normalizar la `T` | 6; La | superviviente; matado con prueba nueva | `test_path_technique_with_lowercase_t_is_normalized` (nueva) |
| L07 | La.py:_TECH_IN_PATH | sin lookbehind (`T` dentro de una palabra) | 6; La | superviviente; matado con prueba nueva | `test_path_technique_inside_a_word_is_not_a_technique` (nueva) |
| L08 | La.py:_TECH_IN_PATH | sin lookahead (más de 4 dígitos) | 6 | matado | `test_path_does_not_invent_techniques_from_other_numbers` |
| L09 | La.py:normalize_tactic | guion bajo no es separador | 6; La | superviviente; matado con prueba nueva | `test_path_tactic_with_underscores` (nueva) |
| L10 | La.py:normalize_tactic | sin pasar a minúsculas | 6 | matado | `test_metrics.py::test_label_metrics_detected_and_missed` |
| L11 | La.py:load_sidecar | estado no validado | 6 | matado | `test_sidecar_rejects_invalid_documents[over1-estado desconocido]` |
| L12 | La.py:load_sidecar | commit sin pasar a minúsculas | 6; La | superviviente; matado con prueba nueva | `test_sidecar_commit_is_lowercased` (nueva) |
| L13 | La.py:_COMMIT | regex del commit sin ancla final | 6; La | superviviente; matado con prueba nueva | `test_sidecar_rejects_commit_longer_than_40` (nueva) |
| L14 | La.py:load_sidecar | clave sin normalizar `\` | 6 | matado | `test_sidecar_rejects_keys_colliding_after_normalizing_separators` |
| L15 | La.py:load_sidecar | validación de etiqueta: `and` -> `or` | 6 | matado | `test_sidecar_replaces_path_labels` |
| L16 | La.py:load_sidecar | `dataset.name` no validado | 6 | matado | `test_sidecar_rejects_invalid_documents[over4-dataset]` |
| L17 | La.py:discover_samples | muestra ausente del sidecar: etiquetas por ruta | 6 | matado | `test_sidecar_replaces_path_labels` |
| L18 | La.py:discover_samples | claves huérfanas no son error | 6 | matado | `test_sidecar_orphan_keys_are_an_error` |
| L19 | La.py:discover_samples | orden por `Path` en vez de por texto POSIX | 6 | matado | `test_samples_sorted_by_posix_string_not_by_path_object` |
| L20 | La.py:discover_samples | extensión sensible a mayúsculas | 6; La | superviviente; matado con prueba nueva | `test_extension_match_ignores_case` (nueva) |
| L21 | La.py:missing_from_sidecar | devuelve las que SÍ están | 6 | matado | `test_sidecar_replaces_path_labels` |
| L22 | La.py:rule_matches_sample | regla sin técnicas frente a muestra con técnicas: `False` | 6 | matado | `test_rule_sample_comparison_levels` |
| L23 | La.py:rule_matches_sample | muestra con técnicas: compara también por táctica | 6 | matado | `test_metrics.py::test_rule_of_another_technique_gives_no_credit` |
| L24 | La.py:discover_samples | sidecar: no extrae las tácticas | 6; La | superviviente; matado con prueba nueva | `test_sidecar_tactic_labels_reach_the_sample` (nueva) |
| V01 | Ev.py:EvtxEventReader.read | `records_skipped` no se reinicia | 6 | matado | `test_records_skipped_resets_on_each_read` |
| V02 | Ev.py:_events | consecutivos no se reinician | 6 | matado | `test_scattered_failures_below_cap_do_not_trip_it` |
| V03 | Ev.py:_events | tope de fallos: `>=` -> `>` | 6 | matado | `test_consecutive_failure_cap_is_error` |
| V04 | Ev.py:_events | cero registros también es error | 6 | matado | `test_zero_records_is_valid` |
| V05 | Ev.py:_events | registro saltado no se cuenta | 6 | matado | `test_reads_valid_records_and_skips_bad_ones` |
| V06 | Ev.py:_events | fallo del aplanado no se captura | 6 | matado | `test_reads_valid_records_and_skips_bad_ones` |
| V07 | Ev.py:_to_int | booleano aceptado como entero | 6; Ev | superviviente; matado con prueba nueva | `test_event_id_forms_hex_separators_and_bool` (nueva) |
| V08 | Ev.py:_to_int | base 10 en vez de autodetectar (`0x`) | 6; Ev | superviviente; matado con prueba nueva | `test_event_id_forms_hex_separators_and_bool` (nueva) |
| V09 | Ev.py:_to_int | sin `strip()` | 6; Ev | superviviente; matado con prueba nueva | `test_event_id_forms_hex_separators_and_bool` (nueva; ver nota 5) |
| V10 | Ev.py:flatten_record | `Level`/`Task` presente con `None` se convierte | 6; Ev | superviviente; matado con prueba nueva | `test_null_level_and_provider_without_name_are_omitted` (nueva) |
| V11 | Ev.py:_data_value | `None` no pasa a `""` | 6 | matado | `test_event_data_named_unnamed_repeated_and_empty` |
| V12 | Ev.py:SYSTEM_KEYS | `EventRecordID` fuera de las claves protegidas | 6; Ev | superviviente; matado con prueba nueva | `test_event_record_id_collision_goes_to_prefixed_key` (nueva) |
| V13 | Ev.py:flatten_record | `Provider` sin `Name` da `Provider_Name` `None` | 6; Ev | superviviente; matado con prueba nueva | `test_null_level_and_provider_without_name_are_omitted` (nueva) |
| V14 | Ev.py:_is_panic | interrupciones tratadas como pánico | 6 | matado | `test_interrupts_are_never_swallowed[KeyboardInterrupt]` |
| V15 | Ev.py:EvtxEventReader.read | `OSError` de apertura convertido en `ValueError` | 6 | matado | `test_open_oserror_passes_through` |
| V16 | Ev.py:_flatten_event_data | `Data` sin nombre no forma lista | 6 | matado | `test_unnamed_data_text_list_and_scalar` |
| V17 | Ev.py:_Collector.add | choque con `System` sin prefijo | 6 | matado | `test_event_data_collision_with_system_goes_to_prefixed_key` |
| V18 | Ev.py:flatten_record | `Channel`/`Computer`/`EventRecordID`: `None` no se omite | 6 | matado | `test_missing_optional_system_fields_are_omitted` |
| V19 | Ev.py:_flatten_user_data | `UserData`: incluye el nombre del primer hijo | 6 | matado | `test_user_data_takes_leaves_of_first_child` |

Cobertura pedida: casamiento por técnica o táctica (X01–X04, L03–L05, L22, L23); equivalencia de
tácticas simétrica y no transitiva (L01–L03); `off_target` y `off_target_opportunities` (X11, X12,
X14); tasas, redondeo y `null` con denominador 0 (R01–R03); `rules_available` y `detecting_rules`
(X02, X07, X09); por variante (X21–X24); etiquetas desde la ruta (L06–L10); sidecar: estado,
validación, rutas que faltan y orden (L11–L21, L24); lector: registros corruptos y
`records_skipped` (V01–V06, V14, V15), campos y tipos (V07–V13, V16–V19).

## Notas de la ronda 3

3. **X13 (equivalente).** Una muestra sin etiquetar no tiene técnicas ni tácticas
   (`Sample.labelled` es `bool(techniques or tactics)`), y `rule_matches_sample` devuelve `None`
   en ese caso. Calcular el veredicto sin la guarda da el mismo `None`; la guarda solo ahorra la
   llamada.
4. **L05 (equivalente).** Todas las técnicas que llegan a `techniques_match` pasan por
   `normalize_technique` (reglas del motor de juguete y de pySigma, y sidecar) o por
   `_TECH_IN_PATH` (ruta). Por eso tienen la forma `T\d{4}(\.\d{3})?`. En ese dominio, si
   `a != b` y `a.startswith(b)`, `b` es una técnica de 5 caracteres y `a` es `b` seguida de
   `.ddd`, que equivale a exigir `b + "."`. La equivalencia depende de que todo motor futuro
   normalice las técnicas; con una entrada sin normalizar (`"T10590"` frente a `"T1059"`) el
   mutante sí cambiaría el resultado.
5. **V09** no es equivalente, aunque lo parezca: `int()` ya quita los espacios, pero no los
   separadores ASCII `\x1c`–`\x1f`, que `str.strip()` sí quita. Son 4 de los 29 caracteres de
   Unicode con `isspace()`. La prueba nueva usa `"\x1f4688\x1c"`.
6. **X05 y X23.** El runner deja las muestras con error con `fired == {}` y
   `variant_fired is None`, así que con datos del runner estos mutantes no cambian nada. Aun así,
   `compute` excluye esas muestras de forma explícita. En vez de declararlos equivalentes, la
   prueba nueva fija ese contrato con un `RunResult` construido a mano.
7. **V08 y `EventID` hexadecimal.** La prueba nueva fija que `_to_int` usa `int(..., 0)`:
   acepta `"0x10"`, pero rechaza un decimal con cero a la izquierda (`"010"`) y salta el
   registro. En EVTX el `EventID` es un `uint16` y nunca llega en hexadecimal, así que es un
   comportamiento aceptado aunque no se da en datos reales. Si algún día se pasa a base 10, esta
   prueba se cambia a propósito.

# Ronda 4: cadena de entrada y salida (decisión 38)

Mismo método, con el script auxiliar `out/mutar6.py`, que queda fuera del repo. Primera pasada
con las pruebas de antes de este tramo: `test_runner.py`, `test_report_cli.py`,
`test_integracion.py`, `test_pysigma_engine.py` y `test_toy.py` (columna «Pruebas»: «5»).
Segunda pasada, solo para los supervivientes: se reaplica cada mutante contra el fichero donde va
su prueba nueva: `test_runner.py` («Ru»), `test_report_cli.py` («Rc»), `test_integracion.py`
(«I») y `test_pysigma_engine.py` («M»). `clean_author` vive en `models.py`, así que A01–A06 mutan
`models.py`. `git diff src/` quedó vacío tras cada mutante y al final.

Resumen: 87 mutantes; 55 matados en la primera pasada; 32 supervivientes, de los que 31 quedan
matados por una prueba nueva y 1 es equivalente. Ninguna prueba nueva falló sobre el código sin
mutar: no apareció ningún error real en la cadena de entrada y salida.

`runner.py` = `Ru.py`, `cli.py` = `Cl.py`, `report.py` = `Re.py`, `pysigma_engine.py` = `P.py`,
`models.py` = `Mo.py`. En «Mata», una prueba nueva sin fichero está en el de su segunda pasada.

| Id | Fichero:función | Cambio | Pruebas | Resultado | Mata |
|---|---|---|---|---|---|
| U01 | Ru.py:run | muestras en orden inverso | 5 | matado | `test_report_cli.py::test_informe_de_ejemplo_identico_byte_a_byte` |
| U02 | Ru.py:run | progreso empieza en 0 | 5 | matado | `test_integracion.py::test_run_real_claves_nuevas_del_informe` |
| U03 | Ru.py:run | progreso con total = nº de reglas | 5 | matado | `test_integracion.py::test_run_real_claves_nuevas_del_informe` |
| U04 | Ru.py:run | ValueError por muestra aborta la ejecución | 5 | matado | `test_runner.py::test_valueerror_text_uses_relative_path` |
| U05 | Ru.py:run | OSError por muestra aborta la ejecución | 5 | matado | `test_runner.py::test_oserror_text_has_no_absolute_path` |
| U06 | Ru.py:run | muestra con error: records_skipped no se anota | 5 | matado | `test_integracion.py::test_registros_saltados_en_resumen_y_muestras_parciales` |
| U07 | Ru.py:run | muestra correcta: records_skipped = 0 | 5 | matado | `test_integracion.py::test_registros_saltados_en_resumen_y_muestras_parciales` |
| U08 | Ru.py:run | event_count = nº de reglas disparadas | 5 | matado | `test_report_cli.py::test_informe_de_ejemplo_identico_byte_a_byte` |
| U09 | Ru.py:run | variants_reported siempre False | 5 | matado | `test_integracion.py::test_run_real_claves_nuevas_del_informe` |
| U10 | Ru.py:run | variant_fired sin copiar (alias del motor) | 5; Ru | superviviente; matado con prueba nueva | `test_variant_hits_are_copied_per_sample` (nueva; ver nota 9) |
| U11 | Ru.py:_safe_error | OSError con el texto completo (ruta incluida) | 5; Ru | superviviente; matado con prueba nueva | `test_oserror_text_is_only_type_and_strerror` (nueva) |
| U12 | Ru.py:_safe_error | carpeta sustituida antes que el fichero | 5 | matado | `test_runner.py::test_valueerror_text_uses_relative_path` |
| C01 | Cl.py:load_inputs_meta | clave fuera de la lista blanca no se rechaza aparte | 5 | matado | `test_integracion.py::test_inputs_meta_invalido_sale_con_2[doc0]` |
| C02 | Cl.py:load_inputs_meta | fullmatch -> match | 5 | matado | `test_integracion.py::test_inputs_meta_invalido_sale_con_2[doc3]` |
| C03 | Cl.py:load_inputs_meta | valor no texto no se rechaza | 5 | matado | `test_integracion.py::test_inputs_meta_invalido_sale_con_2[doc4]` |
| C04 | Cl.py:load_inputs_meta | hexadecimales sin pasar a minúsculas | 5 | matado | `test_integracion.py::test_inputs_meta_valido_y_normalizado` |
| C05 | Cl.py:load_inputs_meta | rules_release también a minúsculas | 5; I | superviviente; matado con prueba nueva | `test_inputs_meta_release_conserva_mayusculas_y_tope` (nueva) |
| C06 | Cl.py:INPUTS_META_FORMATS | rules_release sin tope de longitud | 5; I | superviviente; matado con prueba nueva | `test_inputs_meta_release_conserva_mayusculas_y_tope` (nueva) |
| C07 | Cl.py:INPUTS_META_FORMATS | `rules_release` puede empezar por `.`, `_` o `-` | 5; I | superviviente; matado con prueba nueva | `test_inputs_meta_release_conserva_mayusculas_y_tope` (nueva) |
| C08 | Cl.py:load_inputs_meta | salida sin ordenar por clave | 5; I | superviviente; matado con prueba nueva | `test_inputs_meta_ordenado_por_clave` (nueva) |
| C09 | Cl.py:load_inputs_meta | no exige un objeto JSON | 5 | matado | `test_integracion.py::test_inputs_meta_invalido_sale_con_2[doc9]` |
| C10 | Cl.py:_check_meta_vs_sidecar | no comprueba que meta traiga dataset_commit | 5; I | superviviente; matado con prueba nueva | `test_inputs_meta_sin_dataset_commit_no_se_coteja` (nueva) |
| C11 | Cl.py:_cmd_run | cotejo meta/sidecar no se llama | 5 | matado | `test_integracion.py::test_inputs_meta_commit_distinto_del_sidecar_sale_con_2` |
| C12 | Cl.py:main | falta de dependencia sale con 1 | 5 | matado | `test_integracion.py::test_falta_sigma_mensaje_claro_y_codigo_2` |
| C13 | Cl.py:main | KeyError no se convierte en salida 2 | 5; I | superviviente; matado con prueba nueva | `test_keyerror_sale_con_2` (nueva) |
| C14 | Cl.py:_missing_optional | prefijo en vez de raíz exacta | 5 | matado | `test_integracion.py::test_otro_import_error_se_propaga[sigmabench.pysigma_engine]` |
| C15 | Cl.py:_missing_optional | nombre completo en vez de raíz | 5; I | superviviente; matado con prueba nueva | `test_missing_optional_raiz_exacta[sigma.collection-sigma.collection]` (nueva) |
| C16 | Cl.py:_missing_optional | sin guarda de exc.name None | 5; I | superviviente; matado con prueba nueva | `test_missing_optional_raiz_exacta[None-None]` (nueva) |
| C17 | Cl.py:_require_dir | basta con que exista (un fichero vale) | 5; I | superviviente; matado con prueba nueva | `test_require_dir_exige_directorio_y_no_filtra_rutas` (nueva) |
| C18 | Cl.py:_require_dir | mensaje con la ruta completa | 5; I | superviviente; matado con prueba nueva | `test_require_dir_exige_directorio_y_no_filtra_rutas` (nueva) |
| C19 | Cl.py:_cmd_run | no comprueba --rules | 5 | matado | `test_report_cli.py::test_cli_labels_and_errors` |
| C20 | Cl.py:_cmd_run | éxito sale con 1 | 5 | matado | `test_report_cli.py::test_cli_writes_reports_with_lf_only` |
| C21 | Cl.py:_describe_error | filename con la ruta completa | 5 | matado | `test_report_cli.py::test_cli_error_does_not_leak_absolute_paths` |
| C22 | Cl.py:_cmd_run | report.md sin forzar LF | 5 | matado | `test_report_cli.py::test_cli_writes_reports_with_lf_only` |
| C23 | Cl.py:_cmd_labels | labels no comprueba el directorio | 5; I | superviviente; matado con prueba nueva | `test_require_dir_exige_directorio_y_no_filtra_rutas` (nueva) |
| S01 | Re.py:_cell | escapa `\|` antes que la barra invertida | 5 | matado | `test_integracion.py::test_autor_y_enlace_codificado_con_rules_commit` |
| S02 | Re.py:_cell | CRLF no se trata como un solo salto | 5 | matado | `test_integracion.py::test_markdown_escapa_autor_con_barra_y_salto` |
| S03 | Re.py:_cell | CR suelto no se aplana | 5; Rc | superviviente; matado con prueba nueva | `test_cell_aplana_cr_y_crlf` (nueva) |
| S04 | Re.py:rule_url | ruta sin codificar | 5 | matado | `test_integracion.py::test_autor_y_enlace_codificado_con_rules_commit` |
| S05 | Re.py:rule_url | codifica también la barra | 5 | matado | `test_integracion.py::test_autor_y_enlace_codificado_con_rules_commit` |
| S06 | Re.py:rule_url | sin guarda de source vacío | 5; Rc | superviviente; matado con prueba nueva | `test_rule_url_sin_ruta_o_sin_commit` (nueva) |
| S07 | Re.py:check_rules_root | rules/rules: basta con 2 partes | 5; Rc | superviviente; matado con prueba nueva | `test_check_rules_root_por_ruta[rules/rules-x.yml-True]` (nueva) |
| S08 | Re.py:check_rules_root | primera parte no se comprueba | 5 | matado | `test_integracion.py::test_rules_commit_exige_la_raiz_de_la_release` |
| S09 | Re.py:_is_release_top | prefijo rules sin guion | 5; Rc | superviviente; matado con prueba nueva | `test_check_rules_root_por_ruta[rulesx/a.yml-False]` (nueva) |
| S10 | Re.py:_rules_commit | toy también usa rules_commit | 5 | matado | `test_integracion.py::test_variante_fallida_lleva_ruta_autor_y_enlace` |
| S11 | Re.py:is_provisional | solo draft es provisional | 5 | matado | `test_integracion.py::test_run_real_atribucion_y_cabecera_provisional` |
| S12 | Re.py:is_provisional | toy también provisional | 5 | matado | `test_report_cli.py::test_informe_de_ejemplo_identico_byte_a_byte` |
| S13 | Re.py:to_markdown | título sin la marca PROVISIONAL | 5 | matado | `test_integracion.py::test_run_real_atribucion_y_cabecera_provisional` |
| S14 | Re.py:_provisional_header | sin la nota de técnicas por nombre de fichero | 5; Rc | superviviente; matado con prueba nueva | `test_cabecera_provisional_avisa_de_tecnicas_por_nombre` (nueva) |
| S15 | Re.py:_excluded | excluidas sin ordenar | 5 | matado | `test_integracion.py::test_lista_de_excluidas_ordenada_y_sin_detalle` |
| S16 | Re.py:_variant_failed | fallos de variante sin ordenar | 5 | matado | `test_integracion.py::test_reglas_con_una_variante_fallida_en_el_informe` |
| S17 | Re.py:_excluded | by_reason sin ordenar | 5; Rc | superviviente; matado con prueba nueva | `test_markdown_motivos_de_exclusion_ordenados` (nueva) |
| S18 | Re.py:to_markdown | Markdown con CRLF | 5 | matado | `test_report_cli.py::test_cli_writes_reports_with_lf_only` |
| S19 | Re.py:attribution | release sin enlace a su etiqueta | 5 | matado | `test_integracion.py::test_run_real_atribucion_y_cabecera_provisional` |
| S20 | Re.py:attribution | commit del conjunto omitido | 5 | matado | `test_integracion.py::test_run_real_atribucion_y_cabecera_provisional` |
| S21 | Re.py:attribution | rules_commit nunca citado | 5 | matado | `test_integracion.py::test_autor_y_enlace_codificado_con_rules_commit` |
| S22 | Re.py:to_markdown | atribución repetida en límites | 5 | matado | `test_integracion.py::test_run_real_atribucion_y_cabecera_provisional` |
| S23 | Re.py:_variant_comparison_lines | ambas con or | 5 | matado | `test_report_cli.py::test_markdown_comparacion_por_variante` |
| S24 | Re.py:_variant_comparison_lines | «(y 0 más)» con exactamente el límite | 5; Rc | superviviente; matado con prueba nueva | `test_markdown_comparacion_justo_en_el_limite` (nueva) |
| S25 | Re.py:_variant_comparison_lines | ids sin ordenar | 5 | matado | `test_report_cli.py::test_markdown_comparacion_por_variante` |
| S26 | Re.py:_variant_comparison_lines | «sin desglose» siempre visible | 5 | matado | `test_report_cli.py::test_markdown_comparacion_por_variante` |
| S27 | Re.py:_source_cell | corchetes sin escapar | 5; Rc | superviviente; matado con prueba nueva | `test_source_cell_escapa_corchetes` (nueva) |
| S28 | Re.py:_variant_comparison_lines | límite de ids desplazado | 5 | matado | `test_report_cli.py::test_markdown_comparacion_por_variante` |
| G01 | P.py:_load_rule | producto vacío excluido como no windows antes que status/errores | 5; M | superviviente; matado con prueba nueva | `test_cascada_status_antes_que_producto_ausente_y_errores` (nueva) |
| G02 | P.py:_load_rule | status deprecated/unsupported no se excluye | 5 | matado | `test_pysigma_engine.py::test_reglas_evaluadas_en_orden_de_ruta` |
| G03 | P.py:_load_rule | errores de la regla antes que el status | 5; M | superviviente; matado con prueba nueva | `test_cascada_status_antes_que_producto_ausente_y_errores` (nueva) |
| G04 | P.py:_load_rule | sin id no se excluye | 5 | matado | `test_pysigma_engine.py::test_carga_determinista_y_repetible` |
| G05 | P.py:_load_rule | id duplicado antes de construir variantes | 5; M | superviviente; matado con prueba nueva | `test_id_repetido_sin_mapeo_se_excluye_por_mapeo_no_por_duplicado` (nueva) |
| G06 | P.py:_load_rule | sin variante y sin fallos: error_pipeline en vez de sin mapeo | 5 | matado | `test_pysigma_engine.py::test_exclusion_con_motivo[rules-extra/no_mapping.yml-logsource_sin_mapeo]` |
| G07 | P.py:_build_variant | clave de grupo constante (un solo grupo) | 5 | matado | `test_integracion.py::test_run_real_claves_nuevas_del_informe` |
| G08 | P.py:_build_variant | guardia con solape parcial de campos | 5; M | **equivalente** | ninguna (ver nota 8) |
| G09 | P.py:_GUARD_FIELDS | EventID fuera de la guardia | 5; M | superviviente; matado con prueba nueva | `test_prefiltro_agrupa_por_channel_y_eventid` (nueva) |
| G10 | P.py:load_rules | ruta relativa sin as_posix | 5 | matado | `test_integracion.py::test_run_real_claves_nuevas_del_informe` |
| G11 | P.py:load_rules | orden de ficheros por Path | 5; M | superviviente; matado con prueba nueva | `test_orden_de_carga_por_texto_posix` y `..._portable` (nuevas; ver nota 10) |
| G12 | P.py:_load_rule | origin de una regla en la raíz = su nombre | 5 | matado | `test_pysigma_engine.py::test_acepta_yaml_y_yml` |
| G13 | P.py:load_rules | variant_a_failed sin ordenar | 5; M | superviviente; matado con prueba nueva | `test_variant_a_failed_ordenada_por_id` (nueva) |
| G14 | P.py:_classify | agregación (pipe syntax) no se reconoce | 5 | matado | `test_pysigma_engine.py::test_exclusion_con_motivo[rules-extra/aggregation.yml-correlacion_agregacion]` |
| G15 | P.py:_author | lista de autores unida con espacio | 5; M | superviviente; matado con prueba nueva | `test_autor_en_lista_se_une_con_coma` (nueva) |
| G16 | P.py:load_rules | documento sin reglas ni filtros no se excluye | 5; M | superviviente; matado con prueba nueva | `test_documento_sin_reglas_se_excluye` (nueva) |
| G17 | P.py:_brief | detalle sin enmascarar rutas | 5; M | superviviente; matado con prueba nueva | `test_brief_enmascara_rutas_y_recorta` (nueva) |
| G18 | P.py:_load_rule | status_ sin la cascada: deprecated como unsupported | 5 | matado | `test_pysigma_engine.py::test_exclusion_con_motivo[rules-extra/deprecated.yml-status_deprecated]` |
| A01 | Mo.py:clean_author | vacío tras limpiar da '' en vez de None | 5 | matado | `test_integracion.py::test_clean_author_quita_correos[mailto:persona@ejemplo.org-expected6]` |
| A02 | Mo.py:clean_author | sin strip de separadores sueltos | 5 | matado | `test_integracion.py::test_clean_author_quita_correos[...]` |
| A03 | Mo.py:clean_author | alias solo no pierde los paréntesis | 5 | matado | `test_integracion.py::test_clean_author_quita_correos[...]` |
| A04 | Mo.py:clean_author | una sola pasada de limpieza | 5; I | superviviente; matado con prueba nueva | `test_clean_author_quita_correos[...]` (dos casos nuevos) |
| A05 | Mo.py:EMAIL_RE | sin mailto: | 5 | matado | `test_integracion.py::test_clean_author_quita_correos[mailto:persona@ejemplo.org-expected6]` |
| A06 | Mo.py:clean_author | corchetes vacíos no se quitan | 5 | matado | `test_integracion.py::test_clean_author_quita_correos[...]` |

Cobertura pedida: orden de las muestras y progreso (U01–U03); errores por muestra y su texto
(U04, U05, U11, U12); `records_skipped` (U06, U07); disparos por variante (U09, U10); lista
blanca y formatos de `--inputs-meta` (C01–C09); cotejo `dataset_commit`/sidecar (C10, C11);
códigos de salida (C12, C13, C20); `_missing_optional` con raíz exacta (C14–C16); `_require_dir`
(C17–C19, C23); escape de celdas (S01–S03, S27); `rule_url` (S04–S06); `check_rules_root`
(S07–S10); cabecera PROVISIONAL (S11–S14); orden de listas (S15–S17, S25); LF (S18, C22);
`attribution` (S19–S22); comparación por variante (S23–S26, S28); cascada de motivos de
exclusión (G01–G06, G14, G16, G18); prefiltro por logsource (G07–G09); ruta relativa y orden
(G10, G11, G13); autor (G15, A01–A06).

## Notas de la ronda 4

8. **G08 (equivalente).** Con `fields & _GUARD_FIELDS` en vez de `fields <= _GUARD_FIELDS`,
   un nodo añadido por el pipeline pasaría al guardia si comparte algún campo con
   `{Channel, EventID}`, aunque traiga otros. Se recorrieron 29 categorías y 20 servicios de
   Windows con las dos variantes de pipeline (pySigma de `uv.lock`): los nodos añadidos solo usan
   `Channel`, `EventID`, `EventType` y `OperationType`, y cada uno tiene sus campos contenidos en
   `{Channel, EventID}` o disjuntos de ese conjunto (los de registro: `EventType`,
   `OperationType`). Nunca hay un solape parcial, así que el mutante no cambia nada. Dejaría de
   ser equivalente si una versión futura de los pipelines añadiera un OR que mezcle `Channel` o
   `EventID` con otro campo.
9. **U10.** `PySigmaEngine.match` crea un `last_variant_hits` nuevo en cada llamada, así que con
   el motor real guardar la referencia en vez de una copia no cambia nada. El protocolo
   `ReportsVariantHits` no lo garantiza; la prueba nueva fija la copia con un motor de prueba que
   reutiliza su diccionario.
10. **G11.** La prueba usa `a.yml` y `B.yml`: en Windows, `WindowsPath` ordena sin distinguir
   mayúsculas («a» antes que «B») y el texto POSIX no («B» antes que «a»). En Linux los dos órdenes
   coinciden en ese caso. Por eso hay una segunda prueba, portable: `a.yml` frente a `a/x.yml`.
   Por texto, `.` va antes que `/`; por partes de `Path`, `a` va antes que `a.yml`. Mata el
   mutante en cualquier sistema (reaplicado y confirmado).

# Ronda 5: motor y lector de juguete (decisión 41b)

Mismo método, sobre `toy.py` (`T.py`), con `test_toy.py`, `test_robustez.py` y
`test_integracion.py`. La ronda se hizo en dos tiempos.
- La primera pasada quedó a medias al pararse el tramo.
- La final reaplicó los 47 mutantes, de uno en uno y en un solo proceso, contra las pruebas
  nuevas de `test_toy.py` (sección «Ronda 5»).

Resumen: 47 mutantes; 44 matados; 3 supervivientes. De estos, 2 se matan endureciendo una
prueba existente (K40 y K41) y 1 es equivalente (K05). Además, la ronda y las pruebas de
propiedades del mismo tramo encontraron **tres errores reales**, arreglados con una prueba que
fallaba antes:
- **`toy.py`:** el lector JSONL usaba `splitlines`, que corta en U+2028, U+2029 y U+0085 dentro
  de cadenas JSON válidas (lo cubre `test_jsonl_separa_solo_por_salto_de_linea`, K47).
- **`models.py`:** `clean_author` podía juntar dos trozos en un correo nuevo al quitar otro.
- **`sigma_eval.py`:** el camino por expresión regular (comodines en medio) plegaba las
  mayúsculas con `re.IGNORECASE` y los atajos con `str.lower`, así que «ı» casaba con «I» según
  dónde fueran los comodines. Además, `str.lower` sobre la cadena entera depende del contexto
  («ΑΣ*» no casaba con «ΑΣx») y alarga «İ», de modo que `?` contaba mal. Ahora todos los caminos
  pliegan con `fold_text`: `lower` carácter a carácter, sin contexto, conservando la longitud y
  con la sigma final como sigma. Por eso «İ» ya no casa con «i». M12 (ronda 1) describe un plegado que ya no existe. Los
  informes de ejemplo y provisional no cambian.

| Id | Fichero:función | Cambio | Resultado | Mata |
|---|---|---|---|---|
| K01 | T.py:load_rules | reglas sin ordenar por ruta | matado | `test_toy.py::test_toy_engine_reads_status_level_and_sorts_by_posix_path` |
| K02 | T.py:load_rules | orden por str(ruta) en vez de as_posix | matado | `test_toy.py::test_reglas_de_subcarpetas_ordenadas_por_ruta_posix` |
| K03 | T.py:load_rules | orden inverso | matado | `test_toy.py::test_toy_engine_reads_status_level_and_sorts_by_posix_path` |
| K04 | T.py:load_rules | no vacía las reglas de una carga anterior | matado | `test_toy.py::test_recargar_vacia_las_reglas_anteriores` |
| K05 | T.py:load_rules | raíz sin resolve() | equivalente (nota 11) | — |
| K06 | T.py:load_rules | glob en vez de rglob (sin subcarpetas) | matado | `test_toy.py::test_reglas_de_subcarpetas_ordenadas_por_ruta_posix` |
| K07 | T.py:load_rules | lee todos los ficheros, no solo .json | matado | `test_toy.py::test_reglas_de_subcarpetas_ordenadas_por_ruta_posix` |
| K08 | T.py:load_rules | duplicados: solo ids consecutivos | matado | `test_toy.py::test_ids_duplicados_se_detectan_aunque_no_sean_consecutivos` |
| K09 | T.py:load_rules | duplicados: no se comprueban | matado | `test_toy.py::test_toy_engine_rejects_unsupported_modifier_and_duplicate_ids` |
| K10 | T.py:load_rules | duplicados: se comparan los títulos | matado | `test_toy.py::test_ids_duplicados_se_detectan_aunque_no_sean_consecutivos` |
| K11 | T.py:load_rules | id sin pasar a texto | matado | `test_toy.py::test_id_y_titulo_se_guardan_como_texto` |
| K12 | T.py:load_rules | título por defecto vacío en vez del id | matado | `test_toy.py::test_id_y_titulo_se_guardan_como_texto` |
| K13 | T.py:load_rules | título sin pasar a texto | matado | `test_toy.py::test_id_y_titulo_se_guardan_como_texto` |
| K14 | T.py:load_rules | técnicas y tácticas intercambiadas | matado | `test_toy.py::test_tags_author_y_campos_opcionales_de_la_regla` |
| K15 | T.py:load_rules | clave de tags equivocada | matado | `test_toy.py::test_tags_author_y_campos_opcionales_de_la_regla` |
| K16 | T.py:load_rules | author sin clean_author | matado | `test_toy.py::test_tags_author_y_campos_opcionales_de_la_regla` |
| K17 | T.py:load_rules | author_email_omitted siempre False | matado | `test_toy.py::test_tags_author_y_campos_opcionales_de_la_regla` |
| K18 | T.py:load_rules | author sin pasar a texto | matado | `test_toy.py::test_tags_author_y_campos_opcionales_de_la_regla` |
| K19 | T.py:_opt_str | valor falso (cadena vacía) se vuelve None | matado | `test_toy.py::test_tags_author_y_campos_opcionales_de_la_regla` |
| K20 | T.py:load_rules | status leído de level | matado | `test_toy.py::test_toy_engine_reads_status_level_and_sorts_by_posix_path` |
| K21 | T.py:load_rules | source = solo el nombre del fichero | matado | `test_toy.py::test_reglas_de_subcarpetas_ordenadas_por_ruta_posix` |
| K22 | T.py:load_rules | source con str(ruta) en vez de as_posix | matado | `test_toy.py::test_reglas_de_subcarpetas_ordenadas_por_ruta_posix` |
| K23 | T.py:_ToyRule | startswith fuera de la lista blanca | matado | `test_toy.py::test_comparaciones_del_motor_de_juguete` |
| K24 | T.py:_ToyRule | modificadores sin validar | matado | `test_toy.py::test_toy_engine_rejects_unsupported_modifier_and_duplicate_ids` |
| K25 | T.py:_field_matches | contains invertido (ev in cv) | matado | `test_toy.py::test_comparaciones_del_motor_de_juguete` |
| K26 | T.py:_field_matches | endswith evalúa startswith | matado | `test_toy.py::test_toy_engine_counts_events_and_is_case_insensitive` |
| K27 | T.py:_field_matches | igualdad evalúa contiene | matado | `test_toy.py::test_comparaciones_del_motor_de_juguete` |
| K28 | T.py:_norm | sin pasar a minúsculas | matado | `test_toy.py::test_toy_engine_counts_events_and_is_case_insensitive` |
| K29 | T.py:_norm | casefold en vez de lower | matado | `test_toy.py::test_comparaciones_del_motor_de_juguete` |
| K30 | T.py:_norm | números sin pasar a texto | matado | `test_toy.py::test_comparaciones_del_motor_de_juguete` |
| K31 | T.py:_field_matches | una lista de la regla no es OR | matado | `test_toy.py::test_toy_engine_counts_events_and_is_case_insensitive` |
| K32 | T.py:_field_matches | sin coincidencia devuelve True | matado | `test_toy.py::test_toy_engine_counts_events_and_is_case_insensitive` |
| K33 | T.py:matches | all -> any (los campos no son AND) | matado | `test_toy.py::test_toy_engine_counts_events_and_is_case_insensitive` |
| K34 | T.py:match | cuenta 1 por regla en vez de eventos | matado | `test_toy.py::test_match_cuenta_eventos_no_reglas` |
| K35 | T.py:read | extensión .jsonl sin pasar a minúsculas | matado | `test_toy.py::test_lector_extension_jsonl_en_mayusculas_y_lineas_en_blanco` |
| K36 | T.py:read | línea de solo espacios no se salta | matado | `test_toy.py::test_lector_extension_jsonl_en_mayusculas_y_lineas_en_blanco` |
| K37 | T.py:read | .json no exige una lista | matado | `test_toy.py::test_lector_json_exige_una_lista_aunque_sea_un_objeto` |
| K38 | T.py:read | RecursionError del lector sin capturar | matado | `test_robustez.py::test_lector_json_anidado_es_error_de_la_muestra` |
| K39 | T.py:load_rules | RecursionError de la regla sin capturar | matado | `test_robustez.py::test_regla_de_juguete_anidada_es_valueerror` |
| K40 | T.py:read | error de anidado del lector sin nombre de fichero | superviviente; matado con prueba endurecida | `test_robustez.py::test_lector_json_anidado_es_error_de_la_muestra` |
| K41 | T.py:load_rules | error de anidado de la regla sin nombre de fichero | superviviente; matado con prueba endurecida | `test_robustez.py::test_regla_de_juguete_anidada_es_valueerror` |
| K42 | T.py:load_rules | JSON no válido de la regla sin nombre de fichero | matado | `test_toy.py::test_toy_engine_rejects_malformed_rule_files_naming_the_file` |
| K43 | T.py:load_rules | regla leída con la codificación por defecto | matado | `test_toy.py::test_regla_con_texto_no_ascii_se_lee_en_utf8` |
| K44 | T.py:read | muestra leída con la codificación por defecto | matado | `test_toy.py::test_jsonl_separa_solo_por_salto_de_linea` |
| K45 | T.py:load_rules | detection no tiene que ser un objeto | matado | `test_toy.py::test_toy_engine_rejects_malformed_rule_files_naming_the_file` |
| K46 | T.py:read | evento que no es objeto no se rechaza | matado | `test_toy.py::test_json_reader_supports_jsonl_and_rejects_non_objects` |
| K47 | T.py:read | JSONL: salto de línea por splitlines (U+2028 dentro de una cadena) | matado | `test_toy.py::test_jsonl_separa_solo_por_salto_de_linea` |

## Notas de la ronda 5

11. **K05 (equivalente).** Si se quita `resolve()` de la raíz de reglas, no cambia nada
    observable. `root` solo se usa para `rglob` y para `relative_to`, y `rglob` devuelve rutas
    con el mismo prefijo que la raíz sin resolver. Por eso la ruta relativa, el orden y `source`
    salen idénticos.
12. **K02, K22, K43 y K44 dependen del sistema.** Sus pruebas solo los matan en Windows:
    - K02 y K22 usan `str(ruta)`, que en Windows lleva el separador `\`;
    - K43 y K44 leen con la codificación por defecto, que en Windows es cp1252.

    En Linux, o con el modo UTF-8 de Python, esas pruebas también pasan con el mutante. La ronda
    se ejecutó en Windows.

# Ronda 6: plegado, regex, `status`, autores y EVTX corrupto (decisiones 44 y 45)

Mismo método: un mutante cada vez, en un solo proceso, con restauración de los bytes. Se aplican
al código nuevo de los tramos 9 a 11 (L01–L32) y a la comprobación de EVTX corrupto (L33–L47).
`models.py` = `Mo.py`; `evtx_reader.py` = `X.py`; el resto, como en las rondas anteriores.

Resumen: 47 mutantes; 36 matados por las pruebas que ya tenía el tramo; 4 supervivientes matados
con una prueba nueva (L16, L18, L29 y L34); 7 equivalentes. La ronda no encontró errores reales. Sí
descubrió código muerto en `_corruption`: comprobaba la cabecera del fichero, que la biblioteca ya
valida al abrir, y se eliminó. L33–L47 se pasaron sobre la versión final de esa función.

| Id | Fichero:función | Cambio | Resultado | Mata |
|---|---|---|---|---|
| L01 | E.py:fold_text | sin vía ASCII (pasa a la vía rápida general) | equivalente (nota 13) | — |
| L02 | E.py:fold_text | vía ASCII no pliega (devuelve el texto) | matado | `test_sigma_eval.py::test_modificador[igual-ignora-mayusculas]` |
| L03 | E.py:fold_text | vía rápida sin replace(ς, σ) | matado | `test_sigma_eval.py::test_modificador[sigma-final-startswith]` |
| L04 | E.py:fold_text | comprobación de longitud invertida (== a !=) | matado | `test_sigma_eval.py::test_modificador[i-con-punto-es-un-caracter-para-interrogacion]` |
| L05 | E.py:fold_text | comprobación de longitud siempre verdadera | matado | `test_sigma_eval.py::test_modificador[i-con-punto-es-un-caracter-para-interrogacion]` |
| L06 | E.py:fold_text | comprobación de longitud siempre falsa (siempre carácter a carácter) | equivalente (nota 13) | — |
| L07 | E.py:fold_text | comprobación de longitud <= en vez de == | equivalente (nota 13) | — |
| L08 | E.py:_fold_char | no conserva la longitud (devuelve lower aunque se alargue) | matado | `test_sigma_eval.py::test_modificador[i-con-punto-es-un-caracter-para-interrogacion]` |
| L09 | E.py:_fold_char | no iguala la sigma final | matado | `test_propiedades.py::test_modificadores_de_texto_equivalen_a_la_referencia_directa` |
| L10 | E.py:_string_matcher | fold() de reglas con lower | matado | `test_sigma_eval.py::test_modificador[sigma-final-igual-literal]` |
| L11 | E.py:_string_matcher | igualdad: lower en vez de fold_text | matado | `test_sigma_eval.py::test_modificador[sigma-final-igual-literal]` |
| L12 | E.py:_string_matcher | endswith: lower en vez de fold_text | matado | `test_propiedades.py::test_modificadores_de_texto_equivalen_a_la_referencia_directa` |
| L13 | E.py:_string_matcher | startswith: lower en vez de fold_text | matado | `test_propiedades.py::test_modificadores_de_texto_equivalen_a_la_referencia_directa` |
| L14 | E.py:_string_matcher | contains: lower en vez de fold_text | matado | `test_propiedades.py::test_modificadores_de_texto_equivalen_a_la_referencia_directa` |
| L15 | E.py:_string_matcher | regex de comodines: lower en vez de fold_text | matado | `test_sigma_eval.py::test_modificador[sigma-final-sufijo-comodin]` |
| L16 | E.py:_fieldref_leaf | fieldref: lower en vez de fold_text | superviviente; matado con prueba nueva | `test_mutacion6.py::test_fieldref_pliega_la_sigma_final_sin_contexto` |
| L17 | E.py:compile_leaf | número: lower en vez de fold_text | equivalente (nota 14) | — |
| L18 | E.py:compile_leaf | número: sin plegar el evento | superviviente; matado con prueba nueva | `test_mutacion6.py::test_numero_en_texto_se_compara_sin_distinguir_mayusculas` |
| L19 | E.py:compile_leaf | número: literal sin lower | equivalente (nota 15) | — |
| L20 | E.py:compile_leaf | booleano: lower en vez de fold_text | equivalente (nota 14) | — |
| L21 | E.py:compile_leaf | booleano: sin plegar el evento | matado | `test_sigma_eval.py::test_modificador[booleano]` |
| L22 | E.py:compile_leaf | booleano: literal sin lower | matado | `test_sigma_eval.py::test_modificador[booleano]` |
| L23 | E.py:_regex_leaf | OverflowError sin capturar | matado | `test_ramas.py::test_regex_que_python_no_compila_por_tamano_no_es_error_inesperado[desbordamiento]` |
| L24 | E.py:_regex_leaf | RecursionError sin capturar | matado | `test_ramas.py::test_regex_que_python_no_compila_por_tamano_no_es_error_inesperado[recursion]` |
| L25 | P.py:_load_rule | guarda de status vuelve a is not None | matado | `test_fuzz.py::test_status_invalido_excluye_la_regla_y_sigue[bogus]` |
| L26 | Mo.py:_tidy | una sola pasada | matado | `test_integracion.py::test_clean_author_quita_correos` |
| L27 | Mo.py:_tidy | sin parada en el punto fijo (siempre el tope) | equivalente (nota 16) | — |
| L28 | Mo.py:clean_author | una sola pasada (tope de 1) | matado | `test_integracion.py::test_clean_author_quita_correos` |
| L29 | Mo.py:clean_author | tope de 2 | superviviente; matado con prueba nueva | `test_mutacion6.py::test_clean_author_necesita_varias_pasadas_con_correos_anidados` |
| L30 | Mo.py:clean_author | no vuelve a llamar a remove_emails | matado | `test_integracion.py::test_clean_author_quita_correos` |
| L31 | Mo.py:clean_author | al agotar el tope devuelve el texto en vez de None | matado | `test_propiedades.py::test_clean_author_no_empalma_un_correo_al_quitar_otro` |
| L32 | T.py:read | JSONL: splitlines en vez de split(salto de línea) | matado | `test_toy.py::test_jsonl_separa_solo_por_salto_de_linea` |
| L33 | X.py:_events | no comprueba la corrupción | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[sin-chunk]` |
| L34 | X.py:_events | la comprueba aunque haya eventos | superviviente; matado con prueba nueva | `test_fuzz.py::test_evtx_truncado_conserva_los_eventos_leidos` |
| L35 | X.py:read | nunca pasa la ruta (origen nativo) | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[sin-chunk]` |
| L36 | X.py:read | la pasa también con orígenes inyectados | matado | `test_evtx_reader.py::test_zero_records_is_valid` |
| L37 | X.py:_corruption | sin comprobar los chunks que faltan | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[sin-chunk]` |
| L38 | X.py:_corruption | exige recuento exacto (más chunks = corrupto) | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[chunk-con-registros-sin-declarar]` |
| L39 | X.py:_corruption | cuenta como completo el chunk a medias | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[chunk-truncado]` |
| L40 | X.py:_corruption | no mira la firma del chunk | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[chunk-a-ceros]` |
| L41 | X.py:_corruption | solo mira los chunks declarados | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[chunk-con-registros-sin-declarar]` |
| L42 | X.py:_corruption | espacio libre: >= en vez de > | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[segundo-chunk-a-ceros]` |
| L43 | X.py:_corruption | no mira si el chunk declara registros | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[sin-registros]` |
| L44 | X.py:_corruption | exige firma también a los chunks de más | matado | `test_fuzz.py::test_evtx_vacio_legitimo_no_es_error[espacio-reservado-a-ceros]` |
| L45 | X.py:_corruption | recuento leído en otro desplazamiento | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[sin-chunk]` |
| L46 | X.py:_corruption | solo mira el primer chunk | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[segundo-chunk-a-ceros]` |
| L47 | X.py:_corruption | espacio libre dentro de la cabecera sin comprobar | matado | `test_fuzz.py::test_evtx_corrupto_sin_eventos_es_error[espacio-libre-menor]` |

## Notas de la ronda 6

13. **L01, L06 y L07 (equivalentes).** Las tres vías de `fold_text` dan el mismo resultado; las dos
    primeras solo son más rápidas. L07 cambia `==` por `<=`, y `lower` nunca acorta una cadena.
14. **L17 y L20 (equivalentes).** El literal de un número o de un booleano es ASCII. `lower` y
    `fold_text` solo difieren en las sigmas y en «İ», que no producen ningún texto ASCII.
15. **L19 (equivalente).** El texto de un número de Python solo puede llevar la letra «e», ya en
    minúscula; pySigma rechaza infinito y NaN.
16. **L27 (equivalente).** La parada en el punto fijo solo ahorra pasadas: si una pasada no cambia
    el texto, las siguientes tampoco.

# Ronda 7: `compare`, `navigator` y `--benign` (decisiones 55, 58 y 59)

Método distinto: los mutantes los genera un guion que no está en el repositorio (invierte
comparaciones y condiciones, quita operandos, filtros y `sorted`, y suma 1 a los enteros), uno cada
vez y en una copia. Se da el recuento y no la lista. Hubo una primera pasada, pruebas nuevas en
`tests/test_mutacion7.py` y cuatro Markdown completos en `tests/fixtures/compare/`, y una segunda
pasada tras corregir los hallazgos de las revisiones.

| Módulo | Mutantes | Vivos en la segunda pasada | Matados después |
|---|---:|---:|---:|
| `compare.py` | 264 | 10 | 2 |
| `compare_input.py` | 175 | 19 | 0 |
| `compare_report.py` | 144 | 7 | 1 |
| `navigator.py` | 43 | 1 | 0 |
| `cli.py` (funciones nuevas) | 34 | 6 | 1 |
| `report.py` (huellas y `--benign`) | 27 | 8 | 0 |
| `metrics.py` (`compute_benign`) | 11 | 2 | 0 |
| **Total** | **698** | **53** | **4** |

Los 49 restantes, sin prueba:

- **Constantes y valores por defecto:** topes de tamaño, de cruces y de longitud de un mensaje,
  tamaño del bloque de lectura, `frozen=True` y los ceros de una regla excluida, que no se publican.
- **Filtros de `error is None`:** un fichero con error ya llega con 0 eventos y sin disparos.
- **`sorted` sobre algo que ya llega ordenado,** o cuyo orden casi siempre coincide.
- **Comprobaciones redundantes** que se dejan por claridad o por defensa: el solape por carpeta y por
  fichero, dos cuentas que ya comprueba otra condición, o cambios que siempre llegan con otro.
- **`digest_files`** (los tres de su filtro): código anterior, con pruebas en `test_ramas.py`, que no
  estaba entre las que ejecutó esta ronda.

El tope de las detecciones cambió después de la segunda pasada: tiene prueba, pero no se ha mutado.
