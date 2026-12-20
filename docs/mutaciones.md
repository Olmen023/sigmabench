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
