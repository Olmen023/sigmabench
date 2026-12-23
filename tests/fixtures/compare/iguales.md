# Comparación de informes sigmabench — PROVISIONAL / NO OFICIAL

> **PROVISIONAL / NO OFICIAL.** Al menos uno de los dos informes es provisional: sus etiquetas no están congeladas ni firmadas por el mantenedor.

**Conclusión:** No cambia ninguna detección, ningún disparo ni ninguna regla.

Muestras que ganan detección: 0; que la pierden: 0. Reglas añadidas: 0; retiradas: 0; que pasan a excluidas: 0; que pasan a evaluarse: 0.

## Entradas

|  | Antes | Después |
|---|---|---|
| Informe (sha256) | `57e3a5fb92af` | `57e3a5fb92af` |
| Provisional | sí | sí |
| Esquema | 2.2 | 2.2 |
| sigmabench | 0.1.0 | 0.1.0 |
| Motor | `pysigma-ast` | `pysigma-ast` |
| Lector | `evtx` | `evtx` |
| Versiones | evtx 0.15.0, python 3.13.5 | evtx 0.15.0, python 3.13.5 |
| Reglas (sha256) | `000000000000` | `000000000000` |
| Rutas de las muestras (sha256) | `111111111111` | `111111111111` |
| Etiquetas | por ruta | por ruta |
| Declarado (no verificado) | rules_release `r1\|x`, dataset_commit `cccccccccccccccccccccccccccccccccccccccc` | rules_release `r1\|x`, dataset_commit `cccccccccccccccccccccccccccccccccccccccc` |

Las reglas son las mismas.

## Totales

|  | Antes | Después |
|---|---:|---:|
| Muestras | 5 | 5 |
| Muestras etiquetadas | 4 | 4 |
| Muestras con error | 1 | 1 |
| Muestras detectadas | 2 | 2 |
| Pares regla-muestra con disparo | 6 | 6 |
| Reglas evaluadas | 6 | 6 |
| Reglas excluidas | 3 | 3 |
| Reglas que disparan en alguna muestra | 4 | 4 |
| Técnicas detectadas | 2 de 2 | 2 de 2 |
| Tácticas detectadas | 1 de 1 | 1 de 1 |

## Muestras que pasan a detectarse

Ninguna.

## Muestras que dejan de detectarse

Ninguna.

## Atribución

- Las reglas citadas de un motor real son de SigmaHQ (https://github.com/SigmaHQ/sigma), con licencia Detection Rule License (DRL) 1.1, y conservan su autor sin direcciones de correo; no se redistribuyen.

## Límites de esta comparación

- off_target no es una tasa de falsos positivos: las muestras son ataques. Que suba o baje solo indica más o menos ruido o solapamiento, no que las reglas sean peores o mejores.
- 'Detectada' solo dice que alguna regla con la etiqueta correcta dispara en la muestra; ganar o perder una detección no mide la cobertura general de la técnica o de la táctica.
- Los informes solo registran la huella de las rutas de las muestras, no la de su contenido: un fichero modificado que dé el mismo número de eventos no se nota.
- Que los dos informes digan la misma versión de sigmabench no garantiza que los hiciera el mismo código: puede haber cambiado entre dos versiones publicadas.
- No se comparan el número de eventos de cada disparo, las variantes de pipeline, los datos descriptivos de las reglas (título, status, level) ni los disparos en registros benignos.
- Una comparación con un informe provisional es provisional.
- Las cifras salen de los dos informes, cuya coherencia interna se comprueba; no se vuelve a evaluar ninguna regla.
