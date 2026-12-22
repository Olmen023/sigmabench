# Comparación de informes sigmabench — PROVISIONAL / NO OFICIAL

> **PROVISIONAL / NO OFICIAL.** Al menos uno de los dos informes es provisional: sus etiquetas no están congeladas ni firmadas por el mantenedor.

**Conclusión:** Hay muestras que pasan a detectarse y muestras que dejan de detectarse.

Muestras que ganan detección: 1; que la pierden: 1. Reglas añadidas: 3; retiradas: 2; que pasan a excluidas: 1; que pasan a evaluarse: 1.

## Entradas

|  | Antes | Después |
|---|---|---|
| Informe (sha256) | `57e3a5fb92af` | `a6e8031b5cd0` |
| Provisional | sí | sí |
| Esquema | 2.2 | 2.2 |
| sigmabench | 0.1.0 | 0.1.0 |
| Motor | `pysigma-ast` | `pysigma-ast` |
| Lector | `evtx` | `evtx` |
| Versiones | evtx 0.15.0, python 3.13.5 | evtx 0.15.0, python 3.13.5 |
| Reglas (sha256) | `000000000000` | `222222222222` |
| Rutas de las muestras (sha256) | `111111111111` | `111111111111` |
| Etiquetas | por ruta | por ruta |
| Declarado (no verificado) | rules_release `r1\|x`, dataset_commit `cccccccccccccccccccccccccccccccccccccccc` | rules_release `r1\|x`, dataset_commit `cccccccccccccccccccccccccccccccccccccccc` |

Las reglas son distintas.

## Totales

|  | Antes | Después |
|---|---:|---:|
| Muestras | 5 | 5 |
| Muestras etiquetadas | 4 | 4 |
| Muestras con error | 1 | 1 |
| Muestras detectadas | 2 | 2 |
| Pares regla-muestra con disparo | 6 | 5 |
| Reglas evaluadas | 6 | 6 |
| Reglas excluidas | 3 | 4 |
| Reglas que disparan en alguna muestra | 4 | 5 |
| Técnicas detectadas | 2 de 2 | 1 de 2 |
| Tácticas detectadas | 1 de 1 | 1 de 1 |

## Muestras que pasan a detectarse

| Etiqueta | Muestra | Causa | Reglas que la detectan |
|---|---|---|---|
| execution | `c.evtx` | cambian las reglas que disparan o sus etiquetas | `nueva` (antes: no existe) |

## Muestras que dejan de detectarse

| Etiqueta | Muestra | Causa | Reglas que la detectan |
|---|---|---|---|
| T1003 | `b.evtx` | cambian las reglas que disparan o sus etiquetas | `retirada` (después: no existe), `x\|y` (después: no dispara) |

## Etiquetas con otras cifras

| Etiqueta | Tipo | Detectadas | Muestras | Con error | Reglas disponibles |
|---|---|---:|---:|---:|---:|
| T1003 | technique | 1 → 0 | 2 | 1 | 2 → 1 |
| T1059 | technique | 1 | 1 | 0 | 2 → 3 |
| execution | tactic | 1 → 2 | 2 | 0 | 3 |

«—»: ninguna muestra de ese informe lleva la etiqueta. Las demás etiquetas no cambian.

## Disparos que cambian en las muestras comunes

| Muestra | Reglas que empiezan a disparar | Reglas que dejan de disparar |
|---|---|---|
| `a_[1].evtx` | `se-evalua` | `muda`, `x\|y` |
| `b.evtx` | - | `retirada`, `x\|y` |
| `c.evtx` | `nueva` | - |
| `d.evtx` | `x\|y` | - |

## Reglas con otras cifras, muestras o etiquetas

| Regla | Aciertos | Fuera de etiqueta | Sin puntuar | Muestras con disparo |
|---|---:|---:|---:|---:|
| `muda` | 1 → 0 | 0 | 1 | 2 → 1 |
| `otra-etiqueta` | 0 | 0 | 0 | 0 |
| `x\|y` | 1 → 0 | 1 → 0 | 0 → 1 | 2 → 1 |

De ellas, declaran otras técnicas o tácticas:

- `otra-etiqueta`: discovery → discovery, persistence

## Reglas añadidas

| Regla | Aciertos | Fuera de etiqueta | Sin puntuar | Muestras con disparo |
|---|---:|---:|---:|---:|
| `nueva` | 1 | 0 | 0 | 1 |

Además, excluidas de la evaluación: 2 (a\|b 1, keywords 1).

## Reglas retiradas

| Regla | Aciertos | Fuera de etiqueta | Sin puntuar | Muestras con disparo |
|---|---:|---:|---:|---:|
| `retirada` | 1 | 0 | 0 | 1 |

Además, excluidas de la evaluación: 1 (keywords 1).

## Reglas que pasan de evaluarse a excluidas

| Regla | Antes | Después | Aciertos | Fuera de etiqueta |
|---|---|---|---:|---:|
| `se-excluye` | evaluada | excluida: sin_id | 0 | 0 |

## Reglas que pasan de excluidas a evaluarse

| Regla | Antes | Después | Aciertos | Fuera de etiqueta |
|---|---|---|---:|---:|
| `se-evalua` | excluida: placeholder | evaluada | 1 | 0 |

## Reglas excluidas por otro motivo

| Regla | Antes | Después | Aciertos | Fuera de etiqueta |
|---|---|---|---:|---:|
| `motivo` | excluida: keywords | excluida: placeholder | — | — |

## Reglas citadas

| Regla | Título | Autor | Fichero |
|---|---|---|---|
| `motivo` | — | — | rules/motivo.yml |
| `muda` | Título muda | Autor muda | [rules/muda.yml](https://github.com/SigmaHQ/sigma/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/rules/muda.yml) |
| `nueva` | Título nueva | Autor nueva | [rules/nueva.yml](https://github.com/SigmaHQ/sigma/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/rules/nueva.yml) |
| `otra-etiqueta` | Título otra-etiqueta | Autor otra-etiqueta | [rules/otra-etiqueta.yml](https://github.com/SigmaHQ/sigma/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/rules/otra-etiqueta.yml) |
| `retirada` | Título retirada | Autor retirada | [rules/retirada.yml](https://github.com/SigmaHQ/sigma/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/rules/retirada.yml) |
| `se-evalua` | Título se-evalua | Autor se-evalua | [rules/se-evalua.yml](https://github.com/SigmaHQ/sigma/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/rules/se-evalua.yml) |
| `se-excluye` | Título se-excluye | Autor se-excluye | [rules/se-excluye.yml](https://github.com/SigmaHQ/sigma/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/rules/se-excluye.yml) |
| `x\|y` | Título x\|y | Autor x\|y | [rules/x\|y.yml](https://github.com/SigmaHQ/sigma/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/rules/x%7Cy.yml) |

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
