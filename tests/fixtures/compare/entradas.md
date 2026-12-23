# Comparación de informes sigmabench

> Hay un informe del motor de juguete: no dice nada sobre Sigma real.

> **NO COMPARABLES.** Las diferencias no se pueden atribuir solo a las reglas:
>
> - **esquema**: Los informes usan versiones distintas del esquema. Antes: `2.2`. Después: `2.3`.
> - **herramienta**: Los informes son de versiones distintas de sigmabench. Antes: `0.1.0`. Después: `0.2.0`.
> - **motor**: El motor de reglas es distinto. Antes: `toy`. Después: `pysigma-ast`.
> - **lector**: El lector de eventos es distinto. Antes: `evtx`. Después: ``otro`lector``.
> - **versiones**: Cambian las versiones de Python o de las dependencias del motor o del lector. Antes: evtx 0.15.0, python 3.13.5. Después: evtx —, python 3.14.0.
> - **muestras**: El conjunto de muestras es distinto. Antes: 3 muestras, 1 que no están en el otro. Después: 3 muestras, 1 que no están en el otro.
> - **conjunto**: Los informes citan commits distintos del conjunto de muestras. Antes: `cccccccccccccccccccccccccccccccccccccccc`. Después: `dddddddddddddddddddddddddddddddddddddddd`.
> - **lectura**: Hay muestras comunes con otro recuento de eventos o de registros saltados, o con otro error: cambió su contenido o la forma de leerlo. Antes: 1 muestras, 5 eventos en ellas. Después: 1 muestras, 0 eventos en ellas.
> - **etiquetas**: Las etiquetas de las muestras, o el fichero del que salen, son distintas. Antes: por ruta; 1 muestras comunes con otra etiqueta. Después: fichero `frozen` (sha256 `333333333333`); 1 muestras comunes con otra etiqueta.
> - **equivalencias**: La tabla de tácticas equivalentes es distinta. Antes: defense-evasion: stealth. Después: vacía.

**Conclusión:** No se puede concluir mejora ni empeoramiento: los informes no son comparables. Las diferencias se listan, pero no se pueden atribuir solo a las reglas.

Muestras que ganan detección: 1; que la pierden: 2. Reglas añadidas: 0; retiradas: 0; que pasan a excluidas: 0; que pasan a evaluarse: 0.

## Entradas

|  | Antes | Después |
|---|---|---|
| Informe (sha256) | `9e0a99abc82d` | `e2b15aaefa46` |
| Provisional | no | no |
| Esquema | 2.2 | 2.3 |
| sigmabench | 0.1.0 | 0.2.0 |
| Motor | `toy` | `pysigma-ast` |
| Lector | `evtx` | ``otro`lector`` |
| Versiones | evtx 0.15.0, python 3.13.5 | python 3.14.0 |
| Reglas (sha256) | `000000000000` | `000000000000` |
| Rutas de las muestras (sha256) | `111111111111` | `555555555555` |
| Etiquetas | por ruta | fichero `frozen` (sha256 `333333333333`) |
| Declarado (no verificado) | - | - |

Las reglas son las mismas.

## Totales

|  | Antes | Después |
|---|---:|---:|
| Muestras | 3 | 3 |
| Muestras etiquetadas | 2 | 3 |
| Muestras con error | 0 | 1 |
| Muestras detectadas | 2 | 1 |
| Pares regla-muestra con disparo | 3 | 2 |
| Reglas evaluadas | 1 | 1 |
| Reglas excluidas | 0 | 0 |
| Reglas que disparan en alguna muestra | 1 | 1 |
| Técnicas detectadas | 0 de 0 | 0 de 0 |
| Tácticas detectadas | 1 de 1 | 1 de 2 |

## Muestras que pasan a detectarse

| Etiqueta | Muestra | Causa | Reglas que la detectan |
|---|---|---|---|
| execution | `nueva.evtx` | la muestra solo está en un informe | `r1` (antes: sin la muestra) |

## Muestras que dejan de detectarse

| Etiqueta | Muestra | Causa | Reglas que la detectan |
|---|---|---|---|
| execution | `a.evtx` | cambia la etiqueta de la muestra | `r1` (después: dispara, pero no acierta) |
| execution | `b.evtx` | error de lectura en uno de los informes | `r1` (después: muestra con error) |

## Etiquetas con otras cifras

| Etiqueta | Tipo | Detectadas | Muestras | Con error | Reglas disponibles |
|---|---|---:|---:|---:|---:|
| discovery | tactic | — → 0 | — → 1 | — → 0 | — → 0 |
| execution | tactic | 2 → 1 | 2 | 0 → 1 | 1 |

«—»: ninguna muestra de ese informe lleva la etiqueta. Las demás etiquetas no cambian.

## Muestras añadidas

| Muestra | Etiquetas | Detectada | Reglas que disparan |
|---|---|---|---:|
| `nueva.evtx` | execution | sí | 1 |

## Muestras retiradas

| Muestra | Etiquetas | Detectada | Reglas que disparan |
|---|---|---|---:|
| `vieja.evtx` | sin etiquetas | no | 1 |

## Muestras con otra etiqueta

| Muestra | Antes | Después |
|---|---|---|
| `a.evtx` | execution (detectada: sí) | discovery (detectada: no) |

## Muestras leídas de otra forma

| Muestra | Error antes | Error después | Eventos | Registros saltados |
|---|---|---|---:|---:|
| `b.evtx` | — | ValueError: roto | 5 → 0 | 0 |

## Disparos que cambian en las muestras comunes

| Muestra | Reglas que empiezan a disparar | Reglas que dejan de disparar |
|---|---|---|
| `b.evtx` | - | `r1` |

## Reglas con otras cifras, muestras o etiquetas

| Regla | Aciertos | Fuera de etiqueta | Sin puntuar | Muestras con disparo |
|---|---:|---:|---:|---:|
| `r1` | 2 → 1 | 0 → 1 | 1 → 0 | 3 → 2 |

Las oportunidades fuera de etiqueta (el denominador de la tasa) cambian en 1 reglas, entre +1 y +1.

## Reglas citadas

| Regla | Título | Autor | Fichero |
|---|---|---|---|
| `r1` | Título r1 | Autor r1 | [rules/r1.yml](https://github.com/SigmaHQ/sigma/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/rules/r1.yml) |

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
