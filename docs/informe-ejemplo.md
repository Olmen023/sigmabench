# Informe sigma-bench

> Motor de juguete: no evalúa Sigma real; solo ejercita la tubería.

- Esquema: 2.0 · herramienta 0.1.0
- Motor: `toy` · lector: `json`
- Reglas: 4 (sha256 `b0b6c3781201`)
- Muestras: 6 (sha256 `322947667361`); etiquetadas 4, sin etiquetar 2, con error 1
- Etiquetas: solo por ruta (sin fichero de etiquetas)

## Resumen

- Técnicas detectadas: 2/3 (66.7 %)
- Tácticas detectadas: 3/3 (100.0 %)

## Por etiqueta

| Etiqueta | Tipo | Muestras | Con error | Detectadas | Reglas disponibles | Reglas que detectan |
|---|---|---:|---:|---:|---:|---|
| T1059.001 | technique | 1 | 0 | 1 (sí) | 1 | `toy-ps-enc` |
| T1070.001 | technique | 1 | 0 | 1 (sí) | 1 | `toy-clearlog` |
| T1218.011 | technique | 1 | 0 | 0 (NO) | 0 | - |
| defense-evasion | tactic | 2 | 0 | 1 (sí) | 1 | `toy-clearlog` |
| discovery | tactic | 1 | 0 | 1 (sí) | 1 | `toy-whoami` |
| execution | tactic | 1 | 0 | 1 (sí) | 1 | `toy-ps-enc` |

## Por regla

| Regla | Aciertos | Fuera de etiqueta | Sin puntuar | Oportunidades fuera de etiqueta | Tasa fuera |
|---|---:|---:|---:|---:|---:|
| `toy-clearlog` | 1 | 0 | 0 | 3 | 0.0 % |
| `toy-lsass` | 0 | 0 | 0 | 4 | 0.0 % |
| `toy-ps-enc` | 1 | 0 | 0 | 3 | 0.0 % |
| `toy-whoami` | 1 | 1 | 1 | 3 | 33.3 % |

## Muestras con error

- `Other/broken.json`: JSONDecodeError: Expecting property name enclosed in double quotes: line 1 column 3 (char 2)

## Límites de estas métricas

- Un disparo fuera de la etiqueta esperada (off_target) NO es un falso positivo demostrado: las muestras son ataques, no tráfico benigno, y un mismo ataque puede ejercitar varias técnicas. off_target_rate = off_target / off_target_opportunities es solo una señal de ruido o de solapamiento, no una tasa de falsos positivos.
- No hay corpus benigno (inputs.benign_corpus es null): no se mide la tasa real de falsos positivos ni la precisión.
- Un informe con labels_status 'draft' no es un resultado oficial: las etiquetas aún no están congeladas ni firmadas por el mantenedor.
- 'detectada' significa que una regla con la etiqueta correcta dispara en alguna muestra etiquetada así; no prueba que la regla detecte la técnica en general.
- Si una técnica no está detectada, puede faltar la regla (rules_available = 0), fallar el motor/lector o estar mal la etiqueta de la muestra: el informe no lo distingue más allá de rules_available.
- Las etiquetas de las muestras vienen de la ruta o de un fichero lateral y se toman como verdad; no se verifican.
- Las tácticas y las técnicas se puntúan por separado; una muestra con técnicas solo se compara por técnica.
- Los resultados dependen del motor y del lector usados (campo 'engine' y 'reader').
