# Etiquetas de tecnica ATT&CK

- `evtx-attack-samples.labels.json`: fichero lateral (formato `sigmabench-labels/1`) con la tactica de la
  ruta y las tecnicas ATT&CK propuestas para cada uno de los 278 `.evtx` de EVTX-ATTACK-SAMPLES
  (commit `4ceed2f4706daf601c212a8f91c113dd85349a2c`). Estado `draft`: lo propone un agente y solo el
  mantenedor puede pasarlo a `frozen` con su commit. Un sidecar sustituye por completo a las etiquetas de la ruta.
- `evtx-attack-samples.evidencia.md`: por fichero, tecnicas, confianza (alta/media/baja), fuente y razon.
  Sirve para revisar el borrador; no contiene eventos del conjunto.

Uso:

    sigmabench run ... --labels labels/evtx-attack-samples.labels.json

Con tecnicas, la comparacion de esas muestras es solo por tecnica, asi que las cifras por tactica no son
comparables con las del informe provisional. El conjunto de datos (GPL-3.0) no se incluye en el repositorio.

Licencia: MIT, como el codigo (fichero `LICENSE` de la raiz). Ambos ficheros son trabajo propio: rutas
relativas, IDs de tecnica y parafrasis breves, sin eventos ni texto copiado del conjunto.
