"""Valores que el EVTX guarda crudos y las reglas piden como los muestra Windows (decisión 52).

Un código `%%nnnn` es el número de un mensaje de una tabla del componente que escribió el evento:
`msobjs.dll` en Security y `MpEvMsg.dll` en Defender. La tabla es fija (el banco no lee ninguna DLL,
para que sea determinista), con los textos en inglés tal como vienen en esos ficheros `.mui`
(en-US), y cada entrada vale solo para su canal, sus EventID y su campo.
`LogonProcessName` no es un código: llega con espacios de relleno al final.
"""

from __future__ import annotations

import re
from typing import Final

from sigmabench.models import Event

SECURITY_CHANNEL: Final = "Security"
DEFENDER_CHANNEL: Final = "Microsoft-Windows-Windows Defender/Operational"

# Derechos estándar (1537-1541) y de fichero (4416-4424).
_ACCESS_RIGHTS: Final = {
    "1537": "DELETE",
    "1538": "READ_CONTROL",
    "1539": "WRITE_DAC",
    "1540": "WRITE_OWNER",
    "1541": "SYNCHRONIZE",
    "4416": "ReadData (or ListDirectory)",
    "4417": "WriteData (or AddFile)",
    "4418": "AppendData (or AddSubdirectory or CreatePipeInstance)",
    "4419": "ReadEA",
    "4420": "WriteEA",
    "4421": "Execute/Traverse",
    "4422": "DeleteChild",
    "4423": "ReadAttributes",
    "4424": "WriteAttributes",
}
# Solo los orígenes que pide alguna regla.
_DEFENDER_SOURCES: Final = {"818": "Real-Time Protection", "897": "AMSI"}

# (canal, EventID, campo, {código: texto}). `OperationType` del 4657 queda fuera a propósito: con él
# la variante B de registro dispararía de más (decisión 52).
_TRANSLATIONS: Final = (
    (
        SECURITY_CHANNEL,
        frozenset({4656, 4659, 4661, 4662, 4663, 4691, 5140, 5145}),  # los que traen AccessList
        "AccessList",
        _ACCESS_RIGHTS,
    ),
    (DEFENDER_CHANNEL, frozenset({1116, 1119}), "Source Name", _DEFENDER_SOURCES),
)

_CODE: Final = re.compile(r"%%(\d+)")


def _render(value: str, table: dict[str, str]) -> str:
    """El texto con los códigos de `table` traducidos; los demás se quedan como están."""
    return _CODE.sub(lambda m: table.get(m[1], m[0]), value)


def normalize(event: Event) -> None:
    """Traduce los códigos conocidos y recorta `LogonProcessName`, sobre el propio evento.

    Un campo con algún código conocido pasa a ser `[crudo, traducido]`: las reglas que piden el
    código literal siguen casando.
    """
    channel = event.get("Channel")
    for wanted_channel, event_ids, name, table in _TRANSLATIONS:
        if channel != wanted_channel or event["EventID"] not in event_ids:
            continue
        value = event.get(name)
        if isinstance(value, str) and (text := _render(value, table)) != value:
            event[name] = [value, text]
    # El 4624 trae «NtLmSsp » y las reglas piden «NtLmSsp»; en otros campos el espacio importa.
    logon_process = event.get("LogonProcessName")
    if channel == SECURITY_CHANNEL and isinstance(logon_process, str):
        event["LogonProcessName"] = logon_process.rstrip(" ")
