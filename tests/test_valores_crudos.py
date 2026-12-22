"""Valores crudos del EVTX que las reglas piden como los muestra Windows (decisión 52).

Los eventos son inventados y pasan por `flatten_record`, como los del lector `evtx`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from sigmabench.evtx_reader import flatten_record
from sigmabench.models import Event
from sigmabench.pysigma_engine import PySigmaEngine

DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
RID = "00000000-0000-4000-8000-{:012d}"
# Varios códigos como llegan en 5145: separados por saltos de línea y tabuladores; 9999 no existe.
CODES = "%%1537\r\n\t\t\t\t%%1539\r\n\t\t\t\t%%4417 %%4418\r\n\t\t\t\t%%9999\r\n\t\t\t\t"


def _event(channel: str, event_id: int, **data: str) -> Event:
    system = {"EventID": event_id, "Channel": channel}
    return flatten_record({"Event": {"System": system, "EventData": data}})


def _fired(tmp_path: Path, logsource: str, events: list[Event], *detections: str) -> list[int]:
    """Nº de eventos que dispara cada regla."""
    for i, detection in enumerate(detections):
        (tmp_path / f"r{i}.yml").write_text(
            f"title: r{i}\nid: {RID.format(i)}\nstatus: test\n"
            f"logsource:\n  product: windows\n  {logsource}\ndetection:\n{detection}",
            encoding="utf-8",
        )
    engine = PySigmaEngine()
    assert len(engine.load_rules(tmp_path)) == len(detections)
    counts = engine.match(events)
    return [counts.get(RID.format(i), 0) for i in range(len(detections))]


def _sel(line: str) -> str:
    return f"  sel:\n    {line}\n  condition: sel\n"


def _not(line: str) -> str:
    return f"  sel:\n    EventID: 5145\n  flt:\n    {line}\n  condition: sel and not flt\n"


def test_access_list_casa_por_texto_y_sigue_casando_por_codigo(tmp_path: Path) -> None:
    event = _event("Security", 5145, AccessList=CODES, Other="%%4417")
    raw, text = event["AccessList"]
    assert raw == CODES
    assert text.split("\r\n\t\t\t\t") == [
        "DELETE",
        "WRITE_DAC",
        "WriteData (or AddFile) AppendData (or AddSubdirectory or CreatePipeInstance)",
        "%%9999",
        "",
    ]
    assert _fired(
        tmp_path,
        "service: security",
        [event],
        _sel("AccessList|contains: 'WriteData'"),
        _sel("AccessList|contains|all:\n      - 'WRITE_DAC'\n      - '%%9999'"),
        _sel("AccessList|contains: '4417'"),
        _sel("AccessList|fieldref|contains: Other"),
        _sel("AccessList|contains: 'WriteDAC'"),  # el texto real es WRITE_DAC: no se fuerza
    ) == [1, 1, 1, 1, 0]
    other = _event("Security", 4663, AccessList="%%4416")  # también en los demás EventID
    assert other["AccessList"] == ["%%4416", "ReadData (or ListDirectory)"]


def test_not_sobre_un_campo_traducido(tmp_path: Path) -> None:
    event = _event("Security", 5145, AccessList="%%4416")
    assert _fired(
        tmp_path,
        "service: security",
        [event],
        _not("AccessList: '%%4416'"),  # el filtro por el valor crudo exacto sigue filtrando
        _not("AccessList|contains: 'ReadData'"),  # el filtro por texto ahora también
        _not("AccessList|contains: 'WriteData'"),  # otro derecho: no filtra
        _not("AccessList: null"),
    ) == [0, 0, 1, 1]


@pytest.mark.parametrize(
    ("channel", "event_id", "field", "value"),
    [
        ("Security", 4688, "CommandLine", "cmd /c echo %%4417 "),  # texto libre
        ("Application", 5145, "AccessList", "%%4417"),  # otro canal
        ("Security", 4657, "OperationType", "%%1905"),  # la variante B dispararía de más
        ("Security", 5145, "AccessList", "%%9999 %%44170"),  # códigos desconocidos
        (DEFENDER, 1117, "Source Name", "%%818"),
        ("System", 4624, "LogonProcessName", "NtLmSsp "),
        ("Security", 4624, "TargetUserName", "nombre "),
    ],
)
def test_fuera_de_su_sitio_no_se_toca(channel: str, event_id: int, field: str, value: str) -> None:
    assert _event(channel, event_id, **{field: value})[field] == value


def test_logon_process_name_sin_espacios_finales(tmp_path: Path) -> None:
    assert _event("Security", 4624, LogonProcessName=" x\t ")["LogonProcessName"] == " x\t"
    event = _event("Security", 4624, LogonProcessName="NtLmSsp  ")
    assert _fired(tmp_path, "service: security", [event], _sel("LogonProcessName: 'NtLmSsp'")) == [
        1
    ]


@pytest.mark.parametrize(
    ("event_id", "code", "text"), [(1116, "%%897", "AMSI"), (1119, "%%818", "Real-Time Protection")]
)
def test_defender_source_name_y_su_alias(
    tmp_path: Path, event_id: int, code: str, text: str
) -> None:
    data: dict[str, Any] = {"Source Name": code}
    event = _event(DEFENDER, event_id, **data)
    assert event["Source Name"] == event["SourceName"] == [code, text]
    assert _fired(tmp_path, "service: windefend", [event], _sel(f"SourceName: '{text}'")) == [1]
