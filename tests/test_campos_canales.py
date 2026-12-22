"""Nombres de campo y de canal que impedían disparar a reglas de Windows (tramo 16).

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


def _event(channel: str, event_id: int = 1, **sections: Any) -> Event:
    system: dict[str, Any] = {"EventID": event_id, "Channel": channel}
    system.update(sections.pop("system", {}))
    return flatten_record({"Event": {"System": system, **sections}})


def _fired(tmp_path: Path, service: str, events: list[Event], *detections: str) -> list[int]:
    """Nº de eventos que dispara cada regla, con prefiltro (igual que sin él)."""
    for i, detection in enumerate(detections):
        (tmp_path / f"r{i}.yml").write_text(
            f"title: r{i}\nid: {RID.format(i)}\nstatus: test\n"
            f"logsource:\n  product: windows\n  service: {service}\n"
            f"detection:\n{detection}",
            encoding="utf-8",
        )
    engine = PySigmaEngine()
    assert len(engine.load_rules(tmp_path)) == len(detections)
    counts = engine.match(events)
    assert engine.match(events, prefilter=False) == counts
    return [counts.get(RID.format(i), 0) for i in range(len(detections))]


def _equals(**fields: str) -> str:
    body = "".join(f"    {k}: '{v}'\n" for k, v in fields.items())
    return f"  sel:\n{body}  condition: sel\n"


# --- Defender: campos con espacio -----------------------------------------------------------


def test_defender_alias_de_los_campos_con_espacio(tmp_path: Path) -> None:
    aliases = {
        "New Value": "NewValue",
        "Old Value": "OldValue",
        "Source Name": "SourceName",
        "Process Name": "ProcessName",
        "Threat Name": "ThreatName",
        "Feature Name": "Feature_Name",
    }
    data = [{"#attributes": {"Name": name}, "#text": f"v-{name}"} for name in aliases]
    event = _event(DEFENDER, EventData={"Data": data})
    assert {name: event[name] for name in aliases} == {name: f"v-{name}" for name in aliases}
    wanted = {alias: f"v-{name}" for name, alias in aliases.items()}
    assert _fired(tmp_path, "windefend", [event], _equals(**wanted)) == [1]


def test_defender_alias_no_pisa_ni_sale_de_su_canal() -> None:
    data = {"New Value": "con espacio", "NewValue": "propio"}
    assert _event(DEFENDER, EventData=data)["NewValue"] == "propio"
    assert "NewValue" not in _event("Application", EventData={"New Value": "x"})


# --- canales mal escritos en pySigma --------------------------------------------------------


@pytest.mark.parametrize(
    ("service", "channel"),
    [
        ("dns-client", "Microsoft-Windows-DNS-Client/Operational"),
        ("security-mitigations", "Microsoft-Windows-Security-Mitigations/KernelMode"),
        ("security-mitigations", "Microsoft-Windows-Security-Mitigations/UserMode"),
    ],
)
def test_canal_real_del_servicio(tmp_path: Path, service: str, channel: str) -> None:
    events = [_event(channel, 7), _event("Application", 7)]
    assert _fired(tmp_path, service, events, "  sel:\n    EventID: 7\n  condition: sel\n") == [1]


# --- System 104: el canal borrado -----------------------------------------------------------


def _cleared(channel: str) -> Event:
    user_data = {"LogFileCleared": {"Channel": channel}}
    return _event("System", 104, UserData=user_data)


def test_canal_borrado_en_las_condiciones_de_la_regla(tmp_path: Path) -> None:
    cleared_is_security = "  sel:\n    EventID: 104\n    Channel: Security\n  condition: sel\n"
    other_cleared = (
        "  sel:\n    EventID: 104\n  covered:\n    Channel:\n      - Security\n      - System\n"
        "  condition: sel and not covered\n"
    )
    events = [_cleared("Security"), _cleared("Canal-Inventado"), _cleared("Otro-Inventado")]
    assert _fired(tmp_path, "system", events, cleared_is_security, other_cleared) == [1, 2]


def test_sin_canal_borrado_la_regla_mira_el_de_system(tmp_path: Path) -> None:
    events = [_event("System", 104)]
    assert _fired(tmp_path, "system", events, _equals(Channel="System")) == [1]


# --- System/Keywords -------------------------------------------------------------------------


def test_keywords_de_system(tmp_path: Path) -> None:
    keywords = "0x8010000000000000"
    event = _event("Security", 4673, system={"Keywords": keywords})
    assert _fired(tmp_path, "security", [event], _equals(Keywords=keywords)) == [1]
    clash = _event("Security", system={"Keywords": keywords}, EventData={"Keywords": "propio"})
    assert (clash["Keywords"], clash["EventData.Keywords"]) == (keywords, "propio")
