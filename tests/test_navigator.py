"""Capa de ATT&CK Navigator (decisión 59)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from informes import Json, report

from sigmabench.cli import main
from sigmabench.compare_input import load_report
from sigmabench.navigator import DETECTED, MISSED, NO_RULE, NOT_READ, navigator_layer

DOCS = Path(__file__).parent.parent / "docs"
RULES: Json = {"r1": ["T1059", "execution"], "r2": ["T1003"]}
SAMPLES: Json = {
    "a.evtx": (["T1059.001", "execution"], ["r1"]),
    "b.evtx": (["T1059.001", "execution"], []),
    "c.evtx": (["T1003"], []),
    "d.evtx": (["T1186"], []),
    "e.evtx": (["T1027"], None),
}
DRAFT: Json = {
    "labels_file_used": True,
    "labels_status": "draft",
    "labels_digest_sha256": "3" * 64,
}


@pytest.fixture
def layer(tmp_path: Path) -> Callable[..., Json]:
    def _layer(data: Json, version: str | None = None) -> Json:
        path = tmp_path / "informe.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return navigator_layer(load_report(path), version)

    return _layer


def test_cada_tecnica_con_su_estado(layer: Callable[..., Json]) -> None:
    out = layer(report(RULES, SAMPLES, **DRAFT))
    got = {t["techniqueID"]: (t.get("score"), t["color"]) for t in out["techniques"]}
    assert got == {
        "T1003": (0, MISSED),
        "T1027": (None, NOT_READ),  # sin leer no es «no detectada»
        "T1059.001": (1, DETECTED),
        "T1186": (0, NO_RULE),
    }
    comments = {t["techniqueID"]: t["comment"] for t in out["techniques"]}
    assert comments["T1059.001"].startswith("Muestras detectadas: 1 de 2. ")
    assert "(1 con error)" in comments["T1027"]
    # La técnica padre que declara la regla no se pinta: no etiqueta ninguna muestra.
    assert "T1059" not in got
    assert all("tactic" not in t for t in out["techniques"])


def test_campos_obligatorios_del_formato(layer: Callable[..., Json]) -> None:
    out = layer(report(RULES, SAMPLES, **DRAFT))
    assert out["domain"] == "enterprise-attack"
    assert out["versions"] == {"layer": "4.5", "navigator": "4.9.0"}
    assert out["gradient"]["maxValue"] > out["gradient"]["minValue"]
    assert {i["color"] for i in out["legendItems"]} == {DETECTED, MISSED, NO_RULE, NOT_READ}
    assert all(isinstance(m["value"], str) for m in out["metadata"])
    assert layer(report(RULES, SAMPLES), "18")["versions"]["attack"] == "18"
    with pytest.raises(ValueError, match="ATT&CK"):
        layer(report(RULES, SAMPLES), "18\n")


@pytest.mark.parametrize(
    ("over", "marked"),
    [({}, True), (DRAFT, True), (DRAFT | {"labels_status": "frozen"}, False)],
)
def test_provisional_se_ve_en_el_nombre_y_en_la_descripcion(
    layer: Callable[..., Json], over: Json, marked: bool
) -> None:
    out = layer(report(RULES, SAMPLES, **over))
    assert out["name"].startswith("PROVISIONAL / NO OFICIAL") is marked
    assert ("PROVISIONAL / NO OFICIAL" in out["description"]) is marked
    assert {"name": "provisional", "value": "sí" if marked else "no"} in out["metadata"]
    assert "execution 1 de 2" in out["description"]


def test_motor_de_juguete_se_senala(layer: Callable[..., Json]) -> None:
    out = layer(report(RULES, SAMPLES, engine="toy"))
    assert out["name"].startswith("MOTOR DE JUGUETE")


def test_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    example = str(DOCS / "informe-ejemplo.json")
    assert main(["navigator", example]) == 0
    text = capsys.readouterr().out
    out: Any = json.loads(text)
    assert len(out["techniques"]) == 3
    assert main(["navigator", example, "--out", str(tmp_path)]) == 0
    assert (tmp_path / "navigator.json").read_bytes() == text.encode()


def test_cli_informe_real_sin_tecnicas_es_salida_2(capsys: pytest.CaptureFixture[str]) -> None:
    real = DOCS / "resultados" / "2026-12-22-tacticas-provisional.json"
    assert main(["navigator", str(real)]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "ninguna muestra etiquetada por técnica" in captured.err
