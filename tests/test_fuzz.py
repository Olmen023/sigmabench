"""Regresiones del fuzzing del tramo 11 (decisión 43; registro en docs/robustez.md).

Solo casos deterministas y rápidos con bytes o YAML sintéticos escritos a mano: los .evtx del
conjunto de muestras son GPL-3.0 y no entran en el repositorio (MIT).
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from sigmabench.evtx_reader import EvtxEventReader
from sigmabench.models import Sample
from sigmabench.pysigma_engine import ERROR_PARSEO, PySigmaEngine
from sigmabench.runner import run

_RULE = """title: {title}
id: {rid}
status: {status}
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    Image|endswith: '\\a.exe'
  condition: sel
"""
_GOOD = "00000000-0000-4000-8000-0000000000a1"
_BAD = "00000000-0000-4000-8000-0000000000a2"


# --- `status` que no es de la lista de Sigma ------------------------------------------------
# Hallazgo del fuzzing de reglas: pySigma deja el valor tal cual (str, int, lista...) en
# `rule.status` y registra el error en `rule.errors`; `load_rules` hacía `rule.status.name` y la
# `AttributeError` abortaba la carga de TODO el directorio por una sola regla.


@pytest.mark.parametrize("status", ["bogus", "5", "[a]", "{a: 1}", "''", "2026-01-01"])
def test_status_invalido_excluye_la_regla_y_sigue(tmp_path: Path, status: str) -> None:
    (tmp_path / "a_buena.yml").write_text(
        _RULE.format(title="buena", rid=_GOOD, status="test"), encoding="utf-8"
    )
    (tmp_path / "b_mala.yml").write_text(
        _RULE.format(title="mala", rid=_BAD, status=status), encoding="utf-8"
    )
    engine = PySigmaEngine()
    infos = engine.load_rules(tmp_path)
    assert [r.rule_id for r in infos] == [_GOOD]
    assert [(x.rule_id, x.reason) for x in engine.excluded] == [(_BAD, ERROR_PARSEO)]


# --- EVTX sintético mínimo --------------------------------------------------------------------
# Cabecera de fichero de 4096 bytes (`ElfFile\0`) y un chunk de 65536 (`ElfChnk\0`), sin
# registros: lo bastante para que el parser lo abra, construido a mano.


def _evtx(*, chunks: int = 1, header_chunks: int | None = None) -> bytes:
    header = bytearray(4096)
    header[0:8] = b"ElfFile\x00"
    struct.pack_into("<H", header, 42, chunks if header_chunks is None else header_chunks)
    chunk = bytearray(65536)
    chunk[0:8] = b"ElfChnk\x00"
    return bytes(header) + bytes(chunk) * chunks


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"", id="vacio"),
        pytest.param(b"ElfFile\x00", id="solo-magia"),
        pytest.param(_evtx()[:4096], id="sin-chunk"),
        pytest.param(_evtx()[: 4096 + 200], id="chunk-truncado"),
        pytest.param(_evtx(chunks=1, header_chunks=0xFFFF), id="recuento-de-chunks-enorme"),
        pytest.param(b"\xff" * 70000, id="ruido"),
        pytest.param(_evtx()[:4096] + b"\x00" * 65536, id="chunk-a-ceros"),
    ],
)
def test_evtx_corrupto_no_aborta(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "x.evtx"
    path.write_bytes(data)
    try:
        events = list(EvtxEventReader().read(path))
    except (ValueError, OSError):
        events = []
    assert events == []
    # y por el ejecutor: nunca aborta, a lo sumo la muestra queda con `error` o sin eventos
    result = run(
        PySigmaEngine(), EvtxEventReader(), [], [Sample("x.evtx", path, frozenset(), frozenset())]
    )
    assert result.samples[0].event_count == 0
