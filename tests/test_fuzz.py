"""Regresiones del fuzzing del tramo 11 (decisión 43; registro en docs/robustez.md).

Solo casos deterministas y rápidos con bytes o YAML sintéticos escritos a mano: los .evtx del
conjunto de muestras son GPL-3.0 y no entran en el repositorio (MIT).
"""

from __future__ import annotations

import json
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from sigmabench import evtx_reader
from sigmabench.evtx_reader import EvtxEventReader
from sigmabench.models import Sample
from sigmabench.pysigma_engine import ERROR_PARSEO, PySigmaEngine
from sigmabench.runner import SampleResult, run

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
# Cabecera de fichero de 4096 bytes (`ElfFile\0`) y chunks de 65536 (`ElfChnk\0`) sin registros:
# lo bastante para que el parser lo abra, construido a mano.


def _evtx(*, chunks: int = 1, header_chunks: int | None = None, free: int = 512) -> bytes:
    """`free`: dónde empieza el espacio libre del chunk; 512 (tras su cabecera) = sin registros."""
    header = bytearray(4096)
    header[0:8] = b"ElfFile\x00"
    struct.pack_into("<H", header, 42, chunks if header_chunks is None else header_chunks)
    chunk = bytearray(65536)
    chunk[0:8] = b"ElfChnk\x00"
    struct.pack_into("<I", chunk, 48, free)
    return bytes(header) + bytes(chunk) * chunks


def _run_one(path: Path) -> SampleResult:
    sample = Sample("x.evtx", path, frozenset(), frozenset())
    return run(PySigmaEngine(), EvtxEventReader(), [], [sample]).samples[0]


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"", id="vacio"),
        pytest.param(b"ElfFile\x00", id="solo-magia"),
        pytest.param(b"\xff" * 70000, id="ruido"),
        pytest.param(_evtx()[:4095], id="cabecera-cortada"),
        # La biblioteca da aquí un registro fallido: ya era error por la decisión 17.
        pytest.param(_evtx()[:-1], id="falta-el-ultimo-byte"),
    ],
)
def test_evtx_ilegible_es_error(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "x.evtx"
    path.write_bytes(data)
    result = _run_one(path)
    assert result.event_count == 0 and result.error


@pytest.mark.parametrize(
    ("data", "motivo"),
    [
        pytest.param(_evtx()[:4096], "declara 1 chunks y hay 0 completos", id="sin-chunk"),
        pytest.param(
            _evtx()[: 4096 + 32768], "declara 1 chunks y hay 0 completos", id="chunk-truncado"
        ),
        pytest.param(
            _evtx(chunks=2)[: 4096 + 65536 + 32768],
            "declara 2 chunks y hay 1 completos",
            id="segundo-chunk-truncado",
        ),
        pytest.param(
            _evtx(header_chunks=0xFFFF),
            "declara 65535 chunks y hay 1 completos",
            id="recuento-de-chunks-falso",
        ),
        pytest.param(
            _evtx()[:4096] + b"\x00" * 65536, "el chunk 1 no tiene firma", id="chunk-a-ceros"
        ),
        pytest.param(
            _evtx(chunks=2)[: 4096 + 65536] + b"\x00" * 65536,
            "el chunk 2 no tiene firma",
            id="segundo-chunk-a-ceros",
        ),
        pytest.param(
            _evtx(free=513), "el chunk 1 declara registros y no se lee ninguno", id="sin-registros"
        ),
        pytest.param(
            _evtx(free=511),
            "el chunk 1 tiene un espacio libre incoherente",
            id="espacio-libre-menor",
        ),
        pytest.param(
            _evtx(header_chunks=0, free=513),
            "el chunk 1 declara registros y no se lee ninguno",
            id="chunk-con-registros-sin-declarar",
        ),
    ],
)
def test_evtx_corrupto_sin_eventos_es_error(tmp_path: Path, data: bytes, motivo: str) -> None:
    # Decisión 45: no puede pasar por una muestra limpia con 0 eventos.
    path = tmp_path / "x.evtx"
    path.write_bytes(data)
    result = _run_one(path)
    assert (result.event_count, result.records_skipped) == (0, 0)
    assert result.error is not None and result.error.endswith(f"EVTX corrupto: {motivo}")


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(_evtx(chunks=0), id="cero-chunks"),
        pytest.param(_evtx(), id="un-chunk-sin-registros"),
        pytest.param(_evtx(chunks=2), id="dos-chunks-sin-registros"),
        # Puede haber más chunks de los declarados: los de más, sin firma, no se usan.
        pytest.param(_evtx() + b"\x00" * 65536, id="espacio-reservado-a-ceros"),
    ],
)
def test_evtx_vacio_legitimo_no_es_error(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "x.evtx"
    path.write_bytes(data)
    result = _run_one(path)
    assert (result.event_count, result.error, result.records_skipped) == (0, None, 0)


def test_evtx_truncado_conserva_los_eventos_leidos(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Decisión 45: la estructura solo se mira si no salió ningún registro.
    def one_record(path: Path) -> Iterator[Any]:
        system = {"EventID": 1, "Channel": "Security"}
        return iter([{"data": json.dumps({"Event": {"System": system}})}])

    monkeypatch.setattr(evtx_reader, "_native_records", one_record)
    path = tmp_path / "x.evtx"
    path.write_bytes(_evtx(chunks=2)[: 4096 + 65536])
    events = list(EvtxEventReader(one_record).read(path))
    assert [e["EventID"] for e in events] == [1]
