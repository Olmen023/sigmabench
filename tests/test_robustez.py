"""Robustez frente a entradas maliciosas (decisión 39; registro en docs/robustez.md).

Los límites de tiempo son holgados a propósito: antes de cada arreglo el caso tardaba decenas de
segundos o no terminaba; después tarda milisegundos. Así no hay falsos positivos en CI.
"""

from __future__ import annotations

import json
import random
import re
import time
from pathlib import Path

import pytest
from sigma.types import SigmaString

from sigmabench.cli import load_inputs_meta
from sigmabench.evtx_reader import EvtxEventReader
from sigmabench.labeling import load_sidecar
from sigmabench.models import EMAIL_RE, Sample, clean_author, remove_emails
from sigmabench.pysigma_engine import ERROR_PARSEO, ERROR_PIPELINE, PySigmaEngine
from sigmabench.runner import run
from sigmabench.sigma_eval import compile_leaf
from sigmabench.toy import JsonEventReader, ToyRuleEngine

LIMIT = 2.0  # segundos; los casos arreglados tardan milisegundos
DEEP_JSON = "[" * 100_000 + "]" * 100_000


def _elapsed(start: float) -> float:
    return time.perf_counter() - start


# --- EMAIL_RE: búsqueda cuadrática en tramos largos sin correo ------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param("a" * 50_000, id="sin-arroba"),
        pytest.param("a" * 50_000 + "@!", id="sin-dominio"),
        pytest.param("a@" + "b" * 50_000, id="dominio-sin-punto"),
        pytest.param("x" * 50_000 + " persona@ejemplo.org", id="tramo-largo-y-correo"),
    ],
)
def test_clean_author_lineal_en_tramos_largos(raw: str) -> None:
    start = time.perf_counter()
    author, omitted = clean_author(raw)
    assert _elapsed(start) < LIMIT
    assert omitted is ("ejemplo.org" in raw)
    assert author is not None and "persona@" not in author


def test_remove_emails_equivale_a_la_regex() -> None:
    # Mismo resultado que `EMAIL_RE.subn("", ...)` en textos aleatorios con los casos frontera:
    # correos pegados (`a@b.c+d@e.f`), `mailto:` a media palabra, `<...>` y dominios sin punto.
    rng = random.Random(39)
    pieces = ["a", "b", ".", "+", "-", "@", "<", ">", ":", " ", "mailto:", "x@y.z", "_", "("]
    for _ in range(20_000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 14)))
        assert remove_emails(text) == EMAIL_RE.subn("", text), text


# --- Comodines: retroceso polinómico (n^k con k asteriscos) ---------------------------------


@pytest.mark.parametrize(
    ("glob", "size"),
    [
        pytest.param("*a*a*b", 1_500, id="tres-asteriscos"),
        pytest.param("*a*a*a*a*a*b", 20_000, id="seis-asteriscos"),
        pytest.param("a*?a*a?*b*", 20_000, id="con-interrogantes"),
    ],
)
def test_comodines_sin_retroceso_polinomico(glob: str, size: int) -> None:
    pred = compile_leaf("F", SigmaString(glob))
    start = time.perf_counter()
    assert pred({"F": "a" * size}) is False
    assert pred({"F": "a" * size + "b"}) is True
    assert _elapsed(start) < LIMIT


def _reference(glob: str) -> re.Pattern[str]:
    """Traducción directa (la anterior al arreglo): correcta pero polinómica.

    Usa `IGNORECASE`, no `fold_text`: los alfabetos de estas pruebas (ASCII y el signo Kelvin)
    pliegan igual con los dos, así que comparan solo la estructura de los comodines."""
    body = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in glob)
    return re.compile(body, re.DOTALL | re.IGNORECASE)


def test_comodines_equivalen_a_la_traduccion_directa() -> None:
    rng = random.Random(7)
    for _ in range(3_000):
        glob = "".join(rng.choice("ab*?") for _ in range(rng.randint(1, 8)))
        ref = _reference(glob)
        pred = compile_leaf("F", SigmaString(glob))
        for _ in range(8):
            text = "".join(rng.choice("abA\n") for _ in range(rng.randint(0, 10)))
            assert pred({"F": text}) is (ref.fullmatch(text) is not None), (glob, text)


def _reference_escaped(glob: str) -> re.Pattern[str]:
    """Como `_reference`, con los escapes de Sigma: `\\*`, `\\?` y `\\\\` son literales; una barra
    ante otro carácter es literal."""
    body, i = [], 0
    while i < len(glob):
        c = glob[i]
        if c == "\\" and i + 1 < len(glob) and glob[i + 1] in "*?\\":
            body.append(re.escape(glob[i + 1]))
            i += 2
            continue
        body.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return re.compile("".join(body), re.DOTALL | re.IGNORECASE)


def test_comodines_con_escapes_y_unicode_equivalen() -> None:
    # Cobertura pedida por la revisión del tramo 7: escapes y plegado Unicode (K y el signo Kelvin).
    rng = random.Random(41)
    for _ in range(3_000):
        glob = "".join(rng.choice("ak*?\\\u212a") for _ in range(rng.randint(1, 8)))
        ref = _reference_escaped(glob)
        pred = compile_leaf("F", SigmaString(glob))
        for _ in range(8):
            text = "".join(rng.choice("aK*?\\\u212a\n") for _ in range(rng.randint(0, 10)))
            assert pred({"F": text}) is (ref.fullmatch(text) is not None), (glob, text)


# --- JSON muy anidado: RecursionError sin capturar ------------------------------------------


def test_lector_json_anidado_es_error_de_la_muestra(tmp_path: Path) -> None:
    path = tmp_path / "x.json"
    path.write_text(DEEP_JSON, encoding="utf-8")
    # El mensaje nombra el fichero (ronda 5 de mutación, K40).
    with pytest.raises(ValueError, match=r"^x\.json: JSON demasiado anidado"):
        list(JsonEventReader().read(path))
    line = tmp_path / "x.jsonl"
    line.write_text(DEEP_JSON + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"^x\.jsonl: JSON demasiado anidado"):
        list(JsonEventReader().read(line))
    # El runner lo declara como error de esa muestra y sigue (no aborta la ejecución).
    sample = Sample("x.json", path, frozenset(), frozenset())
    result = run(ToyRuleEngine(), JsonEventReader(), [], [sample])
    assert result.samples[0].error is not None and "anidado" in result.samples[0].error


def test_regla_de_juguete_anidada_es_valueerror(tmp_path: Path) -> None:
    (tmp_path / "r.json").write_text(DEEP_JSON, encoding="utf-8")
    with pytest.raises(ValueError, match=r"^r\.json: JSON demasiado anidado"):  # K41
        ToyRuleEngine().load_rules(tmp_path)


def test_sidecar_anidado_es_valueerror(tmp_path: Path) -> None:
    path = tmp_path / "x.labels.json"
    path.write_text('{"format": ' + DEEP_JSON + "}", encoding="utf-8")
    with pytest.raises(ValueError, match="anidado"):
        load_sidecar(path)


def test_inputs_meta_anidado_es_valueerror(tmp_path: Path) -> None:
    path = tmp_path / "meta.json"
    path.write_text(DEEP_JSON, encoding="utf-8")
    with pytest.raises(ValueError, match="anidado"):
        load_inputs_meta(path)


# --- Casos ya acotados (guardas de regresión) -----------------------------------------------

_RULE = """title: t
id: 11111111-1111-1111-1111-000000000039
status: test
logsource:
  product: windows
  category: process_creation
detection:
{detection}
  condition: {condition}
level: low
"""


def _load(tmp_path: Path, detection: str, condition: str) -> PySigmaEngine:
    (tmp_path / "r.yml").write_text(
        _RULE.format(detection=detection, condition=condition), encoding="utf-8"
    )
    engine = PySigmaEngine()
    engine.load_rules(tmp_path)
    return engine


def test_condicion_muy_anidada_se_excluye_sin_romper(tmp_path: Path) -> None:
    engine = _load(tmp_path, "  sel:\n    CommandLine: x", "not " * 1_000 + "sel")
    assert [x.reason for x in engine.excluded] == [ERROR_PIPELINE]
    assert "RecursionError" in engine.excluded[0].detail


def test_yaml_billion_laughs_se_excluye(tmp_path: Path) -> None:
    lines = ["  l0: &l0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"  l{i}: &l{i} [" + ", ".join([f"*l{i - 1}"] * 10) + "]" for i in range(1, 9)]
    engine = _load(tmp_path, "  sel:\n    CommandLine: x\n" + "\n".join(lines), "sel")
    assert [x.reason for x in engine.excluded] == [ERROR_PARSEO]


def test_yaml_muy_anidado_se_excluye(tmp_path: Path) -> None:
    deep = "[" * 1_000 + "]" * 1_000
    engine = _load(tmp_path, f"  sel:\n    CommandLine: x\n  extra: {deep}", "sel")
    assert [x.reason for x in engine.excluded] == [ERROR_PARSEO]


def test_evtx_userdata_muy_anidado_se_salta() -> None:
    nested = '{"N": ' * 10_000 + '"v"' + "}" * 10_000
    deep = {"data": '{"Event": {"System": {"EventID": 1}, "UserData": {"U": ' + nested + "}}}"}
    ok = {"data": json.dumps({"Event": {"System": {"EventID": 2}}})}
    reader = EvtxEventReader(lambda _p: iter([deep, ok]))
    assert [e["EventID"] for e in reader.read(Path("x.evtx"))] == [2]
    assert reader.records_skipped == 1
