"""Pruebas de las líneas que ninguna otra prueba ejecutaba (decisión 40 b, `docs/cobertura.md`).

Cada prueba comprueba el comportamiento de esa rama, no solo que se ejecuta.
"""

from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path
from typing import Any

import pytest
from sigma.conditions import ConditionFieldEqualsValueExpression, ConditionNOT
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaCompareExpression,
    SigmaExpansion,
    SigmaNumber,
    SigmaString,
    SigmaType,
)

from sigmabench import cli
from sigmabench.cli import main, package_versions
from sigmabench.evtx_reader import flatten_record
from sigmabench.labeling import load_sidecar
from sigmabench.pysigma_engine import _added_by_pipeline, _build_variant, _guard_fields
from sigmabench.report import (
    _breakdown_lines,
    _variant_cell,
    _variant_comparison_lines,
)
from sigmabench.sigma_eval import (
    NO_SOPORTADO,
    Unsupported,
    compile_condition,
    compile_leaf,
    node_key,
)
from sigmabench.toy import JsonEventReader

FIXTURES = Path(__file__).resolve().parent / "fixtures"


# --- sigma_eval ---------------------------------------------------------------------------------


def _leaf(field: str, value: Any) -> ConditionFieldEqualsValueExpression:
    return ConditionFieldEqualsValueExpression(field, value)


def test_tramos_de_texto_contiguos_se_unen() -> None:
    # pySigma ya une los tramos de texto; si llegaran separados, se casan como uno solo.
    value = SigmaString("x")
    value.s = ["ab", "cd"]
    pred = compile_leaf("F", value)
    assert pred({"F": "ABCD"}) is True
    assert pred({"F": "ab"}) is False


@pytest.mark.parametrize("raw", [None, {"x": 1}, [None]])
def test_comparacion_numerica_con_valor_no_numerico_no_casa(raw: Any) -> None:
    pred = compile_leaf("N", SigmaCompareExpression(SigmaNumber(0), CompareOperators.GTE))
    assert pred({"N": raw}) is False
    assert pred({"N": 1}) is True


def test_comparacion_neq_no_soportada() -> None:
    # pySigma 2.x convierte `neq` en negación; si entregara la comparación, se excluye la regla.
    value = SigmaCompareExpression(SigmaNumber(5), CompareOperators.NEQ)
    with pytest.raises(Unsupported) as info:
        compile_leaf("N", value)
    assert info.value.reason == NO_SOPORTADO and "neq" in info.value.detail


def test_expansion_anidada_y_de_un_solo_valor() -> None:
    nested = SigmaExpansion([SigmaExpansion([SigmaString("a")]), SigmaString("b")])
    pred = compile_leaf("F", nested)
    assert pred({"F": "A"}) is True and pred({"F": "b"}) is True and pred({"F": "c"}) is False
    single = compile_leaf("F", SigmaExpansion([SigmaString("a")]))
    assert single({"F": "a"}) is True and single({"F": "b"}) is False


def test_tipo_de_valor_desconocido_no_soportado() -> None:
    class Raro(SigmaType):
        pass

    with pytest.raises(Unsupported) as info:
        compile_leaf("F", Raro(None))
    assert info.value.reason == NO_SOPORTADO and "Raro" in info.value.detail


def test_negacion_con_varios_argumentos_no_soportada() -> None:
    node = ConditionNOT([_leaf("A", SigmaString("a")), _leaf("B", SigmaString("b"))])
    with pytest.raises(Unsupported) as info:
        compile_condition(node)
    assert info.value.reason == NO_SOPORTADO


def test_nodo_desconocido_no_soportado() -> None:
    with pytest.raises(Unsupported) as info:
        compile_condition(object())
    assert info.value.reason == NO_SOPORTADO and "object" in info.value.detail


def test_node_key_de_negacion_y_de_nodo_desconocido() -> None:
    leaf = _leaf("A", SigmaString("a"))
    assert node_key(ConditionNOT([leaf])) == f"not({node_key(leaf)})"
    assert node_key(ConditionNOT([leaf])) != node_key(leaf)
    assert node_key(object()) == "object"


# --- pysigma_engine -----------------------------------------------------------------------------


def _rule(detection: dict[str, Any]) -> SigmaRule:
    return SigmaRule.from_dict(
        {
            "title": "t",
            "id": "00000000-0000-0000-0000-000000000001",
            "logsource": {"product": "windows", "service": "security"},
            "detection": detection,
        }
    )


def test_guard_fields_de_or_con_nodo_compuesto_es_none() -> None:
    rule = _rule(
        {
            "g": {"Channel": "a"},
            "sel": {"F": "x", "G": "y"},
            "condition": "g or sel",
        }
    )
    tree = rule.detection.parsed_condition[0].parse()
    assert _guard_fields(tree) is None  # `sel` es un AND: el OR no es un prefiltro
    leaves = _rule({"g": {"Channel": ["a", "b"]}, "condition": "g"})
    assert _guard_fields(leaves.detection.parsed_condition[0].parse()) == {"Channel"}


def test_nodo_sin_identificador_no_lo_añadio_el_pipeline() -> None:
    # Sin identificador en sus ancestros, el nodo se queda en el cuerpo (lado seguro).
    assert _added_by_pipeline(_leaf("Channel", SigmaString("a")), {"g"}) is False


def test_condiciones_con_distinto_prefiltro_no_soportadas() -> None:
    rule = _rule(
        {
            "g1": {"Channel": "a"},
            "g2": {"Channel": "b"},
            "sel": {"F": "x"},
            "condition": ["g1 and sel", "g2 and sel"],
        }
    )
    with pytest.raises(Unsupported) as info:
        _build_variant("A", rule, {"g1", "g2"})
    assert info.value.detail == "condiciones con distinto logsource"


# --- report -------------------------------------------------------------------------------------


def test_sin_desglose_no_hay_seccion_por_origen() -> None:
    # `Metrics.rules_breakdown` es None por defecto (y null en el JSON): sin sección ni tabla.
    assert _breakdown_lines(None) == [] and _breakdown_lines({}) == []


def test_regla_sin_desglose_por_variante() -> None:
    # Con un motor que desglosa, una regla sin `variants` sale con «-» y no entra en ningún grupo.
    assert _variant_cell(None) == "-"
    fired: list[dict[str, Any]] = [
        {"rule_id": "r1", "variants": None},
        {"rule_id": "r2", "variants": {"A": {"samples": 1, "events": 2}, "B": None}},
    ]
    lines = _variant_comparison_lines(fired)
    assert "De las 1 reglas que disparan" in lines[3]
    assert "| solo A | 1 | `r2` |" in lines
    assert not any("r1" in line for line in lines)


# --- cli ----------------------------------------------------------------------------------------


def test_falta_sigma_en_proceso(monkeypatch: pytest.MonkeyPatch) -> None:
    # Igual que la prueba en subproceso de test_integracion.py, pero medible por la cobertura.
    monkeypatch.delitem(sys.modules, "sigmabench.pysigma_engine")
    for name in [m for m in sys.modules if m == "sigma" or m.startswith("sigma.")]:
        monkeypatch.setitem(sys.modules, name, None)
    with pytest.raises(cli.MissingDependency) as info:
        cli._pysigma_engine()
    assert info.value.module.split(".")[0] == "sigma"


def test_otro_import_error_del_lector_se_propaga(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "sigmabench.evtx_reader", None)
    with pytest.raises(ImportError) as info:
        cli._evtx_reader()
    assert info.value.name == "sigmabench.evtx_reader"


def test_aviso_de_muestras_sin_etiqueta_se_trunca_a_diez(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    samples = tmp_path / "muestras"
    samples.mkdir()
    for n in range(12):
        (samples / f"m{n:02}.json").write_text("[]", encoding="utf-8")
    sidecar = tmp_path / "s.labels.json"
    sidecar.write_text(
        json.dumps(
            {
                "format": "sigmabench-labels/1",
                "dataset": {"name": "x", "commit": "a" * 40},
                "status": "draft",
                "labels": {},
            }
        ),
        encoding="utf-8",
    )
    assert main(["labels", "--samples", str(samples), "--labels", str(sidecar)]) == 0
    err = capsys.readouterr().err.splitlines()
    assert err[0] == "aviso: 12 muestras no figuran en el fichero de etiquetas"
    assert err[1:11] == [f"  m{n:02}.json" for n in range(10)]
    assert err[11:] == ["  ... y 2 más"]


def test_version_de_paquete_desconocida(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(cli.ENGINE_PACKAGES, "toy", ("paquete-que-no-existe-sigmabench",))
    versions = package_versions("toy", "json")
    assert versions["paquete-que-no-existe-sigmabench"] == "desconocida"
    assert list(versions) == sorted(versions) and "python" in versions


@pytest.mark.parametrize(
    ("fmt", "name"),
    [("json", "report.json"), ("md", "report.md"), ("both", "report.json")],  # both: JSON a stdout
)
def test_sin_out_escribe_el_informe_en_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fmt: str, name: str
) -> None:
    rules, samples = str(FIXTURES / "rules"), str(FIXTURES / "samples")
    assert main(["run", "--rules", rules, "--samples", samples, "--out", str(tmp_path)]) == 0
    capsys.readouterr()
    assert main(["run", "--rules", rules, "--samples", samples, "--format", fmt]) == 0
    assert capsys.readouterr().out == (tmp_path / name).read_text(encoding="utf-8")


def test_python_m_sigmabench(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        sys, "argv", ["sigmabench", "labels", "--samples", str(FIXTURES / "samples")]
    )
    with pytest.raises(SystemExit) as info:
        runpy.run_module("sigmabench", run_name="__main__")
    assert info.value.code == 0
    assert (
        "Execution/T1059.001_powershell/events.json\tT1059.001,execution" in capsys.readouterr().out
    )


# --- labeling, toy y evtx_reader ----------------------------------------------------------------


def test_sidecar_que_no_es_objeto(tmp_path: Path) -> None:
    path = tmp_path / "x.labels.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match=r"x\.labels\.json: se esperaba un objeto JSON"):
        load_sidecar(path)


def test_muestra_json_que_no_es_lista(tmp_path: Path) -> None:
    path = tmp_path / "e.json"
    path.write_text('{"EventID": 1}', encoding="utf-8")
    with pytest.raises(ValueError, match=r"e\.json: se esperaba una lista de eventos"):
        list(JsonEventReader().read(path))


def _evtx(**body: Any) -> dict[str, Any]:
    return {"Event": {"System": {"EventID": 1}, **body}}


def test_atributos_de_event_data_se_ignoran() -> None:
    event = flatten_record(_evtx(EventData={"#attributes": {"Name": "x"}, "Image": "a"}))
    assert event == {"EventID": 1, "Image": "a"}


def test_user_data_con_primer_hijo_que_no_es_objeto() -> None:
    assert flatten_record(_evtx(UserData={"#attributes": {}, "Hijo": "texto"})) == {"EventID": 1}


def test_user_data_anidado_toma_las_hojas() -> None:
    event = flatten_record(
        _evtx(
            UserData={
                "Hijo": {
                    "Nivel": {"#attributes": {"a": "1"}, "Hoja": "v"},
                    "ConTexto": {"#attributes": {"a": "1"}, "#text": "t"},
                }
            }
        )
    )
    assert event["Hoja"] == "v" and event["ConTexto"] == "t"
    assert "Nivel" not in event


def test_deteccion_vaciada_por_una_transformacion_es_no_soportada() -> None:
    # pysigma_engine.py: `parse()` devuelve None si una transformación (p. ej.
    # DropDetectionItemTransformation) vacía la detección; la variante no es evaluable.
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations.detection_item import DropDetectionItemTransformation
    from sigma.rule import SigmaRule

    from sigmabench.pysigma_engine import _build_variant
    from sigmabench.sigma_eval import NO_SOPORTADO, Unsupported

    rule = SigmaRule.from_yaml(
        "title: t\n"
        "id: 00000000-0000-4000-8000-0000000000aa\n"
        "logsource: {product: windows, category: process_creation}\n"
        "detection:\n  sel: {F: x}\n  condition: sel\n"
    )
    ProcessingPipeline([ProcessingItem(DropDetectionItemTransformation())]).apply(rule)
    with pytest.raises(Unsupported) as info:
        _build_variant("A", rule, set())
    assert info.value.reason == NO_SOPORTADO
