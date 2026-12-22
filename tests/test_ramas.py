"""Pruebas de las ramas que ninguna otra prueba recorría (decisión 42, `docs/cobertura.md`).

Cada prueba comprueba el comportamiento observable de esa rama (qué sale, qué se propaga), no solo
que se ejecuta. Las ramas que no tienen prueba están justificadas en `docs/cobertura.md`.
"""

from __future__ import annotations

import builtins
import io
import os
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionOR
from sigma.rule import SigmaRule
from sigma.types import SigmaString

from sigmabench import cli, runner
from sigmabench.cli import main
from sigmabench.evtx_reader import EvtxEventReader, flatten_record
from sigmabench.labeling import discover_samples, load_sidecar
from sigmabench.metrics import Metrics
from sigmabench.models import ExcludedRule
from sigmabench.pysigma_engine import PySigmaEngine
from sigmabench.report import build_report, digest_files, to_markdown
from sigmabench.runner import RunResult, run
from sigmabench.sigma_eval import (
    REGEX_INVALIDO,
    Unsupported,
    compile_condition,
    compile_leaf,
    node_key,
)
from sigmabench.toy import ToyRuleEngine

FIXTURES = Path(__file__).resolve().parent / "fixtures"
MakeSidecar = Callable[..., Path]


def _predicate(selection: dict[str, Any]) -> Callable[[dict[str, Any]], bool]:
    rule = SigmaRule.from_dict(
        {
            "title": "t",
            "logsource": {"product": "windows", "service": "security"},
            "detection": {"selection": selection, "condition": "selection"},
        }
    )
    return compile_condition(rule.detection.parsed_condition[0].parse())


# --- cli ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("loader", "module"),
    [("_pysigma_engine", "sigmabench.pysigma_engine"), ("_evtx_reader", "sigmabench.evtx_reader")],
)
def test_un_fallo_de_importacion_que_no_es_import_error_no_se_traduce(
    monkeypatch: pytest.MonkeyPatch, loader: str, module: str
) -> None:
    # Solo `ImportError` es «falta una dependencia»; otro fallo al importar se propaga tal cual.
    monkeypatch.delitem(sys.modules, module, raising=False)
    real_import = builtins.__import__

    def failing(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == module:
            raise RuntimeError("fallo al importar")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", failing)
    with pytest.raises(RuntimeError, match="fallo al importar"):
        getattr(cli, loader)()


def test_sin_muestras_huerfanas_no_hay_aviso(
    tmp_path: Path, make_sidecar: MakeSidecar, capsys: pytest.CaptureFixture[str]
) -> None:
    samples = tmp_path / "muestras"
    samples.mkdir()
    (samples / "m.json").write_text("[]", encoding="utf-8")
    sidecar = make_sidecar({"m.json": ["T1059.001"]})
    assert main(["labels", "--samples", str(samples), "--labels", str(sidecar)]) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("fmt", "written", "absent"),
    [("json", "report.json", "report.md"), ("md", "report.md", "report.json")],
)
def test_out_con_un_solo_formato_escribe_solo_ese_fichero(
    tmp_path: Path, fmt: str, written: str, absent: str
) -> None:
    rules, samples = str(FIXTURES / "rules"), str(FIXTURES / "samples")
    args = ["run", "--rules", rules, "--samples", samples, "--out", str(tmp_path), "--format", fmt]
    assert main(args) == 0
    assert (tmp_path / written).is_file() and not (tmp_path / absent).exists()


def test_stdout_que_no_es_un_textiowrapper_no_se_reconfigura(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    assert main(["labels", "--samples", str(FIXTURES / "samples")]) == 0
    assert "Execution/T1059.001_powershell/events.json\tT1059.001,execution" in out.getvalue()


# --- evtx_reader --------------------------------------------------------------------------------


def test_event_id_nulo_no_es_un_entero() -> None:
    with pytest.raises(ValueError, match="EventID no es un entero"):
        flatten_record({"Event": {"System": {"EventID": None}}})


def test_user_data_sin_hijos_no_aporta_campos() -> None:
    record = {"Event": {"System": {"EventID": 1}, "UserData": {"#attributes": {"a": "1"}}}}
    assert flatten_record(record) == {"EventID": 1}


def test_un_error_inesperado_en_un_registro_no_se_oculta_como_registro_saltado() -> None:
    class Registro:
        def __getitem__(self, key: str) -> Any:
            raise ZeroDivisionError("fallo del programa")

    reader = EvtxEventReader(lambda path: iter([Registro()]))
    with pytest.raises(ZeroDivisionError):
        list(reader.read(Path("x.evtx")))


def test_fallo_de_apertura_con_mensaje_vacio_solo_lleva_el_tipo() -> None:
    def source(path: Path) -> Any:
        raise RuntimeError

    with pytest.raises(ValueError) as info:
        EvtxEventReader(source).read(Path("x.evtx"))
    assert str(info.value) == "no se pudo abrir el fichero EVTX: RuntimeError"


# --- labeling -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("over", "message"),
    [
        ({"dataset": ["x"]}, "'dataset' debe ser un objeto"),
        ({"dataset": {"name": "x", "commit": 5}}, "'dataset.commit' debe ser un SHA"),
        ({"labels": {"a.json": ["T1059.001", 5]}}, "deben ser una lista de textos"),
    ],
    ids=["dataset-no-objeto", "commit-no-texto", "etiqueta-no-texto"],
)
def test_sidecar_con_tipos_incorrectos(
    make_sidecar: MakeSidecar, over: dict[str, Any], message: str
) -> None:
    path = make_sidecar({}, **over)
    with pytest.raises(ValueError, match=message):
        load_sidecar(path)


def test_discover_samples_ignora_otras_extensiones(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text("[]", encoding="utf-8")
    (tmp_path / "notas.txt").write_text("x", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    found = discover_samples(tmp_path, (".json",))
    assert [s.rel_path for s in found] == ["a.json"]


def test_muchas_claves_huerfanas_se_cortan_a_diez(
    tmp_path: Path, make_sidecar: MakeSidecar
) -> None:
    sidecar = load_sidecar(make_sidecar({f"x{n:02}.json": ["T1059.001"] for n in range(12)}))
    with pytest.raises(ValueError, match=r"12 claves .* \(y 2 más\)"):
        discover_samples(tmp_path, (".json",), sidecar)


# --- pysigma_engine -----------------------------------------------------------------------------

SIN_STATUS = """\
title: Fixture - sin status
id: 00000000-0000-4000-8000-0000000000a1
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\whoami.exe'
  condition: selection
"""


def test_regla_sin_status_se_carga_con_status_nulo(tmp_path: Path) -> None:
    (tmp_path / "r.yml").write_text(SIN_STATUS, encoding="utf-8")
    (info,) = PySigmaEngine().load_rules(tmp_path)
    assert info.status is None


class _Pipeline:
    """Pipeline falso que lanza lo que se le diga al aplicarse."""

    applied_ids: list[str] = []

    def __init__(self, exc: BaseException) -> None:
        self.exc = exc

    def apply(self, rule: Any) -> None:
        raise self.exc


def test_error_del_pipeline_sin_mensaje_solo_lleva_el_tipo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "r.yml").write_text(SIN_STATUS, encoding="utf-8")
    monkeypatch.setattr(
        "sigmabench.pysigma_engine._pipelines",
        lambda: {"A": [_Pipeline(ValueError())], "B": [_Pipeline(ValueError())]},
    )
    engine = PySigmaEngine()
    assert list(engine.load_rules(tmp_path)) == []
    (excluded,) = engine.excluded
    assert excluded.detail == "A: ValueError: ; B: ValueError: "


@pytest.mark.parametrize("where", ["lectura", "pipeline", "compilacion"])
def test_una_interrupcion_no_se_trata_como_fallo_de_una_regla(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    # Ctrl+C aborta la carga: las capturas de «regla ilegible» y de «fallo del pipeline» son de
    # `Exception`, no de `BaseException`.
    (tmp_path / "r.yml").write_text(SIN_STATUS, encoding="utf-8")

    def interrupt(*args: Any, **kwargs: Any) -> Any:
        raise KeyboardInterrupt

    if where == "lectura":
        monkeypatch.setattr("sigmabench.pysigma_engine.SigmaCollection.from_yaml", interrupt)
    elif where == "pipeline":
        monkeypatch.setattr(
            "sigmabench.pysigma_engine._pipelines",
            lambda: {"A": [_Pipeline(KeyboardInterrupt())]},
        )
    else:
        monkeypatch.setattr("sigmabench.pysigma_engine._build_variant", interrupt)
    with pytest.raises(KeyboardInterrupt):
        PySigmaEngine().load_rules(tmp_path)


# --- report -------------------------------------------------------------------------------------


def _toy_report(run_result: RunResult, metrics: Metrics, **extra: Any) -> dict[str, Any]:
    return build_report(
        run_result,
        metrics,
        engine="toy",
        reader="json",
        rules_digest="a" * 64,
        samples_digest="b" * 64,
        sidecar=None,
        **extra,
    )


def test_digest_ignora_ficheros_con_otro_sufijo(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text("{}", encoding="utf-8")
    base = digest_files(tmp_path, [".json"])
    (tmp_path / "notas.txt").write_text("x", encoding="utf-8")
    assert digest_files(tmp_path, [".json"]) == base
    assert digest_files(tmp_path, [".json", ".txt"]) != base


def test_sin_exclusiones_la_linea_de_excluidas_lleva_guion(
    run_result: RunResult, metrics: Metrics
) -> None:
    md = to_markdown(_toy_report(run_result, metrics, excluded=[]))
    assert "- Reglas excluidas: 0 (-); lista en" in md
    excluded = [ExcludedRule("r", "r.yml", "producto_no_windows", "")]
    assert "(producto_no_windows 1)" in to_markdown(
        _toy_report(run_result, metrics, excluded=excluded)
    )


def test_informe_sin_tabla_de_equivalencias_no_lleva_su_linea(
    run_result: RunResult, metrics: Metrics
) -> None:
    report = _toy_report(run_result, metrics)
    assert "Equivalencias de tácticas" in to_markdown(report)
    del report["inputs"]["tactic_equivalences"]
    assert "Equivalencias de tácticas" not in to_markdown(report)


def test_el_motor_toy_nunca_lleva_comparacion_por_variante(
    run_result: RunResult, metrics: Metrics
) -> None:
    report = _toy_report(run_result, metrics)
    fired = next(r for r in report["rules"] if r["fired_samples"] > 0)
    fired["variants"] = {"A": {"samples": 1, "events": 1}, "B": None}
    md = to_markdown(report)
    assert "Variantes" in md  # la columna sí sale
    assert "Comparación por variante" not in md


# --- runner -------------------------------------------------------------------------------------


def test_un_error_que_no_es_de_lectura_se_propaga(
    run_result: RunResult,
) -> None:
    class Lector:
        extensions = (".json",)

        def read(self, path: Path) -> Any:
            raise RuntimeError("fallo del programa")

    with pytest.raises(RuntimeError, match="fallo del programa"):
        run(ToyRuleEngine(), Lector(), run_result.rules, [run_result.samples[0].sample])  # type: ignore[arg-type]


def test_ruta_al_principio_del_texto_se_enmascara() -> None:
    assert runner._mask_absolute_paths("C:\\datos\\x.json falla") == "<ruta> falla"
    assert runner._mask_absolute_paths("/datos/x.json falla") == "<ruta> falla"


def test_ruta_entre_comillas_con_salto_de_linea_no_acaba_en_la_comilla() -> None:
    # Las comillas que abren y cierran en líneas distintas no delimitan la ruta: se enmascara
    # por la regla general (hasta el espacio o la comilla).
    masked = runner._mask_absolute_paths("'/datos/x.json\n y 'otra'")
    assert masked.startswith("'<ruta>")
    assert "datos" not in masked


def test_directorio_personal_sin_distinguir_mayusculas_solo_en_windows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = Path.home()
    text = f"fallo en {str(home).upper()}\\x"
    if os.name == "nt":
        assert runner._mask_home(text) == "fallo en ~\\x"
    monkeypatch.setattr(runner, "os", SimpleNamespace(name="posix"))
    assert runner._mask_home(text) == text  # en POSIX las rutas distinguen mayúsculas
    assert runner._mask_home(f"fallo en {home}") == "fallo en ~"


def test_un_directorio_personal_muy_corto_no_se_enmascara(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Si el «home» fuera «/» o «C:\», sustituirlo estropearía todo el texto.
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("/")))
    assert runner._mask_home("a/b/c") == "a/b/c"


def test_el_resto_de_una_ruta_siempre_casa() -> None:
    # Justifica que `rest` nunca es None en `_mask_absolute_paths`: el patrón admite lo vacío. Si
    # un cambio lo impide, la rama `m.end()` pasa a ser alcanzable y necesita su prueba.
    assert runner._PATH_REST.match("", 0) is not None
    assert runner._PATH_REST.match(" ", 0) is not None


# --- sigma_eval ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pattern",
    ["a{99999999999}", "(" * 3000 + ")" * 3000],
    ids=["desbordamiento", "recursion"],
)
def test_regex_que_python_no_compila_por_tamano_no_es_error_inesperado(pattern: str) -> None:
    # Python lanza OverflowError o RecursionError (no `re.error`) con estos patrones, que RE2
    # acepta: es la misma clase `regex_invalido` que `\pL`, no un fallo del pipeline.
    with pytest.raises(Unsupported) as info:
        _predicate({"F|re": pattern})
    assert info.value.reason == REGEX_INVALIDO


def test_fieldref_con_valores_nulos_se_compara_como_texto_vacio() -> None:
    pred = _predicate({"A|fieldref": "B"})
    assert pred({"A": None, "B": ""}) is True
    assert pred({"A": [None], "B": ""}) is True
    assert pred({"A": None, "B": "x"}) is False


def test_fieldref_sin_el_campo_izquierdo_no_casa() -> None:
    pred = _predicate({"A|fieldref": "B"})
    assert pred({"B": "x"}) is False
    assert pred({"A": "x"}) is False


def test_cased_con_comodines_distingue_mayusculas() -> None:
    pred = _predicate({"F|cased": "a*b?c"})
    assert pred({"F": "aXXbYc"}) is True
    assert pred({"F": "aXXBYc"}) is False
    assert pred({"F": "AXXbYc"}) is False


def test_cadena_con_tramo_vacio_se_ignora() -> None:
    # pySigma no genera tramos vacíos, pero el evaluador no depende de ello.
    value = SigmaString("ab")
    value.s = ("", "ab")  # type: ignore[assignment]
    pred = compile_leaf("F", value)
    assert pred({"F": "AB"}) is True
    assert pred({"F": "abc"}) is False


@pytest.mark.parametrize("raw", [float("inf"), float("-inf"), float("nan")])
def test_comparacion_numerica_con_numero_no_finito_no_casa(raw: float) -> None:
    pred = _predicate({"F|gt": 5})
    assert pred({"F": raw}) is False
    assert pred({"F": [raw]}) is False


def test_nulo_en_lista_de_valores() -> None:
    pred = _predicate({"F": None})
    assert pred({"G": 1}) is True  # sin el campo
    assert pred({"F": None}) is True
    assert pred({"F": [1, None]}) is True
    assert pred({"F": ["x", ""]}) is True
    assert pred({"F": [1, "x"]}) is False  # ningún elemento nulo ni vacío
    assert pred({"F": "x"}) is False


def test_node_key_de_and_y_de_or_se_distinguen_y_no_dependen_del_orden() -> None:
    a = ConditionFieldEqualsValueExpression("A", SigmaString("1"))
    b = ConditionFieldEqualsValueExpression("B", SigmaString("2"))
    assert node_key(ConditionOR([a, b])) == node_key(ConditionOR([b, a]))
    assert node_key(ConditionAND([a, b])) == node_key(ConditionAND([b, a]))
    assert node_key(ConditionOR([a, b])).startswith("or(")
    assert node_key(ConditionAND([a, b])).startswith("and(")


# --- toy ----------------------------------------------------------------------------------------


def test_regla_toy_con_utf8_invalido_nombra_el_fichero(tmp_path: Path) -> None:
    (tmp_path / "r.json").write_bytes(b'{"id": "\xff"}')
    with pytest.raises(ValueError, match=r"^r\.json: JSON no válido"):
        ToyRuleEngine().load_rules(tmp_path)
