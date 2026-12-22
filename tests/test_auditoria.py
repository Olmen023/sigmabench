"""Errores menores que encontró la auditoría de las métricas."""

from pathlib import Path
from typing import Any

import pytest

from sigmabench.labeling import labels_from_path
from sigmabench.metrics import Metrics, compute
from sigmabench.models import RuleInfo, Sample
from sigmabench.report import build_report, to_markdown
from sigmabench.runner import RunResult, SampleResult


def _report(run_result: RunResult, metrics: Metrics) -> dict[str, Any]:
    return build_report(
        run_result,
        metrics,
        engine="toy",
        reader="json",
        rules_digest="a" * 64,
        samples_digest="b" * 64,
        sidecar=None,
    )


@pytest.mark.parametrize(
    ("done", "total", "shown"), [(14, 17, "82.4 %"), (15, 19, "78.9 %"), (4, 21, "19.0 %")]
)
def test_porcentaje_sin_doble_redondeo(
    run_result: RunResult, metrics: Metrics, done: int, total: int, shown: str
) -> None:
    report = _report(run_result, metrics)
    summary = report["summary"]
    for kind, many in (("technique", "techniques"), ("tactic", "tactics")):
        summary[f"{many}_detected"] = done
        summary[f"{many}_total"] = total
        summary[f"{kind}_detection_rate"] = round(done / total, 4)
    rule = next(r for r in report["rules"] if r["fired_samples"])
    rule.update(off_target=done, off_target_opportunities=total)
    rule["off_target_rate"] = round(done / total, 4)
    md = to_markdown(report)
    assert f"Técnicas detectadas: {done}/{total} ({shown})" in md
    assert f"Tácticas detectadas: {done}/{total} ({shown})" in md
    assert f"| {total} | {shown} |" in md


def test_status_y_level_no_rompen_la_tabla(run_result: RunResult, metrics: Metrics) -> None:
    report = _report(run_result, metrics)
    rule = next(r for r in report["rules"] if r["fired_samples"])
    rule.update(status="te|st", level="hi|gh\nx")
    row = next(
        line
        for line in to_markdown(report).split("\n")
        if line.startswith(f"| `{rule['rule_id']}`")
    )
    assert "| te\\|st | hi\\|gh x |" in row


def test_html_asteriscos_y_acentos_graves_de_la_regla_se_neutralizan(
    run_result: RunResult, metrics: Metrics
) -> None:
    report = _report(run_result, metrics)
    report["engine"] = "pysigma-ast"  # la columna «Autor» solo sale con un motor real
    rule = next(r for r in report["rules"] if r["fired_samples"])
    rule.update(title="<img src=x> **t** `c`", author="<b>*a*</b>")
    md = to_markdown(report)
    assert "| \\<img src=x> \\*\\*t\\*\\* \\`c\\` |" in md
    assert "| \\<b>\\*a\\*\\</b> |" in md
    rule.update(title="![x](https://ejemplo.org/p.png)", author="[a](https://ejemplo.org)")
    md = to_markdown(report)
    assert "| !\\[x](https://ejemplo.org/p.png) |" in md
    assert "| \\[a](https://ejemplo.org) |" in md


def test_id_de_regla_no_rompe_la_tabla_ni_sale_del_codigo(
    run_result: RunResult, metrics: Metrics
) -> None:
    report = _report(run_result, metrics)
    rule = next(r for r in report["rules"] if r["fired_samples"])
    rule["rule_id"] = "a`<img src=x>`b|c"
    assert "\n| ``a`<img src=x>`b\\|c`` | " in to_markdown(report)


def test_listas_de_muestras_con_saltos_y_acentos_graves(
    run_result: RunResult, metrics: Metrics
) -> None:
    report = _report(run_result, metrics)
    path = "a`b\n``c.json`"
    report["samples"] = [
        {
            "path": path,
            "error": "ValueError: ![x](u) <b>\r\ndos\rtres\ncuatro",
            "records_skipped": 2,
        }
    ]
    report["summary"]["samples_partial"] = [path]
    md = to_markdown(report)
    # Delimitador más largo que cualquier tira de acentos graves de la ruta (CommonMark).
    code = "``` a`b ``c.json` ```"
    assert f"\n- {code}: ValueError: !\\[x](u) \\<b> dos tres cuatro\n" in md
    assert f"\n- {code}: 2 registros saltados\n" in md


@pytest.mark.parametrize("name", ["t1098abc.evtx", "T1059.0011.evtx", "T1059.001abc.evtx"])
def test_id_pegado_a_letras_o_digitos_no_es_una_tecnica(name: str) -> None:
    assert labels_from_path(name)[0] == frozenset()


def test_variantes_con_todas_las_muestras_con_error() -> None:
    zero = {"samples": 0, "events": 0}
    both = RuleInfo("a", "a", frozenset(), frozenset(), "a.yml", variants=("A", "B"))
    only_a = RuleInfo("b", "b", frozenset(), frozenset(), "b.yml", variants=("A",))
    sample = Sample("x.evtx", Path("x.evtx"), frozenset(), frozenset())
    bad = SampleResult(sample, 0, {}, error="ValueError: x")
    m = compute(RunResult([both, only_a], [bad], variants_reported=True))
    assert [r.variants for r in m.rules] == [{"A": zero, "B": zero}, {"A": zero, "B": None}]
