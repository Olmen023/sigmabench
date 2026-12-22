import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sigmabench.cli import main
from sigmabench.labeling import Sidecar
from sigmabench.metrics import Metrics
from sigmabench.models import ExcludedRule
from sigmabench.report import (
    SCHEMA_VERSION,
    VARIANT_LIST_LIMIT,
    _cell,
    _source_cell,
    build_report,
    check_rules_root,
    digest_files,
    rule_url,
    to_json,
    to_markdown,
)
from sigmabench.runner import RunResult

MakeSidecar = Callable[..., Path]


def _report(
    run_result: RunResult, metrics: Metrics, sidecar: Sidecar | None = None
) -> dict[str, Any]:
    return build_report(
        run_result,
        metrics,
        engine="toy",
        reader="json",
        rules_digest="a" * 64,
        samples_digest="b" * 64,
        sidecar=sidecar,
    )


def _cli_run(fixtures_dir: Path, out: Path, *extra: str) -> int:
    return main(
        [
            "run",
            "--rules",
            str(fixtures_dir / "rules"),
            "--samples",
            str(fixtures_dir / "samples"),
            "--out",
            str(out),
            *extra,
        ]
    )


def test_cli_writes_reports_with_lf_only(fixtures_dir: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    assert _cli_run(fixtures_dir, out) == 0
    for name in ("report.json", "report.md"):
        data = (out / name).read_bytes()
        assert data and b"\r\n" not in data


def test_json_report_schema_keys(run_result: RunResult, metrics: Metrics) -> None:
    data = json.loads(to_json(_report(run_result, metrics)))
    assert data["schema_version"] == SCHEMA_VERSION == "2.2"
    assert set(data) == {
        "schema_version",
        "tool",
        "engine",
        "reader",
        "inputs",
        "summary",
        "labels",
        "rules",
        "samples",
        "limitations",
    }
    # Sin sidecar: las claves nuevas existen y valen null; benign_corpus es siempre null.
    assert data["inputs"] == {
        "rules_count": 4,
        "rules_digest_sha256": "a" * 64,
        "samples_count": 6,
        "samples_digest_sha256": "b" * 64,
        "labels_file_used": False,
        "labels_digest_sha256": None,
        "labels_status": None,
        "labels_dataset_commit": None,
        "samples_missing_from_labels": None,
        "benign_corpus": None,
        # Tabla de equivalencias de tácticas aplicada (decisión 26), también con el de juguete.
        "tactic_equivalences": {
            "defense-evasion": ["defense-impairment", "stealth"],
            "defense-impairment": ["defense-evasion"],
            "stealth": ["defense-evasion"],
        },
        # Claves del motor real: sin datos del motor de juguete quedan vacías o null.
        "versions": {},
        "rules_excluded": None,
        "rules_variant_a_failed": None,
        "rules_variant_b_failed": None,
        "declared_meta": None,
    }
    assert {"samples_errored"} <= set(data["labels"][0])
    assert {"status", "level", "off_target_opportunities"} <= set(data["rules"][0])
    # Atribución (decisión 31): el de juguete no lleva autor ni enlace, pero sí las claves.
    assert all(r["author"] is None and r["url"] is None for r in data["rules"])
    assert data["rules"][0]["source"].endswith(".json")
    assert "scorable_samples" not in data["rules"][0]
    assert any("'draft'" in t for t in data["limitations"])
    assert any("benign_corpus" in t for t in data["limitations"])


def test_json_report_with_sidecar_inputs(run_result: RunResult, metrics: Metrics) -> None:
    side = Sidecar(
        {"Discovery/events.json": frozenset({"T1033"})}, "frozen", "toy", "c" * 40, "d" * 64
    )
    inp = _report(run_result, metrics, side)["inputs"]
    assert inp["labels_file_used"] is True
    assert (inp["labels_digest_sha256"], inp["labels_status"]) == ("d" * 64, "frozen")
    assert inp["labels_dataset_commit"] == "c" * 40
    assert inp["samples_missing_from_labels"] == 5  # 6 muestras, solo 1 figura
    assert inp["benign_corpus"] is None


def test_markdown_states_limits_and_misses(run_result: RunResult, metrics: Metrics) -> None:
    md = to_markdown(_report(run_result, metrics))
    assert "Límites de estas métricas" in md
    assert "NO es un falso positivo" in md
    assert "Motor de juguete" in md
    assert "| T1218.011 | technique | 1 | 0 | 0 (NO) | 0 | - |" in md
    assert "Other/broken.json" in md
    assert "la cobertura de `defense-evasion` es la unión de `defense-impairment` y `stealth`" in md


def test_rates_computed_by_hand(run_result: RunResult, metrics: Metrics) -> None:
    s = _report(run_result, metrics)["summary"]
    # Técnicas T1070.001 y T1059.001 detectadas, T1218.011 no: 2/3. Tácticas: 3/3.
    assert (s["technique_detection_rate"], s["tactic_detection_rate"]) == (0.6667, 1.0)
    rules = {r["rule_id"]: r for r in _report(run_result, metrics)["rules"]}
    # whoami: dispara fuera de etiqueta en 1 de 3 oportunidades; clearlog y lsass, en ninguna.
    assert rules["toy-whoami"]["off_target_rate"] == 0.3333
    assert rules["toy-clearlog"]["off_target_rate"] == 0.0
    assert rules["toy-lsass"]["off_target_rate"] == 0.0
    assert rules["toy-whoami"]["status"] is None and rules["toy-whoami"]["level"] is None


def test_rates_are_null_when_denominator_is_zero(tmp_path: Path) -> None:
    rules, samples = tmp_path / "rules", tmp_path / "samples"
    rules.mkdir()
    samples.mkdir()
    (rules / "r.json").write_text(
        '{"id": "r", "status": "stable", "level": "high", "tags": ["attack.t1033"],'
        ' "detection": {"EventID": 1}}',
        encoding="utf-8",
    )
    (samples / "sin_etiqueta.json").write_text('[{"EventID": 1}]', encoding="utf-8")
    out = tmp_path / "out"
    assert main(["run", "--rules", str(rules), "--samples", str(samples), "--out", str(out)]) == 0
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert data["summary"]["technique_detection_rate"] is None
    assert data["summary"]["tactic_detection_rate"] is None
    (rule,) = data["rules"]
    assert rule["off_target_opportunities"] == 0 and rule["off_target_rate"] is None
    assert (rule["status"], rule["level"]) == ("stable", "high")
    assert "n/d" in (out / "report.md").read_text(encoding="utf-8")


def test_cli_run_is_byte_identical_and_without_absolute_paths(
    fixtures_dir: Path, tmp_path: Path
) -> None:
    d1, d2 = tmp_path / "uno", tmp_path / "dos"
    assert _cli_run(fixtures_dir, d1) == 0
    assert _cli_run(fixtures_dir, d2) == 0
    for name in ("report.json", "report.md"):
        assert (d1 / name).read_bytes() == (d2 / name).read_bytes()
    text = (d1 / "report.json").read_text(encoding="utf-8")
    for forbidden in (str(fixtures_dir), fixtures_dir.as_posix(), str(tmp_path)):
        assert forbidden not in text
    assert tmp_path.as_posix() not in text
    data = json.loads(text)
    assert data["inputs"]["rules_count"] == 4
    assert (d1 / "report.md").read_text(encoding="utf-8").startswith("# Informe sigmabench")


def test_cli_run_with_sidecar_reports_it_and_warns(
    fixtures_dir: Path,
    tmp_path: Path,
    make_sidecar: MakeSidecar,
    capsys: pytest.CaptureFixture[str],
) -> None:
    side = make_sidecar({"Discovery/events.json": ["T1033"]})
    out = tmp_path / "out"
    assert _cli_run(fixtures_dir, out, "--labels", str(side)) == 0
    err = capsys.readouterr().err
    assert "aviso: 5 muestras no figuran en el fichero de etiquetas" in err
    assert "Execution/T1059.001_powershell/events.json" in err
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    inp = data["inputs"]
    assert inp["labels_file_used"] is True and inp["labels_status"] == "draft"
    assert inp["labels_digest_sha256"] == hashlib.sha256(side.read_bytes()).hexdigest()
    assert inp["labels_dataset_commit"] == "4ceed2f4706daf601c212a8f91c113dd85349a2c"
    assert inp["samples_missing_from_labels"] == 5
    # Sustitución: solo Discovery/events.json quedó etiquetada.
    assert data["summary"]["samples_labelled"] == 1
    assert data["summary"]["tactics_total"] == 0


def test_cli_labels_warns_about_missing_samples(
    fixtures_dir: Path, make_sidecar: MakeSidecar, capsys: pytest.CaptureFixture[str]
) -> None:
    side = make_sidecar({"Discovery/events.json": ["T1033"]})
    assert main(["labels", "--samples", str(fixtures_dir / "samples"), "--labels", str(side)]) == 0
    cap = capsys.readouterr()
    assert "aviso: 5 muestras no figuran" in cap.err
    assert "Discovery/events.json\tT1033" in cap.out


def test_cli_orphan_sidecar_keys_exit_with_code_2(
    fixtures_dir: Path, make_sidecar: MakeSidecar, capsys: pytest.CaptureFixture[str]
) -> None:
    side = make_sidecar({"Discovery/events.json": [], "fantasma.json": ["T1033"]})
    code = main(["labels", "--samples", str(fixtures_dir / "samples"), "--labels", str(side)])
    assert code == 2
    assert "fantasma.json" in capsys.readouterr().err


def test_cli_labels_and_errors(
    fixtures_dir: Path, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    assert main(["labels", "--samples", str(fixtures_dir / "samples")]) == 0
    out = capsys.readouterr().out
    assert "Execution/T1059.001_powershell/events.json\tT1059.001,execution" in out
    assert main(["run", "--rules", str(tmp_path / "no"), "--samples", str(tmp_path)]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert main(["labels", "--samples", str(tmp_path), "--labels", str(bad)]) == 2


def test_cli_error_does_not_leak_absolute_paths(
    fixtures_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "carpeta" / "no_existe.labels.json"
    capsys.readouterr()
    code = main(["labels", "--samples", str(fixtures_dir / "samples"), "--labels", str(missing)])
    err = capsys.readouterr().err
    assert code == 2
    assert "no_existe.labels.json" in err
    assert str(tmp_path) not in err and tmp_path.as_posix() not in err


def _with_variants(rule_id: str, a: int | None, b: int | None, fired: int = 1) -> dict[str, Any]:
    """Regla del informe con `variants` construidas: muestras por variante (None = no la tiene)."""

    def slot(n: int | None) -> dict[str, int] | None:
        return None if n is None else {"samples": n, "events": n}

    return {
        "rule_id": rule_id,
        "title": "t",
        "source": None,
        "author": None,
        "author_email_omitted": False,
        "url": None,
        "origin": None,
        "status": None,
        "level": None,
        "hits": 0,
        "off_target": 0,
        "unscored": fired,
        "fired_samples": fired,
        "off_target_opportunities": 0,
        "off_target_rate": None,
        "variants": {"A": slot(a), "B": slot(b)},
    }


def test_markdown_comparacion_por_variante(run_result: RunResult, metrics: Metrics) -> None:
    # Decisión 36: solo A, solo B y ambas, de rules[].variants; lista de los 10 primeros por id.
    report = _report(run_result, metrics)
    report["engine"] = "pysigma-ast"
    only_b = [_with_variants(f"b{i:02d}", 0, 1) for i in range(12, 0, -1)]  # 12, desordenadas
    report["rules"] = [
        _with_variants("a1", 2, None),  # sin variante B: solo A
        _with_variants("a2", 1, 0),
        _with_variants("ab", 1, 3),  # ambas
        *only_b,
        _with_variants("silenciosa", 0, 0, fired=0),  # no dispara: no cuenta
    ]
    json_before = to_json(report)
    md = to_markdown(report)
    assert to_json(report) == json_before  # no toca el informe (esquema 2.2, sin claves nuevas)
    assert "## Comparación por variante" in md
    assert "De las 15 reglas que disparan en alguna muestra" in md
    assert "| solo A | 2 | `a1`, `a2` |" in md
    assert "| ambas | 1 | `ab` |" in md
    first_ten = ", ".join(f"`b{i:02d}`" for i in range(1, 11))
    assert f"| solo B | 12 | {first_ten} (y 2 más) |" in md
    assert "sin desglose" not in md
    assert md.index("## Por regla") < md.index("## Comparación por variante")
    # Una regla que dispara sin disparos por variante va aparte.
    report["rules"].append(_with_variants("rara", 0, 0, fired=1))
    assert "| sin desglose | 1 | `rara` |" in to_markdown(report)


def test_markdown_sin_variantes_no_compara(run_result: RunResult, metrics: Metrics) -> None:
    report = _report(run_result, metrics)
    assert "Comparación por variante" not in to_markdown(report)  # juguete
    report["engine"] = "pysigma-ast"  # motor real, pero ninguna regla trae variantes
    assert all(r["variants"] is None for r in report["rules"])
    assert "Comparación por variante" not in to_markdown(report)


def test_markdown_comparacion_justo_en_el_limite(run_result: RunResult, metrics: Metrics) -> None:
    # Ronda 4 (S24): con exactamente VARIANT_LIST_LIMIT ids no se añade «(y 0 más)».
    report = _report(run_result, metrics)
    report["engine"] = "pysigma-ast"
    report["rules"] = [_with_variants(f"a{i:02d}", 1, None) for i in range(VARIANT_LIST_LIMIT)]
    md = to_markdown(report)
    shown = ", ".join(f"`a{i:02d}`" for i in range(VARIANT_LIST_LIMIT))
    assert f"| solo A | {VARIANT_LIST_LIMIT} | {shown} |" in md
    assert "más)" not in md


def test_cell_aplana_cr_y_crlf() -> None:
    # Ronda 4 (S02, S03): CRLF cuenta como un solo salto; un CR suelto también se aplana.
    assert _cell("a\r\nb\rc\nd") == "a b c d"


def test_rule_url_sin_ruta_o_sin_commit() -> None:
    # Ronda 4 (S06): sin ruta o sin commit no hay enlace (ni excepción).
    commit = "c" * 40
    assert rule_url(None, commit) is None and rule_url("", commit) is None
    assert rule_url("rules/x.yml", None) is None
    assert (
        rule_url("rules/x.yml", commit)
        == f"https://github.com/SigmaHQ/sigma/blob/{commit}/rules/x.yml"
    )


@pytest.mark.parametrize(
    ("source", "ok"),
    [
        ("rules/x.yml", True),
        ("rules/rules-x.yml", True),  # un fichero llamado rules-* bajo rules/ es legítimo
        ("rules-threat-hunting/windows/x.yml", True),
        ("rules/rules-emerging-threats/x.yml", False),  # un nivel por encima de la raíz
        ("rulesx/a.yml", False),  # no es `rules` ni `rules-*`
        ("windows/a.yml", False),
    ],
)
def test_check_rules_root_por_ruta(source: str, ok: bool) -> None:
    # Ronda 4 (S07, S09): qué rutas acepta `check_rules_root` con rules_commit declarado.
    meta = {"rules_commit": "c" * 40}
    if ok:
        check_rules_root([source], "pysigma-ast", meta)
    else:
        with pytest.raises(ValueError, match="raíz de la release"):
            check_rules_root([source], "pysigma-ast", meta)
    check_rules_root([source], "toy", meta)  # el de juguete nunca comprueba


def test_cabecera_provisional_avisa_de_tecnicas_por_nombre(
    run_result: RunResult, metrics: Metrics
) -> None:
    # Ronda 4 (S14): sin sidecar, si hay técnicas (por nombre de fichero) la cabecera lo dice.
    report = _report(run_result, metrics)
    report["engine"] = "pysigma-ast"
    total = report["summary"]["techniques_total"]
    assert total > 0
    assert f"(las {total} técnicas del resumen vienen de los pocos nombres" in to_markdown(report)
    report["summary"]["techniques_total"] = 0
    assert "técnicas del resumen" not in to_markdown(report)


def test_markdown_motivos_de_exclusion_ordenados(run_result: RunResult, metrics: Metrics) -> None:
    # Ronda 4 (S17): `by_reason` va ordenado por motivo también en el Markdown (el JSON ordena
    # las claves de todos modos).
    excluded = [
        ExcludedRule("a/a.yml", "a/a.yml", "sin_id"),
        ExcludedRule("b/b.yml", "b/b.yml", "keywords"),
    ]
    report = build_report(
        run_result,
        metrics,
        engine="pysigma-ast",
        reader="json",
        rules_digest="a" * 64,
        samples_digest="b" * 64,
        sidecar=None,
        excluded=excluded,
    )
    assert list(report["inputs"]["rules_excluded"]["by_reason"]) == ["keywords", "sin_id"]
    assert "- Reglas excluidas: 2 (keywords 1, sin_id 1);" in to_markdown(report)


def test_source_cell_escapa_corchetes() -> None:
    # Ronda 4 (S27): `[` y `]` de la ruta no rompen el enlace Markdown.
    assert _source_cell("rules/a [b].yml", "u") == "[rules/a \\[b\\].yml](u)"
    assert _source_cell("rules/a [b].yml", None) == "rules/a \\[b\\].yml"
    assert _source_cell(None, "u") == "-"


def test_informe_de_ejemplo_identico_byte_a_byte(fixtures_dir: Path, tmp_path: Path) -> None:
    # docs/informe-ejemplo.* se regenera con el motor de juguete y no cambia (salvo la versión de
    # python si la del entorno es otra).
    docs = Path(__file__).resolve().parent.parent / "docs"
    out = tmp_path / "out"
    assert _cli_run(fixtures_dir, out) == 0
    expected_json = (docs / "informe-ejemplo.json").read_bytes()
    recorded = json.loads(expected_json)["inputs"]["versions"]["python"]
    current = json.loads((out / "report.json").read_bytes())["inputs"]["versions"]["python"]
    for name in ("report.json", "report.md"):
        got = (out / name).read_text(encoding="utf-8")
        got = got.replace(f'"python": "{current}"', f'"python": "{recorded}"')
        got = got.replace(f"python {current}", f"python {recorded}")
        target = docs / name.replace("report", "informe-ejemplo")
        assert got.encode("utf-8") == target.read_bytes()


def test_digest_files_orders_by_posix_string(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_bytes(b"1")
    (tmp_path / "B.json").write_bytes(b"2")
    expected = hashlib.sha256(b"B.json\0" + b"2\0" + b"a.json\0" + b"1\0").hexdigest()
    assert digest_files(tmp_path, (".json",)) == expected
