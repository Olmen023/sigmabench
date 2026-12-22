"""Pruebas de la ronda 7 de mutación: `compare`, `navigator` y `--benign`.

Cada prueba mata uno o más mutantes que sobrevivían (`docs/mutaciones.md`, ronda 7).
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path

import pytest
from informes import OTHER_RULES, Json, report

from sigmabench.cli import EXIT_LOST, main
from sigmabench.compare import compare_reports
from sigmabench.compare_input import ReportData, _short, load_report
from sigmabench.compare_report import comparison_markdown
from sigmabench.navigator import navigator_layer
from sigmabench.report import to_markdown

Compare = Callable[[Json, Json], Json]


@pytest.fixture
def cmp(tmp_path: Path) -> Compare:
    def _cmp(before: Json, after: Json) -> Json:
        loaded = []
        for name, data in (("a.json", before), ("b.json", after)):
            (tmp_path / name).write_text(json.dumps(data), encoding="utf-8")
            loaded.append(load_report(tmp_path / name))
        return compare_reports(*loaded)

    return _cmp


def test_un_solo_tipo_de_cambio_basta_para_no_decir_sin_cambios(cmp: Compare) -> None:
    """Etiquetas, muestras y reglas cuentan por separado."""
    base = report({"r1": ["execution"]}, {"a.evtx": ([], [])})
    # Solo reglas: una nueva sin disparos y sin etiquetas.
    only_rules = report({"r1": ["execution"], "r2": []}, {"a.evtx": ([], [])}, **OTHER_RULES)
    assert cmp(base, only_rules)["conclusion"]["code"] == "misma_deteccion"
    # Solo un motivo de exclusión, con la misma huella de reglas: no se explica con las entradas.
    one = report({}, {}, {"e": "keywords"})
    two = report({}, {}, {"e": "placeholder"})
    assert [w["code"] for w in cmp(one, two)["warnings"]] == ["sin_explicar"]


def test_solo_cambian_las_oportunidades(cmp: Compare) -> None:
    """Reetiquetar una muestra mueve el denominador de una regla que no dispara en ella."""
    rules: Json = {"r1": ["execution"]}
    out = cmp(
        report(rules, {"a.evtx": (["execution"], [])}),
        report(rules, {"a.evtx": (["discovery"], [])}),
    )
    assert out["rules"]["changed"] == []
    assert out["rules"]["off_target_opportunities_changed"]["rules"] == 1
    assert out["conclusion"]["code"] == "no_concluyente"


def test_basta_un_informe_provisional(cmp: Compare) -> None:
    provisional = report({}, {})
    frozen = report(
        {}, {}, labels_file_used=True, labels_status="frozen", labels_digest_sha256="3" * 64
    )
    for pair in ((provisional, frozen), (frozen, provisional)):
        out = cmp(*pair)
        assert out["provisional"]
        assert "PROVISIONAL / NO OFICIAL" in comparison_markdown(out).splitlines()[0]
    out = cmp(frozen, frozen)
    assert not out["provisional"] and "PROVISIONAL / NO" not in comparison_markdown(out)


def test_valores_de_los_avisos(cmp: Compare) -> None:
    before = report(
        {}, {"a.evtx": ([], []), "b.evtx": ([], []), "c.evtx": ([], [])}, versions={"z": "1"}
    )
    after = report({}, {"b.evtx": ([], []), "c.evtx": ([], [])}, versions={"b": "1", "a": "1"})
    after["samples"][0]["events"] = 9
    values = {w["code"]: (w["before"], w["after"]) for w in cmp(before, after)["warnings"]}
    assert values["muestras"] == ({"samples": 3, "only_here": 1}, {"samples": 2, "only_here": 0})
    assert values["lectura"] == ({"samples": 1, "events": 5}, {"samples": 1, "events": 9})
    assert list(values["versiones"][0]) == ["a", "b", "z"]  # orden estable en el Markdown


def test_totales_y_muestras_anadidas(cmp: Compare) -> None:
    rules: Json = {"r1": ["execution"]}
    before = report(rules, {"a.evtx": (["execution"], None)})
    after = report(rules, {"a.evtx": (["execution"], None), "b.evtx": (["execution"], ["r1"])})
    out = cmp(before, after)
    assert out["totals"]["before"]["samples_errored"] == 1
    assert out["totals"]["after"]["samples_errored"] == 1
    assert out["samples"]["added"] == [
        {"path": "b.evtx", "labels": ["execution"], "detected": True, "fired_rules": 1}
    ]


def test_regla_ausente_no_es_excluida(cmp: Compare) -> None:
    before = report({"r1": ["execution"]}, {"a.evtx": (["execution"], ["r1"])})
    after = report({}, {"a.evtx": (["execution"], [])}, {"otra": "keywords"}, **OTHER_RULES)
    (row,) = cmp(before, after)["labels"]
    assert row["lost"][0]["rules"] == [{"rule_id": "r1", "other_report": "ausente"}]


def test_listas_ordenadas(cmp: Compare) -> None:
    ids = [f"r{n}" for n in range(9)]
    paths = [f"m{n}.evtx" for n in range(9)]
    rules: Json = {i: ["execution"] for i in ids}
    silent: Json = {p: (["execution"], []) for p in paths}
    noisy: Json = {p: (["execution"], ids[::-1]) for p in paths}
    none = report(rules, silent)
    every = report(rules, noisy, **OTHER_RULES)
    (row,) = cmp(none, every)["labels"]
    assert [e["path"] for e in row["gained"]] == paths
    assert [r["rule_id"] for r in row["gained"][0]["rules"]] == ids
    for pair, name in (((none, every), "gained"), ((every, none), "lost")):
        assert all(f[name] == ids for f in cmp(*pair)["samples"]["firings"])


def test_etiqueta_que_solo_cambia_de_reglas_disponibles(cmp: Compare) -> None:
    samples: Json = {"a.evtx": (["execution"], [])}
    out = cmp(report({}, samples), report({"r1": ["execution"]}, samples, **OTHER_RULES))
    (row,) = out["labels"]
    assert row["rules_available"] == {"before": 0, "after": 1}
    assert row["gained"] == row["lost"] == []


def test_reglas_sin_ruta_no_se_emparejan_entre_si(cmp: Compare) -> None:
    """Un informe 2.0 no trae `source` en las evaluadas: dos `null` no son la misma ruta."""
    before = report({"r1": []}, {})
    before["rules"][0]["source"] = None
    after = report({}, {}, {"e": "sin_id"}, **OTHER_RULES)
    after["inputs"]["rules_excluded"]["rules"][0]["source"] = None
    out = cmp(before, after)["rules"]
    assert [r["rule_id"] for r in out["removed"]] == ["r1"]
    assert [r["rule_id"] for r in out["added"]] == ["e"]


def test_excluida_que_cambia_de_id_en_la_misma_ruta_es_otra(cmp: Compare) -> None:
    before, after = report({}, {}, {"viejo": "keywords"}), report({}, {}, {"nuevo": "keywords"})
    after["inputs"]["rules_excluded"]["rules"][0]["source"] = "rules/viejo.yml"
    out = cmp(before, after)["rules"]
    assert [r["rule_id"] for r in out["removed"]] == ["viejo"]
    assert [r["rule_id"] for r in out["added"]] == ["nuevo"]
    # También cuando la que tenía id se evaluaba y la nueva no trae el suyo: es la misma.
    before = report({"r1": []}, {})
    row = {"rule_id": "rules/r1.yml", "source": "rules/r1.yml", "reason": "sin_id"}
    after = report({}, {}, **OTHER_RULES)
    after["inputs"]["rules_excluded"] = {"rules": [row]}
    assert len(cmp(before, after)["rules"]["became_excluded"]) == 1


def test_capa_textos_y_orden(tmp_path: Path) -> None:
    def layer(data: Json) -> Json:
        path = tmp_path / "i.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return navigator_layer(load_report(path))

    data = report(
        {"r1": ["T1059"]},
        {"a.evtx": (["T1105", "T1059", "execution", "discovery"], ["r1"])},
        declared_meta={"rules_release": "r2026-07-01"},
    )
    data["labels"].reverse()
    out = layer(data)
    assert [t["techniqueID"] for t in out["techniques"]] == ["T1059", "T1105"]
    assert "discovery 0 de 1; execution 0 de 1." in out["description"]
    assert "T1059 1 de 1" not in out["description"]
    assert "Motor de juguete" not in out["description"]
    assert out["gradient"] == {"colors": ["#ff6666", "#8ec843"], "minValue": 0, "maxValue": 1}
    assert out["layout"]["showID"] is True
    meta = {m["name"]: m["value"] for m in out["metadata"]}
    assert meta["etiquetas"] == "la ruta de las muestras"
    assert meta["release de reglas (declarada)"] == "r2026-07-01"
    side: Json = {
        "labels_file_used": True,
        "labels_status": "draft",
        "labels_digest_sha256": "3" * 64,
    }
    out = layer(report({}, {"a.evtx": (["T1105"], [])}, engine="toy", **side))
    assert "Motor de juguete" in out["description"]
    meta = {m["name"]: m["value"] for m in out["metadata"]}
    assert meta["etiquetas"] == "fichero de etiquetas «draft»"
    assert "release de reglas (declarada)" not in meta


def _rich_rules() -> tuple[Json, Json]:
    """Solo cambian las reglas, de todas las formas que lista el informe."""
    meta = {"declared_meta": {"rules_release": "r1|x", "dataset_commit": "c" * 40}}
    before = report(
        {
            "igual": ["T1059", "execution"],
            "muda": ["T1059", "execution"],
            "otra-etiqueta": ["discovery"],
            "retirada": ["T1003"],
            "se-excluye": ["execution"],
            "x|y": ["T1003"],
        },
        {
            "a_[1].evtx": (["T1059", "execution"], ["igual", "muda", "x|y"]),
            "b.evtx": (["T1003"], ["x|y", "retirada"]),
            "c.evtx": (["execution"], []),
            "d.evtx": ([], ["muda"]),
            "e.evtx": (["T1003"], None),
        },
        {"motivo": "keywords", "se-evalua": "placeholder", "fuera": "keywords"},
        **meta,
    )
    after = report(
        {
            "igual": ["T1059", "execution"],
            "muda": ["T1059", "execution"],
            "nueva": ["execution"],
            "otra-etiqueta": ["discovery", "persistence"],
            "se-evalua": ["T1059"],
            "x|y": ["T1003"],
        },
        {
            "a_[1].evtx": (["T1059", "execution"], ["igual", "se-evalua"]),
            "b.evtx": (["T1003"], []),
            "c.evtx": (["execution"], ["nueva"]),
            "d.evtx": ([], ["muda", "x|y"]),
            "e.evtx": (["T1003"], None),
        },
        {"motivo": "placeholder", "se-excluye": "sin_id", "n1": "keywords", "n2": "a|b"},
        **OTHER_RULES,
        **meta,
    )
    return before, after


def _rich_inputs() -> tuple[Json, Json]:
    """Cambia todo lo que hace que dos informes no sean comparables."""
    before = report(
        {"r1": ["execution"]},
        {
            "a.evtx": (["execution"], ["r1"]),
            "b.evtx": (["execution"], ["r1"]),
            "vieja.evtx": ([], ["r1"]),
        },
        engine="toy",
        labels_dataset_commit="c" * 40,
    )
    after = report(
        {"r1": ["execution"]},
        {
            "a.evtx": (["discovery"], ["r1"]),
            "b.evtx": (["execution"], None),
            "nueva.evtx": (["execution"], ["r1"]),
        },
        schema_version="2.3",
        reader="otro`lector",
        tactic_equivalences={},
        versions={"python": "3.14.0"},
        samples_digest_sha256="5" * 64,
        labels_file_used=True,
        labels_status="frozen",
        labels_digest_sha256="3" * 64,
        labels_dataset_commit="d" * 40,
    )
    after["tool"]["version"] = "0.2.0"
    return before, after


@pytest.mark.parametrize(
    ("name", "pair"),
    [
        ("reglas", _rich_rules()),
        ("entradas", _rich_inputs()),
        ("entradas-al-reves", _rich_inputs()[::-1]),
        ("iguales", (_rich_rules()[0], _rich_rules()[0])),
    ],
)
def test_markdown_completo(cmp: Compare, name: str, pair: tuple[Json, Json]) -> None:
    """Texto exacto. Si cambia a propósito: `SIGMABENCH_ACTUALIZAR=1` y revisar el diff."""
    text = comparison_markdown(cmp(*pair))
    path = Path(__file__).parent / "fixtures" / "compare" / f"{name}.md"
    if os.environ.get("SIGMABENCH_ACTUALIZAR"):
        path.write_text(text, encoding="utf-8", newline="\n")
    assert text == path.read_text(encoding="utf-8")


def _load(tmp_path: Path, data: Json) -> ReportData:
    path = tmp_path / "i.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_report(path)


def test_bordes_de_la_lectura(tmp_path: Path) -> None:
    """Los topes se incluyen, los errores se recortan y el resultado sale ordenado."""
    data = report({}, {"b.evtx": (["T1105", "T1059"], []), "a.evtx": ([], [])})
    data["samples"].reverse()
    data["samples"][0]["techniques"] = ["T1105", "T1059"]
    data["samples"][0]["events"] = 2**53
    data["inputs"]["versions"] = {"z": "1", "a": "2"}
    data["inputs"]["tactic_equivalences"] = {"z": [], "a": []}
    del data["samples"][1]["records_skipped"]
    out = _load(tmp_path, data)
    assert list(out.samples) == ["a.evtx", "b.evtx"]
    assert out.samples["b.evtx"].techniques == ("T1059", "T1105")
    assert out.samples["b.evtx"].events == 2**53
    assert out.samples["a.evtx"].records_skipped == 0
    assert list(out.versions) == ["a", "z"]
    assert list(out.tactic_equivalences or {}) == ["a", "z"]
    data["samples"][0]["events"] = 2**53 + 1
    with pytest.raises(ValueError, match="entero no negativo"):
        _load(tmp_path, data)
    assert _short("x" * 78) == repr("x" * 78)
    assert _short("x" * 79) == "'" + "x" * 76 + "..."


@pytest.mark.parametrize("missing", ["techniques", "tactics"])
def test_regla_con_media_etiqueta_no_es_valida(tmp_path: Path, missing: str) -> None:
    data = report({"r1": []}, {})
    del data["rules"][0][missing]
    with pytest.raises(ValueError, match=f"falta la clave '{missing}'"):
        _load(tmp_path, data)


@pytest.mark.parametrize(
    ("author", "omitted", "expected"),
    [("Ana", False, False), ("Ana", True, True), ("Ana <a@ejemplo.org>", False, True)],
)
def test_correo_omitido_antes_o_ahora(
    tmp_path: Path, author: str, omitted: bool, expected: bool
) -> None:
    data = report({"r1": []}, {})
    data["rules"][0] |= {"author": author, "author_email_omitted": omitted}
    assert _load(tmp_path, data).rules["r1"].author_email_omitted is expected
    del data["rules"][0]["author_email_omitted"]
    assert _load(tmp_path, data).rules["r1"].author_email_omitted is (author != "Ana")


@pytest.mark.parametrize("key", ["samples", "samples_errored"])
def test_etiqueta_con_un_recuento_que_no_cuadra(tmp_path: Path, key: str) -> None:
    data = report({}, {"a.evtx": (["execution"], [])})
    data["labels"][0][key] += 1
    with pytest.raises(ValueError, match="la etiqueta execution no cuadra"):
        _load(tmp_path, data)


def test_regla_con_disparos_que_no_cuadran(tmp_path: Path) -> None:
    data = report({"r1": []}, {"a.evtx": ([], ["r1"])})
    data["rules"][0] |= {"unscored": 2, "fired_samples": 2}
    with pytest.raises(ValueError, match="la regla 'r1' no cuadra"):
        _load(tmp_path, data)


def test_causas_ordenadas_y_solo_de_las_perdidas(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`c` cambia de etiqueta y sigue detectada: no es una pérdida ni cuenta como causa."""
    rules: Json = {"r1": ["execution", "discovery"], "r2": ["execution"]}
    before = report(
        rules, {p: (["execution"], ["r1", "r2"]) for p in ("a.evtx", "b.evtx", "c.evtx")}
    )
    after = report(
        rules,
        {
            "a.evtx": (["persistence"], ["r1"]),
            "b.evtx": (["execution"], []),
            "c.evtx": (["discovery"], ["r1"]),
        },
    )
    paths = []
    for name, data in (("a.json", before), ("b.json", after)):
        (tmp_path / name).write_text(json.dumps(data), encoding="utf-8")
        paths.append(str(tmp_path / name))
    assert main(["compare", *paths, "--fail-on-lost"]) == EXIT_LOST
    assert "fallo: 2 muestras" in (err := capsys.readouterr().err)
    assert "(causa: disparo: 1, etiqueta: 1)" in err


def test_markdown_de_benignos_sin_autor_y_con_errores(tmp_path: Path) -> None:
    fixtures = Path(__file__).parent / "fixtures"
    logs = tmp_path / "b"
    logs.mkdir()
    (logs / "bien.json").write_text(
        json.dumps([{"EventID": 1, "Image": r"C:\Windows\System32\whoami.exe"}]), encoding="utf-8"
    )
    (logs / "roto.json").write_text("{", encoding="utf-8")
    argv = ["run", "--rules", str(fixtures / "rules"), "--samples", str(fixtures / "samples")]
    assert main([*argv, "--benign", str(logs), "--out", str(tmp_path / "s")]) == 0
    data = json.loads((tmp_path / "s" / "report.json").read_text(encoding="utf-8"))
    (hit,) = data["benign"]["rules"]
    errors = [x for x in to_markdown(data).split("Ficheros con error:")[1].splitlines() if x]
    assert errors[0].startswith("- `roto.json`: ") and "bien.json" not in errors[1]
    data["engine"] = "pysigma-ast"
    for author, cell in ((None, "-"), ("Ana", "Ana")):
        for rule in data["rules"]:
            rule["author"] = author
        section = to_markdown(data).split("Ficheros con error:")[0]
        rows = [x for x in section.splitlines() if x.startswith(f"| `{hit['rule_id']}` |")]
        assert rows[-1].split(" | ")[2] == cell


def test_regla_sin_puntuar_que_cambia_de_muestra(cmp: Compare) -> None:
    """Mismas cifras y ningún acierto: solo lo dicen las muestras en las que dispara."""
    before = report({"r1": []}, {"a.evtx": ([], ["r1"]), "b.evtx": ([], [])})
    after = report({"r1": []}, {"a.evtx": ([], []), "b.evtx": ([], ["r1"])}, **OTHER_RULES)
    (row,) = cmp(before, after)["rules"]["changed"]
    assert (row["samples_gained"], row["samples_lost"]) == (["b.evtx"], ["a.evtx"])


def test_regla_que_solo_cambia_de_cifras(cmp: Compare) -> None:
    """La muestra pierde la etiqueta: el mismo disparo pasa de fuera de etiqueta a sin puntuar."""
    rules: Json = {"r1": ["execution"]}
    out = cmp(
        report(rules, {"a.evtx": (["discovery"], ["r1"])}), report(rules, {"a.evtx": ([], ["r1"])})
    )
    (row,) = out["rules"]["changed"]
    assert row["counts"]["before"]["off_target"] == row["counts"]["after"]["unscored"] == 1
    assert row["samples_gained"] == row["samples_lost"] == []


def test_regla_nueva_sin_disparos_lleva_autor_y_enlace(cmp: Compare) -> None:
    text = comparison_markdown(cmp(report({}, {}), report({"r1": []}, {}, **OTHER_RULES)))
    assert "| `r1` | Título r1 | Autor r1 |" in text


def test_un_fichero_enlazado_no_es_un_subdirectorio(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fixtures = Path(__file__).parent / "fixtures"
    logs = tmp_path / "b"
    logs.mkdir()
    (tmp_path / "x.json").write_text("[]", encoding="utf-8")
    try:
        (logs / "x.json").symlink_to(tmp_path / "x.json")
    except OSError:
        pytest.skip("el sistema no deja crear enlaces")
    argv = ["run", "--rules", str(fixtures / "rules"), "--samples", str(fixtures / "samples")]
    assert main([*argv, "--benign", str(logs), "--out", str(tmp_path / "s")]) == 0
    assert "son enlaces" not in capsys.readouterr().err


def test_capa_rechaza_una_tecnica_con_cifras_unicode(tmp_path: Path) -> None:
    data = _load(tmp_path, report({}, {"a.evtx": (["T１０５９"], [])}))
    with pytest.raises(ValueError, match="no es un ID de ATT&CK"):
        navigator_layer(data)
