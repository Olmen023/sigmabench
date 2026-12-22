"""`sigmabench compare` (decisión 55): cálculo, avisos, salida y entradas hostiles."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sigmabench import compare_input
from sigmabench.cli import EXIT_LOST, main
from sigmabench.compare import CONCLUSIONS, WARNINGS, compare_reports
from sigmabench.compare_input import load_report
from sigmabench.compare_report import comparison_markdown
from sigmabench.report import to_json

Json = dict[str, Any]
DOCS = Path(__file__).parent.parent / "docs"
OLD = DOCS / "resultados" / "2026-12-19-tacticas-provisional.json"
NEW = DOCS / "resultados" / "2026-12-22-tacticas-provisional.json"
COMMIT = "a" * 40


# --- Informes de prueba -----------------------------------------------------------------------


def _match(rule: str, label: str) -> bool:
    return rule == label or rule.startswith(label + ".") or label.startswith(rule + ".")


def _verdict(rule: Json, sample: Json) -> bool | None:
    for kind in ("techniques", "tactics"):
        if sample[kind]:
            if not rule[kind]:
                return None
            return any(_match(r, s) for r in rule[kind] for s in sample[kind])
    return None


def report(rules: Json, samples: Json, excluded: Json | None = None, **over: Any) -> Json:
    """Informe 2.2 coherente a partir de lo mínimo.

    `rules`: {id: [etiquetas]}; `samples`: {ruta: ([etiquetas], [ids que disparan])}, o
    ([etiquetas], None) si dio error; `excluded`: {id: motivo}. `over` cambia claves de la raíz o
    de `inputs`.
    """

    def split(labels: list[str]) -> Json:
        return {
            "techniques": sorted(x for x in labels if x[0] == "T"),
            "tactics": sorted(x for x in labels if x[0] != "T"),
        }

    rows = [
        {
            "path": path,
            **split(labels),
            "events": 0 if fired is None else 5,
            "records_skipped": 0,
            "fired_rules": dict.fromkeys(fired or [], 1),
            "error": "ValueError: roto" if fired is None else None,
        }
        for path, (labels, fired) in sorted(samples.items())
    ]
    rule_rows = []
    for rule_id, labels in sorted(rules.items()):
        r: Json = {
            "rule_id": rule_id,
            "title": f"Título {rule_id}",
            "source": f"rules/{rule_id}.yml",
            "author": f"Autor {rule_id}",
            "author_email_omitted": False,
            "url": f"https://github.com/SigmaHQ/sigma/blob/{COMMIT}/rules/{rule_id}.yml",
            **split(labels),
        }
        ok = [s for s in rows if s["error"] is None]
        got = [_verdict(r, s) for s in ok if rule_id in s["fired_rules"]]
        r |= {
            "hits": got.count(True),
            "off_target": got.count(False),
            "unscored": got.count(None),
            "fired_samples": len(got),
            "off_target_opportunities": sum(_verdict(r, s) is False for s in ok),
        }
        rule_rows.append(r)
    labels_rows = []
    for kind, field in (("technique", "techniques"), ("tactic", "tactics")):
        for label in sorted({x for s in rows for x in s[field]}):
            group = [s for s in rows if label in s[field]]
            declaring = [r for r in rule_rows if any(_match(x, label) for x in r[field])]
            hits = [
                {
                    r["rule_id"]
                    for r in declaring
                    if r["rule_id"] in s["fired_rules"] and _verdict(r, s)
                }
                for s in group
            ]
            labels_rows.append(
                {
                    "label": label,
                    "kind": kind,
                    "samples": len(group),
                    "samples_errored": sum(s["error"] is not None for s in group),
                    "samples_detected": sum(bool(h) for h in hits),
                    "detected": any(hits),
                    "rules_available": len(declaring),
                    "detecting_rules": sorted(set[str]().union(*hits)),
                }
            )
    out: Json = {
        "schema_version": "2.2",
        "tool": {"name": "sigmabench", "version": "0.1.0"},
        "engine": "pysigma-ast",
        "reader": "evtx",
        "inputs": {
            "rules_count": len(rule_rows),
            "rules_digest_sha256": "0" * 64,
            "rules_excluded": {
                "rules": [
                    {"rule_id": i, "source": f"rules/{i}.yml", "reason": reason, "author": None}
                    for i, reason in sorted((excluded or {}).items())
                ]
            },
            "samples_count": len(rows),
            "samples_digest_sha256": "1" * 64,
            "labels_file_used": False,
            "labels_status": None,
            "labels_digest_sha256": None,
            "labels_dataset_commit": None,
            "tactic_equivalences": {"defense-evasion": ["stealth"]},
            "versions": {"evtx": "0.15.0", "python": "3.13.5"},
            "declared_meta": None,
        },
        "labels": labels_rows,
        "rules": rule_rows,
        "samples": rows,
    }
    for key, value in over.items():
        (out if key in out else out["inputs"])[key] = value
    return out


@pytest.fixture
def write(tmp_path: Path) -> Callable[..., Path]:
    def _write(data: object, name: str = "informe.json") -> Path:
        path = tmp_path / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    return _write


@pytest.fixture
def comparer(tmp_path: Path) -> Callable[[Json, Json], Json]:
    def _compare(before: Json, after: Json) -> Json:
        paths = tmp_path / "a.json", tmp_path / "b.json"
        for path, data in zip(paths, (before, after), strict=True):
            path.write_text(json.dumps(data), encoding="utf-8")
        return compare_reports(load_report(paths[0]), load_report(paths[1]))

    return _compare


Comparer = Callable[[Json, Json], Json]
Write = Callable[..., Path]


def invert(value: Any) -> Any:
    """Intercambia antes/después, ganado/perdido y los signos: lo que hace invertir el orden."""
    swap = {
        "before": "after",
        "gained": "lost",
        "added": "removed",
        "became_evaluated": "became_excluded",
        "samples_gained": "samples_lost",
        "detection_gained": "detection_lost",
    }
    swap |= {v: k for k, v in swap.items()}
    if isinstance(value, list):
        return [invert(v) for v in value]
    if not isinstance(value, dict):
        return value
    out = {swap.get(k, k): invert(v) for k, v in value.items()}
    if "min_delta" in out:
        out["min_delta"], out["max_delta"] = -out["max_delta"], -out["min_delta"]
    return out


# --- Informes reales --------------------------------------------------------------------------


@pytest.fixture(scope="module")
def real() -> Json:
    return compare_reports(load_report(OLD), load_report(NEW))


def test_informes_reales_coinciden_con_el_documento_de_cambios(real: Json) -> None:
    """Cada cifra de `docs/resultados/2026-12-22-cambios.md`, escrito a mano antes de la orden."""
    b, a = real["totals"]["before"], real["totals"]["after"]
    assert (b["samples"], a["samples"]) == (278, 278)
    assert (b["fired_pairs"], a["fired_pairs"]) == (569, 575)
    assert (b["rules_fired"], a["rules_fired"]) == (316, 318)
    assert (b["techniques_detected"], b["techniques_total"], a["techniques_total"]) == (1, 3, 0)
    assert [t[k] for t in (b, a) for k in ("tactics_detected", "tactics_total")] == [8] * 4

    tactics = {r["label"]: r for r in real["labels"] if r["kind"] == "tactic"}
    assert set(tactics) == {"lateral-movement", "privilege-escalation"}  # «las demás no cambian»
    assert tactics["lateral-movement"]["samples"] == {"before": 47, "after": 47}
    assert tactics["lateral-movement"]["samples_detected"] == {"before": 11, "after": 14}
    assert tactics["privilege-escalation"]["samples"] == {"before": 66, "after": 66}
    assert tactics["privilege-escalation"]["samples_detected"] == {"before": 44, "after": 45}

    ca, de, pe = (
        "Credential Access/4794_DSRM_password_change_t1098.evtx",
        "Defense Evasion/Win_4985_T1186_Process_Doppelganging.evtx",
        "Privilege Escalation/4765_sidhistory_add_t1178.evtx",
    )
    relabelled = {
        r["path"]: (r["labels"]["before"], r["labels"]["after"], *r["detected"].values())
        for r in real["samples"]["relabelled"]
    }
    assert relabelled == {
        ca: (["T1098", "credential-access"], ["credential-access"], True, False),
        de: (["T1186", "defense-evasion"], ["defense-evasion"], False, False),
        pe: (["T1178", "privilege-escalation"], ["privilege-escalation"], False, True),
    }

    lm = "Lateral Movement/"
    firings = {r["path"]: [i[:8] for i in r["gained"]] for r in real["samples"]["firings"]}
    assert firings == {
        lm + "LM_REMCOM_5145_TargetHost.evtx": ["586a8d6b"],
        lm + "LM_Remote_Service01_5145_svcctl.evtx": ["586a8d6b"],
        lm + "LM_ScheduledTask_ATSVC_target_host.evtx": ["f6de6525"],
        lm + "LM_renamed_psexecsvc_5145.evtx": ["586a8d6b"],
        lm + "ImpersonateUser-via local Pass The Hash Sysmon and Security.evtx": ["8eef149c"],
        "Privilege Escalation/privexchange_dirkjan.evtx": ["8eef149c"],
    }
    assert not any(r["lost"] for r in real["samples"]["firings"])  # «ninguna pierde un disparo»
    assert len({*relabelled, *firings}) == 9

    assert real["samples"]["detection_lost"] == [ca]
    assert real["samples"]["detection_gained"] == [
        lm + "LM_REMCOM_5145_TargetHost.evtx",
        lm + "LM_Remote_Service01_5145_svcctl.evtx",
        lm + "LM_ScheduledTask_ATSVC_target_host.evtx",
        pe,
    ]
    rules = real["rules"]
    assert rules["off_target_opportunities_changed"] == {
        "rules": 1785,
        "min_delta": -3,
        "max_delta": 3,
    }
    changed = {r["rule_id"][:8]: r["counts"] for r in rules["changed"]}
    assert set(changed) == {"2632954e", "53ad8e36", "586a8d6b", "8eef149c", "f6de6525"}
    assert changed["8eef149c"]["after"]["off_target"] == 4
    assert changed["53ad8e36"]["before"]["hits"] == changed["53ad8e36"]["after"]["off_target"] == 1
    for name in ("added", "removed", "became_evaluated", "became_excluded"):
        assert rules[name] == []


def test_informes_reales_no_son_comparables_y_siguen_siendo_provisionales(real: Json) -> None:
    assert [w["code"] for w in real["warnings"]] == ["esquema", "etiquetas"]
    assert real["conclusion"]["code"] == "no_concluyente"
    assert not real["comparable"] and real["provisional"]
    md = comparison_markdown(real)
    assert md.startswith("# Comparación de informes sigmabench — PROVISIONAL / NO OFICIAL\n")
    assert md.index("NO COMPARABLES") < md.index("**Conclusión:**") < md.index("## Totales")
    assert "off_target no es una tasa de falsos positivos" in md


@pytest.mark.parametrize("path", [OLD, NEW, DOCS / "informe-ejemplo.json"])
def test_un_informe_consigo_mismo_no_da_cambios(path: Path) -> None:
    r = load_report(path)
    c = compare_reports(r, r)
    assert c["conclusion"]["code"] == "sin_cambios"
    assert c["comparable"] and not c["warnings"] and not c["labels"] and not c["rules_cited"]
    assert not any(c["samples"].values())
    assert comparison_markdown(c).count("Ninguna.") == 2
    chances = c["rules"].pop("off_target_opportunities_changed")
    assert chances == {"rules": 0, "min_delta": 0, "max_delta": 0}
    assert not any(c["rules"].values())


def test_invertir_los_informes_reales_invierte_los_cambios(real: Json) -> None:
    back = compare_reports(load_report(NEW), load_report(OLD))
    assert invert(back) == real


# --- Casos construidos ------------------------------------------------------------------------

BASE_RULES: Json = {"r1": ["T1059", "execution"], "r2": ["execution"], "r3": ["discovery"]}
BASE_SAMPLES: Json = {
    "a.evtx": (["execution"], ["r1"]),
    "b.evtx": (["execution"], []),
    "c.evtx": (["discovery"], ["r1", "r3"]),
}


def test_ganancias_y_perdidas_por_etiqueta_y_por_regla(comparer: Comparer) -> None:
    after = BASE_SAMPLES | {
        "b.evtx": (["execution"], ["r2"]),
        "c.evtx": (["discovery"], ["r1", "r2"]),
    }
    c = comparer(
        report(BASE_RULES, BASE_SAMPLES), report(BASE_RULES, after, rules_digest_sha256="2" * 64)
    )
    assert c["comparable"] and c["conclusion"]["code"] == "mixta" and c["inputs"]["rules_changed"]
    assert [(r["label"], [e["path"] for e in r["gained"]]) for r in c["labels"]] == [
        ("discovery", []),
        ("execution", ["b.evtx"]),
    ]
    assert c["labels"][0]["lost"] == [
        {
            "path": "c.evtx",
            "cause": "disparo",
            "rules": [{"rule_id": "r3", "other_report": "no_dispara"}],
        }
    ]
    changed = {r["rule_id"]: r for r in c["rules"]["changed"]}
    assert set(changed) == {"r2", "r3"}
    assert changed["r2"]["counts"] == {
        "before": {"hits": 0, "off_target": 0, "unscored": 0, "fired_samples": 0},
        "after": {"hits": 1, "off_target": 1, "unscored": 0, "fired_samples": 2},
    }
    assert changed["r2"]["samples_gained"] == ["b.evtx", "c.evtx"]


def test_regla_que_cambia_de_muestra_con_las_mismas_cifras(comparer: Comparer) -> None:
    after = BASE_SAMPLES | {"a.evtx": (["execution"], []), "b.evtx": (["execution"], ["r1"])}
    c = comparer(
        report(BASE_RULES, BASE_SAMPLES), report(BASE_RULES, after, rules_digest_sha256="2" * 64)
    )
    (row,) = c["rules"]["changed"]
    assert row["counts"]["before"] == row["counts"]["after"]
    assert (row["samples_gained"], row["samples_lost"]) == (["b.evtx"], ["a.evtx"])
    assert c["samples"]["detection_lost"] == ["a.evtx"]


def test_reglas_anadidas_retiradas_y_excluidas(comparer: Comparer) -> None:
    before = report(
        {"queda": ["execution"], "retirada": ["execution"], "cae": ["execution"]},
        {
            "a.evtx": (["execution"], ["queda"]),
            "b.evtx": (["execution"], ["retirada"]),
            "c.evtx": (["execution"], ["cae"]),
        },
        {"vuelve": "keywords", "motivo": "keywords", "igual": "sin_id", "x1": "keywords"},
    )
    after = report(
        {"queda": ["execution"], "nueva": ["execution"], "vuelve": ["execution"]},
        {
            "a.evtx": (["execution"], ["queda"]),
            "b.evtx": (["execution"], ["nueva"]),
            "c.evtx": (["execution"], []),
        },
        {"cae": "no_soportado", "motivo": "placeholder", "igual": "sin_id", "x2": "keywords"},
        rules_digest_sha256="2" * 64,
    )
    c = comparer(before, after)
    rules = c["rules"]
    ids = {k: [r["rule_id"] for r in v] for k, v in rules.items() if isinstance(v, list)}
    assert ids == {
        "added": ["nueva", "x2"],
        "removed": ["retirada", "x1"],
        "became_evaluated": ["vuelve"],
        "became_excluded": ["cae"],
        "exclusion_reason_changed": ["motivo"],
        "changed": [],
    }
    assert rules["became_excluded"][0]["excluded_reason"] == {
        "before": None,
        "after": "no_soportado",
    }
    assert rules["became_excluded"][0]["counts"]["after"] is None  # sin evaluar no es «0»
    assert c["samples"]["detection_lost"] == ["c.evtx"]
    assert c["samples"]["detection_gained"] == []  # b.evtx sigue detectada, por otra regla
    (lost,) = c["labels"][0]["lost"]
    assert lost["rules"] == [{"rule_id": "cae", "other_report": "excluida"}]
    md = comparison_markdown(c)
    assert "| `cae` | evaluada | excluida: no_soportado | 1 | 0 |" in md
    assert "| `motivo` | excluida: keywords | excluida: placeholder | — | — |" in md
    assert "Además, excluidas de la evaluación: 1 (keywords 1)." in md
    cited = md.split("## Reglas citadas")[1]
    assert "Autor retirada" in cited and "Autor nueva" in cited and "`x1`" not in cited
    assert "igual" not in to_json(c)


def test_excluida_sin_id_se_empareja_por_ruta(comparer: Comparer) -> None:
    """Sin id propio, el motor usa la ruta como id: al ganar un id, sigue siendo la misma regla."""
    before = report({}, {})
    row = {"rule_id": "rules/r9.yml", "source": "rules/r9.yml", "reason": "sin_id"}
    before["inputs"]["rules_excluded"] = {"rules": [row]}
    after = report({"r9": ["execution"]}, {}, rules_digest_sha256="2" * 64)
    rules = comparer(before, after)["rules"]
    assert [r["rule_id"] for r in rules["became_evaluated"]] == ["r9"]
    assert rules["added"] == rules["removed"] == []


def test_misma_ruta_con_otro_id_es_otra_regla(comparer: Comparer) -> None:
    before, after = report({"viejo": []}, {}), report({}, {}, {"nuevo": "keywords"})
    before["rules"][0]["source"] = "rules/nuevo.yml"
    rules = comparer(before, after)["rules"]
    assert [r["rule_id"] for r in rules["removed"]] == ["viejo"]
    assert [r["rule_id"] for r in rules["added"]] == ["nuevo"]


def test_ids_excluidos_repetidos_se_emparejan_por_ruta(comparer: Comparer) -> None:
    def with_duplicates(*sources: str) -> Json:
        r = report({"d": ["execution"]}, {})
        r["inputs"]["rules_excluded"]["rules"] = [
            {"rule_id": "d", "source": s, "reason": "id_duplicado"} for s in sources
        ]
        return r

    c = comparer(with_duplicates("x.yml", "y.yml"), with_duplicates("y.yml", "z.yml", "w.yml"))
    assert [r["source"] for r in c["rules"]["removed"]] == ["x.yml"]
    assert [r["source"] for r in c["rules"]["added"]] == ["w.yml", "z.yml"]


def test_tactica_de_una_muestra_con_tecnica_exige_la_tecnica(comparer: Comparer) -> None:
    """Una regla de otra técnica no da crédito por la táctica compartida (decisión 10)."""
    rules: Json = {"r1": ["T1059.001", "execution"], "r2": ["T1053", "execution"]}
    samples: Json = {
        "con_tecnica.evtx": (["T1059", "execution"], ["r2"]),
        "solo_tactica.evtx": (["execution"], ["r2"]),
    }
    before = report(rules, samples)
    after = report(
        rules,
        samples | {"con_tecnica.evtx": (["T1059", "execution"], ["r1", "r2"])},
        rules_digest_sha256="2" * 64,
    )
    c = comparer(before, after)
    gained = {r["label"]: r["gained"][0]["rules"][0]["rule_id"] for r in c["labels"]}
    assert gained == {"T1059": "r1", "execution": "r1"}


def test_cambiar_de_etiqueta_y_seguir_detectada_no_es_perderla(comparer: Comparer) -> None:
    rules: Json = {"r1": ["execution", "discovery"]}
    c = comparer(
        report(rules, {"a.evtx": (["execution"], ["r1"])}),
        report(rules, {"a.evtx": (["discovery"], ["r1"])}),
    )
    assert c["samples"]["detection_lost"] == c["samples"]["detection_gained"] == []
    assert [w["code"] for w in c["warnings"]] == ["etiquetas"]


def test_perder_una_de_dos_etiquetas_que_conserva_es_perderla(comparer: Comparer) -> None:
    rules: Json = {"r1": ["execution"], "r2": ["discovery"]}
    labels = ["execution", "discovery"]
    c = comparer(
        report(rules, {"a.evtx": (labels, ["r1", "r2"])}),
        report(rules, {"a.evtx": (labels, ["r1"])}, rules_digest_sha256="2" * 64),
    )
    assert c["samples"]["detection_lost"] == ["a.evtx"]
    assert c["conclusion"]["code"] == "solo_perdidas"


# --- Comparabilidad ---------------------------------------------------------------------------

SIDE: Json = {
    "labels_file_used": True,
    "labels_status": "draft",
    "labels_digest_sha256": "3" * 64,
}
OTHER_COMMIT = {"dataset_commit": "b" * 40}
INCOMPARABLE: list[tuple[str, Json]] = [
    ("esquema", {"schema_version": "2.1"}),
    ("herramienta", {"tool": {"name": "sigmabench", "version": "0.2.0"}}),
    ("motor", {"engine": "toy"}),
    ("lector", {"reader": "json"}),
    ("versiones", {"versions": {"evtx": "0.16.0", "python": "3.13.5"}}),
    ("muestras", {"samples_digest_sha256": "4" * 64}),
    ("etiquetas", SIDE),
    ("equivalencias", {"tactic_equivalences": None}),
]


@pytest.mark.parametrize(("code", "over"), INCOMPARABLE)
def test_entradas_distintas_nunca_concluyen_en_silencio(
    comparer: Comparer, code: str, over: Json
) -> None:
    after = BASE_SAMPLES | {"b.evtx": (["execution"], ["r2"])}
    c = comparer(report(BASE_RULES, BASE_SAMPLES), report(BASE_RULES, after, **over))
    assert [w["code"] for w in c["warnings"]] == [code]
    assert not c["comparable"] and c["conclusion"]["code"] == "no_concluyente"
    assert c["samples"]["detection_gained"] == ["b.evtx"]  # las diferencias sí se listan
    md = comparison_markdown(c)
    assert "NO COMPARABLES" in md and WARNINGS[code] in md
    assert CONCLUSIONS["solo_ganancias"] not in md


def test_aviso_de_conjunto_solo_si_los_dos_declaran_commit(comparer: Comparer) -> None:
    plain = report(BASE_RULES, BASE_SAMPLES)
    one = report(BASE_RULES, BASE_SAMPLES, declared_meta=OTHER_COMMIT)
    two = report(BASE_RULES, BASE_SAMPLES, declared_meta={"dataset_commit": "c" * 40})
    assert comparer(plain, one)["warnings"] == []
    assert [w["code"] for w in comparer(one, two)["warnings"]] == ["conjunto"]


def test_muestras_anadidas_retiradas_y_con_error(comparer: Comparer) -> None:
    after: Json = {
        "a.evtx": (["execution"], None),
        "b.evtx": (["execution"], []),
        "d.evtx": (["discovery"], ["r3"]),
    }
    c = comparer(report(BASE_RULES, BASE_SAMPLES), report(BASE_RULES, after))
    assert [w["code"] for w in c["warnings"]] == ["muestras", "lectura"]
    assert c["samples"]["detection_lost"] == ["a.evtx", "c.evtx"]
    causes = {e["path"]: e["cause"] for r in c["labels"] for e in r["gained"] + r["lost"]}
    assert causes == {"a.evtx": "error", "c.evtx": "muestra", "d.evtx": "muestra"}
    assert [r["path"] for r in c["samples"]["added"]] == ["d.evtx"]
    assert c["samples"]["read_differently"][0]["error"]["after"] == "ValueError: roto"
    md = comparison_markdown(c)
    assert "## Muestras leídas de otra forma" in md and "(después: muestra con error)" in md


def test_resultados_distintos_con_las_mismas_entradas_se_avisan(comparer: Comparer) -> None:
    after = BASE_SAMPLES | {"b.evtx": (["execution"], ["r2"])}
    c = comparer(report(BASE_RULES, BASE_SAMPLES), report(BASE_RULES, after))
    assert [w["code"] for w in c["warnings"]] == ["sin_explicar"]
    assert c["conclusion"]["code"] == "no_concluyente"


def test_cambia_solo_el_ruido(comparer: Comparer) -> None:
    after = BASE_SAMPLES | {"c.evtx": (["discovery"], ["r1", "r2", "r3"])}
    c = comparer(
        report(BASE_RULES, BASE_SAMPLES), report(BASE_RULES, after, rules_digest_sha256="2" * 64)
    )
    assert c["comparable"] and c["conclusion"]["code"] == "misma_deteccion"
    assert c["rules"]["changed"][0]["counts"]["after"]["off_target"] == 1


def test_invertir_casos_construidos(comparer: Comparer) -> None:
    before = report(BASE_RULES, BASE_SAMPLES, {"e1": "keywords", "r4": "keywords"})
    after = report(
        {"r1": ["execution"], "r4": ["discovery"], "r5": []},
        {"a.evtx": (["execution"], None), "d.evtx": (["T1003"], ["r4", "r5"])},
        {"e1": "placeholder", "r2": "no_soportado"},
        engine="toy",
    )
    assert invert(comparer(after, before)) == comparer(before, after)


# --- CLI --------------------------------------------------------------------------------------


def test_cli_salida_reproducible_byte_a_byte(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("uno", "dos"):
        assert main(["compare", str(OLD), str(NEW), "--out", str(tmp_path / name)]) == 0
    for name in ("compare.json", "compare.md"):
        first = (tmp_path / "uno" / name).read_bytes()
        assert first == (tmp_path / "dos" / name).read_bytes()
        assert b"\r" not in first and str(tmp_path).encode() not in first
    captured = capsys.readouterr()
    assert captured.err.count("aviso: no comparables") == 4
    assert main(["compare", str(OLD), str(NEW), "--format", "md"]) == 0
    assert capsys.readouterr().out.encode() == (tmp_path / "uno" / "compare.md").read_bytes()
    assert main(["compare", str(OLD), str(NEW)]) == 0
    assert capsys.readouterr().out.encode() == (tmp_path / "uno" / "compare.json").read_bytes()


def test_cli_fail_on_lost(capsys: pytest.CaptureFixture[str], write: Write) -> None:
    after = BASE_SAMPLES | {"a.evtx": (["execution"], [])}
    b = write(report(BASE_RULES, BASE_SAMPLES), "b.json")
    a = write(report(BASE_RULES, after, rules_digest_sha256="2" * 64), "a.json")
    assert EXIT_LOST not in (0, 1, 2)
    assert main(["compare", str(b), str(a), "--fail-on-lost"]) == EXIT_LOST
    captured = capsys.readouterr()
    assert (
        captured.err.splitlines()[-1] == "fallo: 1 muestras dejan de detectarse (causa: disparo: 1)"
    )
    assert json.loads(captured.out)["conclusion"]["code"] == "solo_perdidas"  # se escribe igual
    assert main(["compare", str(b), str(a)]) == 0
    assert main(["compare", str(a), str(b), "--fail-on-lost"]) == 0
    assert main(["compare", str(a), str(a), "--fail-on-lost"]) == 0


def test_cli_fail_on_lost_dice_la_causa_y_si_no_son_comparables(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["compare", str(OLD), str(NEW), "--fail-on-lost"]) == EXIT_LOST
    assert capsys.readouterr().err.splitlines()[-1] == (
        "fallo: 1 muestras dejan de detectarse (causa: etiqueta: 1); "
        "los informes no son comparables"
    )


# --- Entradas no confiables -------------------------------------------------------------------


def _fails(path: Path, capsys: pytest.CaptureFixture[str]) -> str:
    good = str(DOCS / "informe-ejemplo.json")
    for argv in ([str(path), good], [good, str(path)]):
        assert main(["compare", *argv]) == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        (line,) = captured.err.splitlines()
        assert line.startswith("error: ") and path.name in line and str(path) not in line
        assert len(line) < 500
    return line


RAW: list[tuple[bytes, str]] = [
    (b"", "Expecting value"),
    (b"\xff{}", "utf-8"),
    (b"\xef\xbb\xbf{}", "BOM"),
    (b"[]", "debe ser un objeto"),
    (b"null", "debe ser un objeto"),
    (b"{}", "falta la clave 'schema_version'"),
    (b'{"a": 1, "a": 2}', "clave duplicada"),
    (b'{"a": NaN}', "constante no v"),
    (b'{"a": -Infinity}', "constante no v"),
    (b'{"a": ' + b"9" * 5000 + b"}", "4300"),
    (b"[" * 200_000, "demasiado anidado"),
    (b'{"a":' * 200_000, "demasiado anidado"),
    (b'{"' + b"k" * 9999 + b'": 1, "' + b"k" * 9999 + b'": 2}', "clave duplicada"),
]


@pytest.mark.parametrize(("raw", "expected"), RAW, ids=range(len(RAW)))
def test_json_no_valido(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], raw: bytes, expected: str
) -> None:
    path = tmp_path / "malo.json"
    path.write_bytes(raw)
    assert expected in _fails(path, capsys)


def test_fichero_ausente_directorio_o_demasiado_grande(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _fails(tmp_path / "no_existe.json", capsys)
    (tmp_path / "carpeta.json").mkdir()
    assert "no es un fichero normal" in _fails(tmp_path / "carpeta.json", capsys)
    size = (DOCS / "informe-ejemplo.json").stat().st_size
    monkeypatch.setattr(compare_input, "MAX_REPORT_BYTES", size)
    big = tmp_path / "grande.json"
    big.write_bytes((DOCS / "informe-ejemplo.json").read_bytes() + b"\n")
    assert "demasiado grande" in _fails(big, capsys)


def _set(path: str, value: object) -> Callable[[Json], None]:
    """Cambia un valor de un informe: `rules.0.title`."""

    def _apply(data: Json) -> None:
        *parents, last = path.split(".")
        node: Any = data
        for key in parents:
            node = node[int(key)] if isinstance(node, list) else node[key]
        node[int(last) if isinstance(node, list) else last] = value

    return _apply


BAD_VALUES: list[tuple[str, object, str]] = [
    ("schema_version", "3.0", "no admitido"),
    ("schema_version", "1.9", "no admitido"),
    ("schema_version", 2.2, "debe ser un texto"),
    ("schema_version", "2.2\n", "formato no válido"),
    ("tool", [], "debe ser un objeto"),
    ("tool.version", "", "vacío"),
    ("engine", None, "debe ser un texto"),
    ("inputs", "x", "debe ser un objeto"),
    ("inputs.rules_digest_sha256", "xyz", "formato no válido"),
    ("inputs.rules_count", 2, "incoherente"),
    ("inputs.samples_count", True, "entero no negativo"),
    ("inputs.labels_status", "firmado", "desconocido"),
    ("inputs.labels_status", "frozen", "se contradicen"),
    ("inputs.labels_file_used", "no", "true o false"),
    ("inputs.versions", ["evtx"], "debe ser un objeto"),
    ("inputs.versions", {"evtx": 1}, "debe ser un texto"),
    ("inputs.declared_meta", {"rules_release": ["r"]}, "debe ser un texto"),
    ("inputs.tactic_equivalences", {"stealth": "x"}, "debe ser una lista"),
    ("inputs.rules_excluded", [], "debe ser un objeto"),
    ("inputs.rules_excluded", {"rules": [7]}, "debe ser un objeto"),
    ("rules", {}, "debe ser una lista"),
    ("rules.0", None, "debe ser un objeto"),
    ("rules.0.rule_id", "r2", "repite"),
    ("rules.0.rule_id", "otro", "no está en rules"),
    ("rules.0.title", {"a": [[[]]]}, "debe ser un texto"),
    ("rules.0.title", "\ud800", "sustituto"),
    ("rules.0.hits", -1, "entero no negativo"),
    ("rules.0.hits", 1.0, "entero no negativo"),
    ("rules.0.hits", 10**30, "entero no negativo"),
    ("rules.0.hits", 2, "no cuadran"),
    ("rules.0.off_target_opportunities", 0, "no cuadran"),
    ("rules.0.url", "javascript:alert(1)", "formato no válido"),
    ("rules.0.url", f"https://github.com/SigmaHQ/sigma/blob/{COMMIT}/a) [x](http://y", "formato"),
    ("rules.0.techniques", ["T1059 | x"], "formato no válido"),
    ("rules.0.author_email_omitted", 1, "true o false"),
    ("samples.0.path", " ", "vacío"),
    ("samples.0.path", "b.evtx", "repite"),
    ("samples.0.tactics", ["execution", "execution"], "repite"),
    ("samples.0.tactics", ["<img>"], "formato no válido"),
    ("samples.0.tactics", ["discovery"], "incoherente"),
    ("samples.0.fired_rules", ["r1"], "debe ser un objeto"),
    ("samples.0.fired_rules", {"fantasma": 1}, "no está en rules"),
    ("samples.0.fired_rules", {"r1": 0}, "0 eventos"),
    ("samples.0.fired_rules", {}, "incoherente"),
    ("samples.0.error", 5, "debe ser un texto"),
    ("samples.0.error", "roto", "incoherente"),
    ("samples.0.events", "5", "entero no negativo"),
    ("labels", [], "incoherente"),
    ("labels.0.kind", "grupo", "desconocido"),
    ("labels.0.label", "a|b", "formato no válido"),
    ("labels.0.samples_detected", 0, "no cuadra"),
    ("labels.0.detecting_rules", ["r1", "r3"], "no cuadra"),
    ("labels.0.detecting_rules", ["fantasma"], "no está en rules"),
    ("labels.0.detecting_rules", [["r3"]], "debe ser un texto"),
]


@pytest.mark.parametrize(("where", "value", "expected"), BAD_VALUES)
def test_valores_no_validos(
    write: Write, capsys: pytest.CaptureFixture[str], where: str, value: object, expected: str
) -> None:
    data = report(BASE_RULES, BASE_SAMPLES)
    _set(where, value)(data)
    assert expected in _fails(write(data), capsys)


def _walk(node: Any, prefix: str = "") -> list[str]:
    items = node.items() if isinstance(node, dict) else enumerate(node)
    out = []
    for key, value in items:
        out.append(f"{prefix}{key}")
        if isinstance(value, dict | list):
            out += _walk(value, f"{prefix}{key}.")
    return out


def test_cualquier_valor_cambiado_de_tipo_da_error_o_se_ignora(write: Write) -> None:
    """Barrido: ningún valor inesperado, en ningún sitio, acaba en una excepción sin tratar."""
    good = report(BASE_RULES, BASE_SAMPLES, {"e1": "keywords"})
    paths = [p for p in _walk(good) if "evtx.0" not in p and "versions.python" not in p]
    odd: list[object] = [None, True, -1, 1.5, "", "x", [], {}, [[]], {"a": {}}, [None]]
    failed = 0
    for where in paths:
        for value in odd:
            data = json.loads(json.dumps(good))
            _set(where, value)(data)
            try:
                loaded = load_report(write(data))
            except ValueError as exc:
                assert str(exc).startswith("informe.json: ")
                failed += 1
            else:
                comparison_markdown(compare_reports(loaded, loaded))
    assert failed > len(paths) * len(odd) / 2


@pytest.mark.parametrize("key", ["schema_version", "tool", "inputs", "rules", "samples", "labels"])
def test_falta_una_clave(write: Write, capsys: pytest.CaptureFixture[str], key: str) -> None:
    data = report(BASE_RULES, BASE_SAMPLES)
    del data[key]
    assert f"falta la clave '{key}'" in _fails(write(data), capsys)


def test_esquema_2_x_posterior_con_claves_nuevas_se_lee(write: Write) -> None:
    data = report(BASE_RULES, BASE_SAMPLES, schema_version="2.9")
    data["nueva"] = {"lo": ["que", "sea"]}
    data["rules"][0]["otra"] = None
    assert load_report(write(data)).schema_version == "2.9"


HOSTILE = (
    "<img src=x> | [clic](http://malo) `x` \n# título\r\n![i](u) \x1b[31m \u202etxt \\| \u2028fin"
)


def test_markdown_escapa_los_textos_del_informe(comparer: Comparer) -> None:
    evil = HOSTILE + "`"
    before = report({}, {}, declared_meta={"rules_release": HOSTILE})
    after = report(
        {evil: ["execution"]},
        {f"dir/{evil}": (["execution"], [evil]), "e.evtx": (["execution"], [])},
        engine=HOSTILE,
        versions={HOSTILE: HOSTILE},
        rules_digest_sha256="2" * 64,
    )
    after["rules"][0] |= {"title": HOSTILE, "author": HOSTILE + " a@ejemplo.org", "url": None}
    after["inputs"]["rules_excluded"] = {
        "rules": [{"rule_id": "e", "source": HOSTILE, "reason": HOSTILE}]
    }
    c = comparer(before, after)
    for other in (c, invert(c)):
        md = comparison_markdown(other)
        assert "\x1b" not in md and "\u202e" not in md and "\u2028" not in md and "\r" not in md
        assert "ejemplo.org" not in md
        assert not re.search(r"(?m)^# título", md)
        # Fuera de los tramos de código, nada abre HTML, enlaces ni imágenes.
        plain = re.sub(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)", "", md.replace("\\`", ""))
        assert not re.search(r"(?<!\\)<|(?<!\\)\[clic|(?<!\\)\[i\]", plain)
        # Cada fila conserva el número de columnas de su tabla.
        lines = md.splitlines()
        for n, line in enumerate(lines):
            if line.startswith("|---"):
                width = line.count("|")
                for row in lines[n + 1 :]:
                    if not row.startswith("|"):
                        break
                    cells = re.sub(r"\\\\", "", row)
                    assert len(re.findall(r"(?<!\\)\|", cells)) == width, row


def test_el_autor_se_da_sin_correos(comparer: Comparer) -> None:
    before = report({"r1": []}, {})
    before["rules"][0]["author"] = "Persona <x@ejemplo.org>"
    (row,) = comparer(before, report({}, {}))["rules_cited"]
    assert (row["author"], row["author_email_omitted"]) == ("Persona", True)
