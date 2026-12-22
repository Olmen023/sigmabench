"""Un tercero recalcula las métricas publicadas usando solo el JSON del informe (esquema 2.2).

`recalcular` reimplementa las definiciones de `docs/diseno.md` sin usar ninguna función del
paquete: solo recibe el informe ya cargado. La CLI se usa únicamente para generarlo.
"""

import json
from pathlib import Path
from typing import Any

from sigmabench.cli import main

Json = dict[str, Any]


def _tecnicas_casan(a: str, b: str) -> bool:
    return a == b or a.startswith(b + ".") or b.startswith(a + ".")


def _tacticas_casan(a: str, b: str, tabla: dict[str, list[str]]) -> bool:
    return a == b or b in tabla.get(a, [])


def _veredicto(regla: Json, muestra: Json, tabla: dict[str, list[str]]) -> bool | None:
    """True/False si son comparables; None si no puntúa. La técnica manda sobre la táctica."""
    if muestra["techniques"]:
        if not regla["techniques"]:
            return None
        return any(
            _tecnicas_casan(r, m) for r in regla["techniques"] for m in muestra["techniques"]
        )
    if muestra["tactics"]:
        if not regla["tactics"]:
            return None
        return any(
            _tacticas_casan(r, m, tabla) for r in regla["tactics"] for m in muestra["tactics"]
        )
    return None


def _tasa(hechas: int, total: int) -> float | None:
    return round(hechas / total, 4) if total else None


def recalcular(informe: Json) -> Json:
    """`labels`, las cifras por regla y `summary`, a partir de `rules`, `samples` e `inputs`."""
    reglas, muestras = informe["rules"], informe["samples"]
    tabla = informe["inputs"]["tactic_equivalences"]
    buenas = [m for m in muestras if m["error"] is None]

    etiquetas: list[Json] = []
    for clase, campo in (("technique", "techniques"), ("tactic", "tactics")):
        for etiqueta in sorted({e for m in muestras for e in m[campo]}):
            declaran = [
                r
                for r in reglas
                if any(
                    _tecnicas_casan(e, etiqueta)
                    if clase == "technique"
                    else _tacticas_casan(e, etiqueta, tabla)
                    for e in r[campo]
                )
            ]
            grupo = [m for m in muestras if etiqueta in m[campo]]
            detectadas = 0
            detectan: set[str] = set()
            for m in grupo:
                if m["error"] is not None:
                    continue
                aciertan = {
                    r["rule_id"]
                    for r in declaran
                    if r["rule_id"] in m["fired_rules"] and _veredicto(r, m, tabla) is True
                }
                detectadas += bool(aciertan)
                detectan |= aciertan
            etiquetas.append(
                {
                    "label": etiqueta,
                    "kind": clase,
                    "samples": len(grupo),
                    "samples_errored": sum(m["error"] is not None for m in grupo),
                    "samples_detected": detectadas,
                    "detected": detectadas > 0,
                    "rules_available": len(declaran),
                    "detecting_rules": sorted(detectan),
                }
            )

    por_regla: list[Json] = []
    for r in reglas:
        juicios = [(r["rule_id"] in m["fired_rules"], _veredicto(r, m, tabla)) for m in buenas]
        fuera = sum(dispara and v is False for dispara, v in juicios)
        oportunidades = sum(v is False for _, v in juicios)
        por_regla.append(
            {
                "rule_id": r["rule_id"],
                "hits": sum(dispara and v is True for dispara, v in juicios),
                "off_target": fuera,
                "unscored": sum(dispara and v is None for dispara, v in juicios),
                "fired_samples": sum(dispara for dispara, _ in juicios),
                "off_target_opportunities": oportunidades,
                "off_target_rate": _tasa(fuera, oportunidades),
            }
        )

    desglose: Json = {}
    for campo in ("origin", "status", "level"):
        tabla_campo: dict[str, Json] = {}
        for r, cifras in zip(reglas, por_regla, strict=True):
            valor = "(sin valor)" if r[campo] is None else r[campo]
            fila = tabla_campo.setdefault(
                valor, {"rules": 0, "rules_fired": 0, "rules_with_hits": 0}
            )
            fila["rules"] += 1
            fila["rules_fired"] += cifras["fired_samples"] > 0
            fila["rules_with_hits"] += cifras["hits"] > 0
        desglose[campo] = tabla_campo

    resumen: Json = {
        "samples_labelled": sum(bool(m["techniques"] or m["tactics"]) for m in muestras),
        "samples_unlabelled": sum(not (m["techniques"] or m["tactics"]) for m in muestras),
        "samples_errored": len(muestras) - len(buenas),
        "records_skipped": sum(m["records_skipped"] for m in muestras),
        "samples_partial": [m["path"] for m in buenas if m["records_skipped"] > 0],
        "rules_breakdown": desglose,
    }
    for clase, nombre, tasa in (
        ("technique", "techniques", "technique_detection_rate"),
        ("tactic", "tactics", "tactic_detection_rate"),
    ):
        de_clase = [e for e in etiquetas if e["kind"] == clase]
        hechas = sum(e["detected"] for e in de_clase)
        resumen[f"{nombre}_total"] = len(de_clase)
        resumen[f"{nombre}_detected"] = hechas
        resumen[tasa] = _tasa(hechas, len(de_clase))
    return {"labels": etiquetas, "rules": por_regla, "summary": resumen}


def publicado(informe: Json) -> Json:
    """La parte del informe que `recalcular` debe reproducir."""
    claves = (
        "rule_id",
        "hits",
        "off_target",
        "unscored",
        "fired_samples",
        "off_target_opportunities",
        "off_target_rate",
    )
    return {
        "labels": informe["labels"],
        "rules": [{k: r[k] for k in claves} for r in informe["rules"]],
        "summary": informe["summary"],
    }


def _caso(base: Path) -> tuple[Path, Path]:
    """Reglas y muestras de juguete: cada regla dispara con los eventos que llevan su marca."""
    reglas, muestras = base / "reglas", base / "muestras"
    reglas.mkdir()
    etiquetas = {
        # Varias técnicas y tácticas, para comprobar el orden.
        "r-varias": ["t1105", "t1059", "t1033", "t1003", "execution", "discovery"],
        "r-sub": ["t1059.001", "execution"],
        "r-stealth": ["stealth"],
        "r-impairment": ["defense-impairment"],
        "r-sin": [],
        "r-muda": ["execution"],  # no dispara nunca
    }
    for nombre, tags in etiquetas.items():
        doc = {
            "id": nombre,
            "tags": [f"attack.{t}" for t in tags],
            "detection": {f"marca-{nombre}": 1},
        }
        (reglas / f"{nombre}.json").write_text(json.dumps(doc), encoding="utf-8")
    marcas = {f"marca-{n}": 1 for n in etiquetas if n != "r-muda"}
    todas = json.dumps([marcas])
    # `r-varias` es comparable aquí y no dispara: su tasa fuera de etiqueta es 1/3, con redondeo.
    menos = json.dumps([{m: 1 for m in marcas if m != "marca-r-varias"}])
    for ruta, texto in {
        "Execution/T1059.001/a.json": todas,  # padre e hijo casan
        "Discovery/T1082/b.json": menos,  # fuera de etiqueta aunque comparta táctica
        "Defense Evasion/c.json": menos,  # equivalencia: stealth e impairment
        "stealth/d.json": todas,  # no transitiva: impairment queda fuera
        "Execution/roto.json": "{",  # con error
        "Otros/e.json": todas,  # sin etiquetar
    }.items():
        destino = muestras / ruta
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_text(texto, encoding="utf-8")
    return reglas, muestras


def test_las_metricas_se_recalculan_solo_con_el_json(tmp_path: Path) -> None:
    reglas, muestras = _caso(tmp_path)
    out = tmp_path / "out"
    assert main(["run", "--rules", str(reglas), "--samples", str(muestras), "--out", str(out)]) == 0
    informe = json.loads((out / "report.json").read_bytes())
    etiquetas = {r["rule_id"]: (r["techniques"], r["tactics"]) for r in informe["rules"]}
    assert etiquetas["r-varias"] == (
        ["T1003", "T1033", "T1059", "T1105"],
        ["discovery", "execution"],
    )
    assert etiquetas["r-sin"] == ([], [])
    # El caso ejercita lo que dice: si no, la igualdad de abajo no probaría nada.
    cifras = {r["rule_id"]: (r["hits"], r["off_target"], r["unscored"]) for r in informe["rules"]}
    assert cifras["r-stealth"] == (2, 0, 3)
    assert cifras["r-impairment"] == (1, 1, 3)
    tasas = {r["rule_id"]: r["off_target_rate"] for r in informe["rules"]}
    assert tasas["r-varias"] == 0.3333
    assert recalcular(informe) == publicado(informe)
