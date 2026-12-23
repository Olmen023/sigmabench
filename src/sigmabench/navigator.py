"""Cobertura por técnica como capa de ATT&CK Navigator (decisión 59).

Formato de capa 4.5, según `layers/spec/v4.5/layerformat.md` de mitre-attack/attack-navigator. Solo
se pintan las técnicas que etiquetan alguna muestra: pintar las que declaran las reglas, o todas las
de una táctica, afirmaría una cobertura que el banco no ha medido.
"""

from __future__ import annotations

import re
from typing import Any

from sigmabench.compare_input import ReportData
from sigmabench.compare_report import _visible
from sigmabench.report import TOY_ENGINE

LAYER_VERSION = "4.5"
NAVIGATOR_VERSION = "4.9.0"  # la mínima que admite el formato 4.5
ATTACK_VERSION = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,2})?")

DETECTED, MISSED, NO_RULE, NOT_READ = "#8ec843", "#ff6666", "#ffcc66", "#cccccc"
LEGEND: tuple[tuple[str, str], ...] = (
    ("Detectada en alguna muestra", DETECTED),
    ("No detectada: hay reglas y ninguna acierta en sus muestras", MISSED),
    ("No detectada: ninguna regla evaluada la declara", NO_RULE),
    ("Sin medir: todas sus muestras dieron error", NOT_READ),
)
PROVISIONAL = "PROVISIONAL / NO OFICIAL"


def navigator_layer(report: ReportData, attack_version: str | None = None) -> dict[str, Any]:
    """Capa lista para serializar. Un informe sin técnicas es un `ValueError` (salida 2)."""
    if attack_version is not None and not ATTACK_VERSION.fullmatch(attack_version):
        raise ValueError(f"versión de ATT&CK no válida: {attack_version[:40]!r}")
    rows = sorted((label, row) for (kind, label), row in report.labels.items() if kind != "tactic")
    if not rows:
        raise ValueError(
            "el informe no tiene ninguna muestra etiquetada por técnica: no hay nada que pintar "
            "(una capa vacía parecería «nada cubierto»; hace falta un fichero de etiquetas)"
        )
    strange = [label for label, _ in rows if not label.isascii()]
    if strange:  # `labeling` acepta cifras Unicode en las rutas; ATT&CK no las tiene
        raise ValueError(f"técnica que no es un ID de ATT&CK: {ascii(strange[0])}")
    techniques = []
    for label, row in rows:
        read = row.samples - row.samples_errored
        found = row.samples_detected
        comment = (
            f"Muestras detectadas: {found} de {row.samples}"
            + (f" ({row.samples_errored} con error)" if row.samples_errored else "")
            + f". Reglas evaluadas que la declaran (o a su técnica padre o subtécnica): "
            f"{row.rules_available}."
        )
        item: dict[str, Any] = {"techniqueID": label, "comment": comment}
        if found:
            item |= {"score": 1, "color": DETECTED}
        elif not read:
            item["color"] = NOT_READ  # sin `score`: no se ha medido, no es un 0
        else:
            item |= {"score": 0, "color": MISSED if row.rules_available else NO_RULE}
        techniques.append(item)

    name = "sigmabench: técnicas detectadas"
    if report.provisional:
        name = f"{PROVISIONAL} — {name}"
    if report.engine == TOY_ENGINE:
        name = f"MOTOR DE JUGUETE — {name}"
    versions = {"layer": LAYER_VERSION, "navigator": NAVIGATOR_VERSION}
    if attack_version is not None:
        versions["attack"] = attack_version
    return {
        "name": name,
        "versions": versions,
        "domain": "enterprise-attack",
        "description": _description(report, [label for label, _ in rows]),
        "techniques": techniques,
        "gradient": {"colors": [MISSED, DETECTED], "minValue": 0, "maxValue": 1},
        "legendItems": [{"label": text, "color": color} for text, color in LEGEND],
        # Sin esto, las subtécnicas anotadas quedan plegadas y no se ven.
        "layout": {"layout": "side", "showID": True, "expandedSubtechniques": "annotated"},
        "metadata": [{"name": k, "value": v} for k, v in _metadata(report)],
    }


def _description(report: ReportData, techniques: list[str]) -> str:
    parts = []
    if report.engine == TOY_ENGINE:
        parts.append("Motor de juguete: no dice nada sobre Sigma real.")
    if report.provisional:
        parts.append(
            f"{PROVISIONAL}: las etiquetas de las muestras no están congeladas ni firmadas por el "
            "mantenedor."
        )
    parts += [
        "«Detectada» solo dice que alguna regla con esa técnica dispara en alguna muestra "
        "etiquetada con ella; no prueba que la técnica esté cubierta. Las técnicas sin color no se "
        "han medido.",
        f"Técnicas de la capa ({len(techniques)}): {', '.join(techniques)}. Navigator no muestra "
        "las que no existan en la versión de ATT&CK que se abra (por ejemplo, las retiradas).",
        "Cada técnica se pinta en todas sus tácticas: el banco puntúa técnicas y tácticas por "
        "separado.",
    ]
    tactics = [
        f"{label} {row.samples_detected} de {row.samples}"
        for (kind, label), row in sorted(report.labels.items())
        if kind == "tactic"
    ]
    if tactics:
        parts.append(
            "Muestras detectadas por táctica (la matriz no lo representa): "
            + "; ".join(tactics)
            + "."
        )
    return " ".join(parts)


def _metadata(report: ReportData) -> list[tuple[str, str]]:
    source = "la ruta de las muestras"
    if report.labels_status is not None:
        source = f"fichero de etiquetas «{report.labels_status}»"
    out = [
        ("provisional", "sí" if report.provisional else "no"),
        ("etiquetas", source),
        ("informe (sha256)", report.digest_sha256),
        ("reglas (sha256)", report.rules_digest_sha256),
        ("motor", _visible(report.engine)),
    ]
    release = report.declared_meta.get("rules_release")
    if release:
        out.append(("release de reglas (declarada)", _visible(release)))
    return out
