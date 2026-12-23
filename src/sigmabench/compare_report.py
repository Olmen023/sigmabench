"""Markdown de una comparación (`compare.compare_reports`). Determinista y solo con LF.

Los textos vienen de informes ajenos: todos pasan por `_txt` (celda) o `_tick` (código).
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from sigmabench.compare import COMPARE_ATTRIBUTION
from sigmabench.report import _cell, _code, _source_cell

Json = dict[str, Any]

# Controles de dirección de texto: podrían hacer que una celda se lea distinta de lo que es.
_BIDI = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

CAUSES: dict[str, str] = {
    "disparo": "cambian las reglas que disparan o sus etiquetas",
    "etiqueta": "cambia la etiqueta de la muestra",
    "error": "error de lectura en uno de los informes",
    "muestra": "la muestra solo está en un informe",
}
ELSEWHERE: dict[str, str] = {
    "ausente": "no existe",
    "excluida": "excluida",
    "no_dispara": "no dispara",
    "dispara_sin_acierto": "dispara, pero no acierta",
    "muestra_ausente": "sin la muestra",
    "muestra_con_error": "muestra con error",
}


def _visible(text: object) -> str:
    """Sin caracteres de control ni de dirección: un salto pasa a espacio y el resto a U+FFFD."""
    return "".join(
        " "
        if c in "\t\n\r\x0b\x0c\x85\u2028\u2029"
        else "\ufffd"
        if c in _BIDI or unicodedata.category(c) == "Cc"
        else c
        for c in str(text)
    )


def _txt(text: object) -> str:
    return _cell(_visible(text))


def _tick(text: object) -> str:
    """Código en línea, también dentro de una tabla. El `|` se escapa: lo exige GFM.

    Un número impar de `\\` justo antes anularía ese escape y partiría la fila: se separa con un
    espacio, porque dentro del código no hay otra forma de escribirlo.
    """
    apart = re.sub(r"(?<!\\)((?:\\\\)*\\)\|", r"\1 |", _visible(text))
    return _code(apart).replace("|", "\\|")


def _opt(value: object) -> str:
    return "—" if value is None else _txt(value)


def _ids(ids: Iterable[str]) -> str:
    return ", ".join(_tick(i) for i in ids) or "-"


def _names(labels: Iterable[str]) -> str:
    return ", ".join(labels) or "sin etiquetas"


def _table(header: list[str], numeric: int, rows: list[list[str]]) -> list[str]:
    """Tabla con las `numeric` últimas columnas alineadas a la derecha."""
    marks = ["---"] * (len(header) - numeric) + ["---:"] * numeric
    return [
        "| " + " | ".join(header) + " |",
        "|" + "|".join(marks) + "|",
        *("| " + " | ".join(r) + " |" for r in rows),
    ]


def _section(title: str, body: list[str]) -> list[str]:
    return ["", f"## {title}", "", *body] if body else []


def comparison_markdown(c: Json) -> str:
    title = "# Comparación de informes sigmabench"
    if c["provisional"]:
        title += " — PROVISIONAL / NO OFICIAL"
    lines = [title, ""]
    if c["provisional"]:
        lines += [
            "> **PROVISIONAL / NO OFICIAL.** Al menos uno de los dos informes es provisional: sus "
            "etiquetas no están congeladas ni firmadas por el mantenedor.",
            "",
        ]
    if "toy" in (c["inputs"]["before"]["engine"], c["inputs"]["after"]["engine"]):
        lines += ["> Hay un informe del motor de juguete: no dice nada sobre Sigma real.", ""]
    if not c["comparable"]:
        lines += _warning_lines(c["warnings"])
    lines += ["**Conclusión:** " + c["conclusion"]["text"], "", _headline(c)]
    lines += _section("Entradas", _input_lines(c["inputs"]))
    lines += _section("Totales", _total_lines(c["totals"]))
    for name, title in (
        ("gained", "Muestras que pasan a detectarse"),
        ("lost", "Muestras que dejan de detectarse"),
    ):
        lines += ["", f"## {title}", "", *_detection_lines(c["labels"], name)]
    lines += _section("Etiquetas con otras cifras", _label_lines(c["labels"]))
    lines += _sample_sections(c["samples"])
    lines += _rule_sections(c["rules"])
    lines += _cited_lines(c)
    lines += _section("Atribución", [f"- {COMPARE_ATTRIBUTION}"])
    lines += _section(
        "Límites de esta comparación",
        [f"- {t}" for t in c["limitations"] if t != COMPARE_ATTRIBUTION],
    )
    return "\n".join(lines) + "\n"


def _headline(c: Json) -> str:
    s, r = c["samples"], c["rules"]
    return (
        f"Muestras que ganan detección: {len(s['detection_gained'])}; que la pierden: "
        f"{len(s['detection_lost'])}. Reglas añadidas: {len(r['added'])}; retiradas: "
        f"{len(r['removed'])}; que pasan a excluidas: {len(r['became_excluded'])}; que pasan a "
        f"evaluarse: {len(r['became_evaluated'])}."
    )


def _warning_value(code: str, value: Any) -> str:
    if value is None:
        return "—"
    if code == "versiones":
        return ", ".join(f"{_txt(k)} {_opt(v)}" for k, v in value.items())
    if code == "muestras":
        return f"{value['samples']} muestras, {value['only_here']} que no están en el otro"
    if code == "conjunto":
        return _ids(value)
    if code == "lectura":
        return f"{value['samples']} muestras, {value['events']} eventos en ellas"
    if code == "etiquetas":
        digest = value["digest_sha256"]
        return (
            f"fichero `{value['status']}` (sha256 `{digest[:12]}`)" if digest else "por ruta"
        ) + f"; {value['relabelled']} muestras comunes con otra etiqueta"
    if code == "equivalencias":
        return "; ".join(f"{_txt(k)}: {_names(v)}" for k, v in value.items()) or "vacía"
    return _tick(value)


def _warning_lines(warnings: list[Json]) -> list[str]:
    lines = ["> **NO COMPARABLES.** Las diferencias no se pueden atribuir solo a las reglas:", ">"]
    for w in warnings:
        text = f"> - **{w['code']}**: {w['message']}"
        if (w["before"], w["after"]) != (None, None):
            text += (
                f" Antes: {_warning_value(w['code'], w['before'])}. "
                f"Después: {_warning_value(w['code'], w['after'])}."
            )
        lines.append(text)
    return [*lines, ""]


def _input_lines(inputs: Json) -> list[str]:
    sides = (inputs["before"], inputs["after"])

    def row(name: str, *cells: str) -> list[str]:
        return [name, *cells]

    def labels(s: Json) -> str:
        if s["labels_status"] is None:
            return "por ruta"
        return f"fichero `{s['labels_status']}` (sha256 `{s['labels_digest_sha256'][:12]}`)"

    def digest(s: Json, key: str) -> str:
        return f"`{s[key][:12]}`"

    rows = [
        row("Informe (sha256)", *(digest(s, "report_digest_sha256") for s in sides)),
        row("Provisional", *("sí" if s["provisional"] else "no" for s in sides)),
        row("Esquema", *(_txt(s["schema_version"]) for s in sides)),
        row("sigmabench", *(_txt(s["tool_version"]) for s in sides)),
        row("Motor", *(_tick(s["engine"]) for s in sides)),
        row("Lector", *(_tick(s["reader"]) for s in sides)),
        row(
            "Versiones",
            *(", ".join(f"{_txt(k)} {_txt(v)}" for k, v in s["versions"].items()) for s in sides),
        ),
        row("Reglas (sha256)", *(digest(s, "rules_digest_sha256") for s in sides)),
        row("Rutas de las muestras (sha256)", *(digest(s, "samples_digest_sha256") for s in sides)),
        row("Etiquetas", *(labels(s) for s in sides)),
        row(
            "Declarado (no verificado)",
            *(
                ", ".join(f"{k} {_tick(v)}" for k, v in s["declared_meta"].items()) or "-"
                for s in sides
            ),
        ),
    ]
    same = "distintas" if inputs["rules_changed"] else "las mismas"
    return [*_table(["", "Antes", "Después"], 0, rows), "", f"Las reglas son {same}."]


TOTALS: tuple[tuple[str, str], ...] = (
    ("samples", "Muestras"),
    ("samples_labelled", "Muestras etiquetadas"),
    ("samples_errored", "Muestras con error"),
    ("samples_detected", "Muestras detectadas"),
    ("fired_pairs", "Pares regla-muestra con disparo"),
    ("rules_evaluated", "Reglas evaluadas"),
    ("rules_excluded", "Reglas excluidas"),
    ("rules_fired", "Reglas que disparan en alguna muestra"),
)


def _total_lines(totals: Json) -> list[str]:
    b, a = totals["before"], totals["after"]
    rows = [[text, str(b[key]), str(a[key])] for key, text in TOTALS]
    for key, text in (("techniques", "Técnicas"), ("tactics", "Tácticas")):
        cells = [f"{t[f'{key}_detected']} de {t[f'{key}_total']}" for t in (b, a)]
        rows.append([f"{text} detectadas", *cells])
    return _table(["", "Antes", "Después"], 2, rows)


def _detection_lines(labels: list[Json], name: str) -> list[str]:
    other = "antes" if name == "gained" else "después"
    rows = [
        [
            row["label"],
            _tick(e["path"]),
            CAUSES[e["cause"]],
            ", ".join(
                f"{_tick(r['rule_id'])} ({other}: {ELSEWHERE[r['other_report']]})"
                for r in e["rules"]
            ),
        ]
        for row in labels
        for e in row[name]
    ]
    if not rows:
        return ["Ninguna."]
    return _table(["Etiqueta", "Muestra", "Causa", "Reglas que la detectan"], 0, rows)


def _change(value: Json) -> str:
    b, a = ("—" if v is None else str(v) for v in (value["before"], value["after"]))
    return b if b == a else f"{b} → {a}"


def _label_lines(labels: list[Json]) -> list[str]:
    if not labels:
        return []
    keys = ("samples_detected", "samples", "samples_errored", "rules_available")
    header = ["Etiqueta", "Tipo", "Detectadas", "Muestras", "Con error", "Reglas disponibles"]
    rows = [[x["label"], x["kind"], *(_change(x[k]) for k in keys)] for x in labels]
    note = "«—»: ninguna muestra de ese informe lleva la etiqueta. Las demás etiquetas no cambian."
    return [*_table(header, 4, rows), "", note]


def _yes(value: bool) -> str:
    return "sí" if value else "no"


def _sample_sections(s: Json) -> list[str]:
    lines: list[str] = []
    for name, title in (("added", "Muestras añadidas"), ("removed", "Muestras retiradas")):
        rows = [
            [_tick(x["path"]), _names(x["labels"]), _yes(x["detected"]), str(x["fired_rules"])]
            for x in s[name]
        ]
        if rows:
            header = ["Muestra", "Etiquetas", "Detectada", "Reglas que disparan"]
            lines += _section(title, _table(header, 1, rows))
    if s["relabelled"]:
        rows = [
            [_tick(x["path"])]
            + [
                f"{_names(x['labels'][side])} (detectada: {_yes(x['detected'][side])})"
                for side in ("before", "after")
            ]
            for x in s["relabelled"]
        ]
        lines += _section(
            "Muestras con otra etiqueta", _table(["Muestra", "Antes", "Después"], 0, rows)
        )
    if s["read_differently"]:
        rows = [
            [
                _tick(x["path"]),
                _opt(x["error"]["before"]),
                _opt(x["error"]["after"]),
                _change(x["events"]),
                _change(x["records_skipped"]),
            ]
            for x in s["read_differently"]
        ]
        header = ["Muestra", "Error antes", "Error después", "Eventos", "Registros saltados"]
        lines += _section("Muestras leídas de otra forma", _table(header, 2, rows))
    if s["firings"]:
        rows = [[_tick(x["path"]), _ids(x["gained"]), _ids(x["lost"])] for x in s["firings"]]
        header = ["Muestra", "Reglas que empiezan a disparar", "Reglas que dejan de disparar"]
        lines += _section("Disparos que cambian en las muestras comunes", _table(header, 0, rows))
    return lines


def _rule_sections(rules: Json) -> list[str]:
    lines: list[str] = []
    counts = ("hits", "off_target", "unscored", "fired_samples")
    count_header = ["Aciertos", "Fuera de etiqueta", "Sin puntuar", "Muestras con disparo"]
    changed = [
        [
            _tick(r["rule_id"]),
            *(_change({k: r["counts"][k][n] for k in ("before", "after")}) for n in counts),
        ]
        for r in rules["changed"]
    ]
    body = _table(["Regla", *count_header], 4, changed) if changed else []
    retagged = [
        r
        for r in rules["changed"]
        if None not in r["labels"].values() and r["labels"]["before"] != r["labels"]["after"]
    ]
    if retagged:
        body += ["", "De ellas, declaran otras técnicas o tácticas:", ""]
        body += [
            f"- {_tick(r['rule_id'])}: {_names(r['labels']['before'])} → "
            f"{_names(r['labels']['after'])}"
            for r in retagged
        ]
    chances = rules["off_target_opportunities_changed"]
    if chances["rules"]:
        body += [""] if body else []
        body.append(
            f"Las oportunidades fuera de etiqueta (el denominador de la tasa) cambian en "
            f"{chances['rules']} reglas, entre {chances['min_delta']:+d} y "
            f"{chances['max_delta']:+d}."
        )
    lines += _section("Reglas con otras cifras, muestras o etiquetas", body)
    for name, title in (("added", "Reglas añadidas"), ("removed", "Reglas retiradas")):
        evaluated = [r for r in rules[name] if r["excluded_reason"] is None]
        reasons = Counter(
            r["excluded_reason"] for r in rules[name] if r["excluded_reason"] is not None
        )
        body = []
        if evaluated:
            rows = [
                [_tick(r["rule_id"]), *(str(r["counts"][k]) for k in counts)] for r in evaluated
            ]
            body += _table(["Regla", *count_header], 4, rows)
        if reasons:
            body += [""] if body else []
            shown = ", ".join(f"{_txt(k)} {n}" for k, n in sorted(reasons.items()))
            body.append(f"Además, excluidas de la evaluación: {reasons.total()} ({shown}).")
        lines += _section(title, body)
    for name, title in (
        ("became_excluded", "Reglas que pasan de evaluarse a excluidas"),
        ("became_evaluated", "Reglas que pasan de excluidas a evaluarse"),
        ("exclusion_reason_changed", "Reglas excluidas por otro motivo"),
    ):
        rows = [
            [
                _tick(r["rule_id"]),
                *(
                    "evaluada" if v is None else f"excluida: {_txt(v)}"
                    for v in (r["excluded_reason"]["before"], r["excluded_reason"]["after"])
                ),
                *(
                    str((r["counts"]["before"] or r["counts"]["after"] or {}).get(k, "—"))
                    for k in counts[:2]
                ),
            ]
            for r in rules[name]
        ]
        if rows:
            header = ["Regla", "Antes", "Después", *count_header[:2]]
            lines += _section(title, _table(header, 2, rows))
    return lines


def _cited_lines(c: Json) -> list[str]:
    """Autor y fichero de cada regla que nombra el Markdown (decisión 31)."""
    keys: set[tuple[str, str | None]] = set()
    for name, rows in c["rules"].items():
        if isinstance(rows, list):
            # De las excluidas añadidas o retiradas, el Markdown solo da el recuento por motivo.
            keys |= {
                (r["rule_id"], r["source"])
                for r in rows
                if name not in ("added", "removed") or r["excluded_reason"] is None
            }
    ids = {r["rule_id"] for x in c["labels"] for e in x["gained"] + x["lost"] for r in e["rules"]}
    ids |= {i for x in c["samples"]["firings"] for i in x["gained"] + x["lost"]}

    def named(r: Mapping[str, Any]) -> bool:
        return (r["rule_id"], r["source"]) in keys or (
            r["title"] is not None and r["rule_id"] in ids
        )

    rows = [
        [
            _tick(r["rule_id"]),
            _opt(r["title"]),
            _opt(r["author"]),
            _source_cell(None if r["source"] is None else _visible(r["source"]), r["url"]),
        ]
        for r in c["rules_cited"]
        if named(r)
    ]
    if not rows:
        return []
    return _section("Reglas citadas", _table(["Regla", "Título", "Autor", "Fichero"], 0, rows))
