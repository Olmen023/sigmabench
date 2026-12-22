"""Comparación de dos informes: qué cambia, y si se puede atribuir a las reglas (decisión 55).

Todo es simétrico: comparar B con A da lo mismo que A con B con ganancias y pérdidas, antes y
después, intercambiados.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from sigmabench import __version__
from sigmabench.compare_input import KINDS, META_KEYS, LabelKey, ReportData, Rule, SampleRow

COMPARE_FORMAT = "sigmabench-compare/1"

# Motivos por los que los dos informes no son comparables, con el texto que los explica.
WARNINGS: dict[str, str] = {
    "esquema": "Los informes usan versiones distintas del esquema.",
    "herramienta": "Los informes son de versiones distintas de sigmabench.",
    "motor": "El motor de reglas es distinto.",
    "lector": "El lector de eventos es distinto.",
    "versiones": "Cambian las versiones de Python o de las dependencias del motor o del lector.",
    "muestras": "El conjunto de muestras es distinto.",
    "conjunto": "Los informes citan commits distintos del conjunto de muestras.",
    "lectura": (
        "Hay muestras comunes con otro recuento de eventos o de registros saltados, o con otro "
        "error: cambió su contenido o la forma de leerlo."
    ),
    "etiquetas": "Las etiquetas de las muestras, o el fichero del que salen, son distintas.",
    "equivalencias": "La tabla de tácticas equivalentes es distinta.",
    "sin_explicar": (
        "Reglas, muestras, etiquetas y versiones constan como iguales y aun así cambian los "
        "resultados: cambió sigmabench sin cambiar de versión, o el contenido de las muestras."
    ),
}

CONCLUSIONS: dict[str, str] = {
    "no_concluyente": (
        "No se puede concluir mejora ni empeoramiento: los informes no son comparables. Las "
        "diferencias se listan, pero no se pueden atribuir solo a las reglas."
    ),
    "sin_cambios": "No cambia ninguna detección, ningún disparo ni ninguna regla.",
    "sin_efecto": (
        "Las reglas son distintas, pero en estas muestras no cambia ninguna detección, ningún "
        "disparo ni ninguna cifra de regla."
    ),
    "misma_deteccion": "Ninguna muestra gana ni pierde detección, aunque hay otros cambios.",
    "solo_ganancias": "Hay muestras que pasan a detectarse y ninguna deja de detectarse.",
    "solo_perdidas": "Hay muestras que dejan de detectarse y ninguna pasa a detectarse.",
    "mixta": "Hay muestras que pasan a detectarse y muestras que dejan de detectarse.",
}

COMPARE_LIMITATIONS: tuple[str, ...] = (
    "off_target no es una tasa de falsos positivos: las muestras son ataques. Que suba o baje solo "
    "indica más o menos ruido o solapamiento, no que las reglas sean peores o mejores.",
    "'Detectada' solo dice que alguna regla con la etiqueta correcta dispara en la muestra; ganar "
    "o perder una detección no mide la cobertura general de la técnica o de la táctica.",
    "Los informes solo registran la huella de las rutas de las muestras, no la de su contenido: "
    "un fichero modificado que dé el mismo número de eventos no se nota.",
    "Que los dos informes digan la misma versión de sigmabench no garantiza que los hiciera el "
    "mismo código: puede haber cambiado entre dos versiones publicadas.",
    "No se comparan el número de eventos de cada disparo, las variantes de pipeline, los datos "
    "descriptivos de las reglas (título, status, level) ni los disparos en registros benignos.",
    "Una comparación con un informe provisional es provisional.",
    "Las cifras salen de los dos informes, cuya coherencia interna se comprueba; no se vuelve a "
    "evaluar ninguna regla.",
)
COMPARE_ATTRIBUTION = (
    "Las reglas citadas de un motor real son de SigmaHQ (https://github.com/SigmaHQ/sigma), con "
    "licencia Detection Rule License (DRL) 1.1, y conservan su autor sin direcciones de correo; no "
    "se redistribuyen."
)

Json = dict[str, Any]


def _sides(before: Any, after: Any) -> Json:
    return {"before": before, "after": after}


def compare_reports(before: ReportData, after: ReportData) -> Json:
    """Comparación completa, lista para serializar. No contiene fechas ni rutas de la máquina."""
    pairs = _match_rules(before, after)
    labels = _label_changes(before, after)
    detection = _detection(before, after, labels)
    samples = _sample_changes(before, after, detection)
    rules = _rule_changes(before, after, pairs)
    changed = bool(labels) or any(samples.values()) or _any_rule_change(rules)
    warnings = _warnings(before, after, changed)
    if warnings:
        conclusion = "no_concluyente"
    elif not changed:
        same_rules = before.rules_digest_sha256 == after.rules_digest_sha256
        conclusion = "sin_cambios" if same_rules else "sin_efecto"
    else:
        gained, lost = bool(detection["gained"]), bool(detection["lost"])
        conclusion = {
            (False, False): "misma_deteccion",
            (True, False): "solo_ganancias",
            (False, True): "solo_perdidas",
            (True, True): "mixta",
        }[gained, lost]
    return {
        "format": COMPARE_FORMAT,
        "tool": {"name": "sigmabench", "version": __version__},
        "comparable": not warnings,
        "provisional": before.provisional or after.provisional,
        "conclusion": {"code": conclusion, "text": CONCLUSIONS[conclusion]},
        "warnings": warnings,
        "inputs": {
            **_sides(_inputs(before), _inputs(after)),
            "rules_changed": before.rules_digest_sha256 != after.rules_digest_sha256,
        },
        "totals": _sides(_totals(before), _totals(after)),
        "labels": labels,
        "samples": samples,
        "rules": rules,
        "rules_cited": _cited(before, after, labels, samples, rules),
        "limitations": [*COMPARE_LIMITATIONS, COMPARE_ATTRIBUTION],
    }


# --- Entradas y avisos -----------------------------------------------------------------------


def _inputs(r: ReportData) -> Json:
    return {
        "report_digest_sha256": r.digest_sha256,
        "schema_version": r.schema_version,
        "tool_version": r.tool_version,
        "engine": r.engine,
        "reader": r.reader,
        "versions": r.versions,
        "provisional": r.provisional,
        "rules_digest_sha256": r.rules_digest_sha256,
        "samples_digest_sha256": r.samples_digest_sha256,
        "labels_status": r.labels_status,
        "labels_digest_sha256": r.labels_digest_sha256,
        "labels_dataset_commit": r.labels_dataset_commit,
        "declared_meta": {k: r.declared_meta[k] for k in META_KEYS if k in r.declared_meta},
    }


def _common(before: ReportData, after: ReportData) -> list[tuple[SampleRow, SampleRow]]:
    return [(s, after.samples[p]) for p, s in before.samples.items() if p in after.samples]


def _dataset_commits(r: ReportData) -> list[str]:
    found = {r.labels_dataset_commit, r.declared_meta.get("dataset_commit")}
    return sorted(c.lower() for c in found if c is not None)


def _warnings(before: ReportData, after: ReportData, changed: bool) -> list[Json]:
    out: list[Json] = []

    def add(code: str, b: object, a: object) -> None:
        out.append({"code": code, "message": WARNINGS[code], **_sides(b, a)})

    def differ(code: str, get: Callable[[ReportData], object]) -> None:
        if get(before) != get(after):
            add(code, get(before), get(after))

    differ("esquema", lambda r: r.schema_version)
    differ("herramienta", lambda r: r.tool_version)
    differ("motor", lambda r: r.engine)
    differ("lector", lambda r: r.reader)
    names = sorted(
        k
        for k in {*before.versions, *after.versions}
        if before.versions.get(k) != after.versions.get(k)
    )
    if names:
        add(
            "versiones",
            {k: before.versions.get(k) for k in names},
            {k: after.versions.get(k) for k in names},
        )
    if (
        before.samples.keys() != after.samples.keys()
        or before.samples_digest_sha256 != after.samples_digest_sha256
    ):
        common = len(before.samples.keys() & after.samples.keys())
        add(
            "muestras",
            {"samples": len(before.samples), "only_here": len(before.samples) - common},
            {"samples": len(after.samples), "only_here": len(after.samples) - common},
        )
    # Un informe puede no declarar el commit: solo hay conflicto si los dos dan alguno.
    commits = _dataset_commits(before), _dataset_commits(after)
    if all(commits) and set(commits[0]) != set(commits[1]):
        add("conjunto", *commits)
    pairs = _common(before, after)
    if any(_reading(b) != _reading(a) for b, a in pairs):
        paths = [(b, a) for b, a in pairs if _reading(b) != _reading(a)]
        add(
            "lectura",
            {"samples": len(paths), "events": sum(b.events for b, _ in paths)},
            {"samples": len(paths), "events": sum(a.events for _, a in paths)},
        )

    relabelled = sum(b.keys != a.keys for b, a in pairs)
    if relabelled or _label_file(before) != _label_file(after):
        add(
            "etiquetas",
            {**_label_file(before), "relabelled": relabelled},
            {**_label_file(after), "relabelled": relabelled},
        )
    differ(
        "equivalencias",
        lambda r: (
            None
            if r.tactic_equivalences is None
            else {k: list(v) for k, v in r.tactic_equivalences.items()}
        ),
    )
    if changed and not out and before.rules_digest_sha256 == after.rules_digest_sha256:
        add("sin_explicar", None, None)
    return out


def _reading(s: SampleRow) -> tuple[int, int, str | None]:
    return s.events, s.records_skipped, s.error


def _label_file(r: ReportData) -> Json:
    return {"status": r.labels_status, "digest_sha256": r.labels_digest_sha256}


def _totals(r: ReportData) -> Json:
    out: Json = {
        "samples": len(r.samples),
        "samples_labelled": sum(bool(s.keys) for s in r.samples.values()),
        "samples_errored": sum(s.error is not None for s in r.samples.values()),
        "samples_detected": len(r.detected),
        "fired_pairs": sum(len(s.fired) for s in r.samples.values()),
        "rules_evaluated": len(r.rules),
        "rules_excluded": len(r.excluded),
        "rules_fired": sum(x.fired_samples > 0 for x in r.rules.values()),
    }
    for kind, plural in (("technique", "techniques"), ("tactic", "tactics")):
        rows = [row for (k, _), row in r.labels.items() if k == kind]
        out[f"{plural}_total"] = len(rows)
        out[f"{plural}_detected"] = sum(row.samples_detected > 0 for row in rows)
    return out


# --- Etiquetas y muestras --------------------------------------------------------------------


def _cause(path: str, before: ReportData, after: ReportData) -> str:
    """Qué cambió en la muestra; `disparo` si ella sigue igual y cambian las reglas que la dan."""
    b, a = before.samples.get(path), after.samples.get(path)
    if b is None or a is None:
        return "muestra"
    if b.keys != a.keys:
        return "etiqueta"
    if b.error is not None or a.error is not None:
        return "error"
    return "disparo"


def _elsewhere(rule_id: str, path: str, other: ReportData) -> str:
    """Qué pasa en el otro informe con una regla que en este detecta la muestra."""
    sample = other.samples.get(path)
    if sample is None:
        return "muestra_ausente"
    if rule_id not in other.rules:
        return "excluida" if rule_id in other.excluded_ids else "ausente"
    if sample.error is not None:
        return "muestra_con_error"
    return "dispara_sin_acierto" if rule_id in sample.fired else "no_dispara"


def _label_changes(before: ReportData, after: ReportData) -> list[Json]:
    found_b, found_a = _by_label(before), _by_label(after)
    moved = {*before.detected, *after.detected}
    causes = {p: _cause(p, before, after) for p in moved}

    def entries(
        key: LabelKey, paths: Iterable[str], here: ReportData, other: ReportData
    ) -> list[Json]:
        return [
            {
                "path": p,
                "cause": causes[p],
                "rules": [
                    {"rule_id": r, "other_report": _elsewhere(r, p, other)}
                    for r in sorted(here.detected[p][key])
                ],
            }
            for p in sorted(paths)
        ]

    out: list[Json] = []
    order = {kind: n for n, kind in enumerate(KINDS)}
    for key in sorted({*before.labels, *after.labels}, key=lambda k: (order[k[0]], k[1])):
        b, a = before.labels.get(key), after.labels.get(key)
        in_b, in_a = found_b.get(key, set()), found_a.get(key, set())
        row: Json = {"kind": key[0], "label": key[1]}
        for name in ("samples", "samples_errored", "samples_detected", "rules_available"):
            # null: ninguna muestra de ese informe lleva la etiqueta.
            row[name] = _sides(getattr(b, name) if b else None, getattr(a, name) if a else None)
        row["gained"] = entries(key, in_a - in_b, after, before)
        row["lost"] = entries(key, in_b - in_a, before, after)
        if in_a != in_b or any(
            isinstance(v, dict) and v["before"] != v["after"] for v in row.values()
        ):
            out.append(row)
    return out


def _by_label(r: ReportData) -> dict[LabelKey, set[str]]:
    out: dict[LabelKey, set[str]] = {}
    for path, by_label in r.detected.items():
        for key in by_label:
            out.setdefault(key, set()).add(path)
    return out


def _detection(before: ReportData, after: ReportData, labels: list[Json]) -> dict[str, list[str]]:
    """Muestras que ganan o pierden detección.

    Una muestra la pierde si estaba detectada y ya no lo está con ninguna etiqueta (también si ya
    no está en el informe), o si deja de estarlo en una etiqueta que conserva. Cambiar de etiqueta
    y seguir detectada no es perderla. Ganarla es lo mismo al revés.
    """

    kept = {b.path: {*b.keys} & {*a.keys} for b, a in _common(before, after)}
    out = {
        "gained": after.detected.keys() - before.detected.keys(),
        "lost": before.detected.keys() - after.detected.keys(),
    }
    for row in labels:
        key = (row["kind"], row["label"])
        for name, paths in out.items():
            paths |= {e["path"] for e in row[name] if key in kept.get(e["path"], ())}
    return {name: sorted(paths) for name, paths in out.items()}


def _sample_changes(
    before: ReportData, after: ReportData, detection: Mapping[str, list[str]]
) -> Json:
    pairs = _common(before, after)

    def only(here: ReportData, other: ReportData) -> list[Json]:
        return [
            {
                "path": p,
                "labels": [label for _, label in s.keys],
                "detected": p in here.detected,
                "fired_rules": len(s.fired),
            }
            for p, s in here.samples.items()
            if p not in other.samples
        ]

    return {
        "detection_gained": detection["gained"],
        "detection_lost": detection["lost"],
        "added": only(after, before),
        "removed": only(before, after),
        "relabelled": [
            {
                "path": b.path,
                "labels": _sides([k[1] for k in b.keys], [k[1] for k in a.keys]),
                "detected": _sides(b.path in before.detected, a.path in after.detected),
            }
            for b, a in pairs
            if b.keys != a.keys
        ],
        "read_differently": [
            {
                "path": b.path,
                "events": _sides(b.events, a.events),
                "records_skipped": _sides(b.records_skipped, a.records_skipped),
                "error": _sides(b.error, a.error),
            }
            for b, a in pairs
            if _reading(b) != _reading(a)
        ],
        "firings": [
            {"path": b.path, "gained": sorted(a.fired - b.fired), "lost": sorted(b.fired - a.fired)}
            for b, a in pairs
            if a.fired != b.fired
        ],
    }


# --- Reglas ----------------------------------------------------------------------------------

RulePair = tuple[Rule | None, Rule | None]


def _has_id(rule: Rule) -> bool:
    """El motor usa la ruta como id de una regla excluida que no trae el suyo."""
    return rule.reason is None or rule.rule_id != rule.source


def _match_rules(before: ReportData, after: ReportData) -> list[RulePair]:
    """Empareja las reglas de los dos informes: por id y, si a alguna le falta, por ruta.

    Los ids de las excluidas pueden repetirse (`id_duplicado`): se empareja primero por id y ruta,
    y un id o una ruta sueltos solo emparejan si son únicos en los dos lados. Si una evaluada solo
    queda en el otro lado como excluida repetida, se empareja con la primera por ruta.
    """
    pairs: list[RulePair] = [
        (rule, after.rules[i]) for i, rule in before.rules.items() if i in after.rules
    ]
    left = [r for i, r in before.rules.items() if i not in after.rules] + list(before.excluded)
    right = [r for i, r in after.rules.items() if i not in before.rules] + list(after.excluded)

    keys: list[Callable[[Rule], object]] = [
        lambda r: (r.rule_id, r.source),
        lambda r: r.rule_id,
        lambda r: r.source,
    ]
    used_l: set[int]
    used_r: set[int]
    for n, key in enumerate(keys):
        index_l, index_r = _unique_by(left, key), _unique_by(right, key)
        used_l, used_r = set(), set()
        for value, i in index_l.items():
            j = index_r.get(value)
            if j is None or value is None:
                continue
            # Misma ruta con dos ids distintos: una regla sustituye a otra, no es la misma.
            if n == 2 and _has_id(left[i]) and _has_id(right[j]):
                continue
            pairs.append((left[i], right[j]))
            used_l.add(i)
            used_r.add(j)
        left = [r for i, r in enumerate(left) if i not in used_l]
        right = [r for j, r in enumerate(right) if j not in used_r]
    gone = _first_excluded(left, right)
    back = _first_excluded(right, left)
    pairs += [(left[i], right[j]) for i, j in gone.items()]
    pairs += [(left[i], right[j]) for j, i in back.items()]
    used_l, used_r = {*gone, *back.values()}, {*back, *gone.values()}
    left = [r for i, r in enumerate(left) if i not in used_l]
    right = [r for j, r in enumerate(right) if j not in used_r]
    pairs += [(r, None) for r in left]
    pairs += [(None, r) for r in right]
    return pairs


def _first_excluded(rules: list[Rule], others: list[Rule]) -> dict[int, int]:
    """{evaluada de `rules`: primera excluida de `others` con su id}, por posiciones."""
    first: dict[str, int] = {}
    for j in sorted(range(len(others)), key=lambda j: others[j].source or ""):
        if others[j].reason is not None:
            first.setdefault(others[j].rule_id, j)
    return {
        i: first[r.rule_id] for i, r in enumerate(rules) if r.reason is None and r.rule_id in first
    }


def _unique_by(rules: list[Rule], key: Callable[[Rule], object]) -> dict[object, int]:
    counts = Counter(key(r) for r in rules)
    return {key(r): i for i, r in enumerate(rules) if counts[key(r)] == 1}


def _order(row: Json) -> tuple[str, str]:
    return row["rule_id"], row["source"] or ""


def _firings(r: ReportData) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for path, s in r.samples.items():
        for rule_id in s.fired:
            out.setdefault(rule_id, set()).add(path)
    return out


def _hit_samples(r: ReportData) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for path, by_label in r.detected.items():
        for rule_id in frozenset[str]().union(*by_label.values()):
            out.setdefault(rule_id, set()).add(path)
    return out


def _rule_changes(before: ReportData, after: ReportData, pairs: list[RulePair]) -> Json:
    fired_b, fired_a = _firings(before), _firings(after)
    hits_b, hits_a = _hit_samples(before), _hit_samples(after)
    out: dict[str, list[Json]] = {
        name: []
        for name in (
            "added",
            "removed",
            "became_evaluated",
            "became_excluded",
            "exclusion_reason_changed",
            "changed",
        )
    }
    deltas: list[int] = []
    for b, a in pairs:
        shown = a or b
        assert shown is not None
        row: Json = {"rule_id": shown.rule_id, "source": shown.source}
        if b is None or a is None:
            out["added" if b is None else "removed"].append(
                {**row, "excluded_reason": shown.reason, "counts": _rule_counts(shown)}
            )
        elif b.reason is None and a.reason is None:
            if b.off_target_opportunities != a.off_target_opportunities:
                deltas.append(a.off_target_opportunities - b.off_target_opportunities)
            was, now = fired_b.get(b.rule_id, set()), fired_a.get(a.rule_id, set())
            if (
                _rule_counts(b) != _rule_counts(a)
                or was != now
                or hits_b.get(b.rule_id) != hits_a.get(a.rule_id)
                # Un informe anterior al esquema 2.2 no trae las etiquetas: no se sabe si cambian.
                or (None not in (b.labels, a.labels) and b.labels != a.labels)
            ):
                row |= {
                    "counts": _sides(_rule_counts(b), _rule_counts(a)),
                    "off_target_opportunities": _sides(
                        b.off_target_opportunities, a.off_target_opportunities
                    ),
                    "labels": _sides(_opt_list(b.labels), _opt_list(a.labels)),
                    "samples_gained": sorted(now - was),
                    "samples_lost": sorted(was - now),
                }
                out["changed"].append(row)
        elif b.reason != a.reason:
            name = (
                "became_evaluated"
                if a.reason is None
                else "became_excluded"
                if b.reason is None
                else "exclusion_reason_changed"
            )
            row["excluded_reason"] = _sides(b.reason, a.reason)
            row["counts"] = _sides(_rule_counts(b), _rule_counts(a))
            out[name].append(row)
    return {
        **{name: sorted(rows, key=_order) for name, rows in out.items()},
        # Cambian en muchas reglas a la vez si cambian las etiquetas: solo se resumen.
        "off_target_opportunities_changed": {
            "rules": len(deltas),
            "min_delta": min(deltas, default=0),
            "max_delta": max(deltas, default=0),
        },
    }


def _any_rule_change(rules: Json) -> bool:
    return any(rows for rows in rules.values() if isinstance(rows, list)) or bool(
        rules["off_target_opportunities_changed"]["rules"]
    )


def _opt_list(labels: tuple[str, ...] | None) -> list[str] | None:
    return None if labels is None else list(labels)


def _rule_counts(rule: Rule) -> Json | None:
    if rule.reason is not None:  # una regla excluida no se evalúa: no tiene cifras
        return None
    return {
        "hits": rule.hits,
        "off_target": rule.off_target,
        "unscored": rule.unscored,
        "fired_samples": rule.fired_samples,
    }


def _cited(
    before: ReportData, after: ReportData, labels: list[Json], samples: Json, rules: Json
) -> list[Json]:
    """Atribución (decisión 31) de toda regla citada, una vez; manda el informe «después»."""
    evaluated = {**before.rules, **after.rules}
    ids = {
        r["rule_id"] for row in labels for e in (*row["gained"], *row["lost"]) for r in e["rules"]
    }
    ids |= {i for row in samples["firings"] for i in (*row["gained"], *row["lost"])}
    found = {(i, evaluated[i].source): evaluated[i] for i in ids}
    known: dict[tuple[str, str | None], Rule] = {}
    for r in (before, after):
        # Las evaluadas al final: traen título, y las excluidas no.
        known |= {(x.rule_id, x.source): x for x in r.excluded}
    for r in (before, after):
        known |= {(x.rule_id, x.source): x for x in r.rules.values()}
    for rows in rules.values():
        if isinstance(rows, list):
            for row in rows:
                key = (row["rule_id"], row["source"])
                found[key] = known[key]
    return sorted(
        (
            {
                "rule_id": x.rule_id,
                "source": x.source,
                "title": x.title,
                "author": x.author,
                "author_email_omitted": x.author_email_omitted,
                "url": x.url,
            }
            for x in found.values()
        ),
        key=_order,
    )
