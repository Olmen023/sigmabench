"""Pruebas de propiedades con la biblioteca estándar (decisión 41a).

`random.Random` con semilla fija y de cientos a pocos miles de casos por propiedad: sin
hypothesis, sin dependencias nuevas y reproducibles. Una propiedad que falla indica un caso
concreto en el mensaje (la semilla ya es fija, basta con repetir la prueba).
"""

from __future__ import annotations

import json
import random
from dataclasses import replace
from pathlib import Path
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.types import SigmaString

from sigmabench.labeling import TACTICS, labels_from_path, normalize_tactic, normalize_technique
from sigmabench.metrics import compute
from sigmabench.models import EMAIL_RE, Event, RuleInfo, Sample, clean_author
from sigmabench.report import build_report, to_json
from sigmabench.runner import RunResult, SampleResult
from sigmabench.sigma_eval import Predicate, compile_condition, compile_leaf

# ---------------------------------------------------------------------------------------------
# Evaluador
# ---------------------------------------------------------------------------------------------

# Sin `*`, `?` ni `\` (comodines y escape de Sigma); con mayúsculas, acentos, caracteres cuyo
# plegado cambia la longitud («İ» -> «i̇») y las tres sigmas («Σσς»).
_ALPHABET = "aAbBcC019 _.-xXzZáÁßİıΣσς"
# `prefix*suffix` y `*a*b*` (comodines en medio) van por el camino de expresión regular del
# evaluador; los otros cuatro por atajos de `str`. Los dos caminos deben plegar igual.
_MODIFIERS = ("eq", "contains", "startswith", "endswith", "prefix*suffix", "*a*b*")
_FIELDS = ("F", "G")


def _word(rng: random.Random, low: int, high: int) -> str:
    return "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(low, high)))


def _swap_case(rng: random.Random, text: str) -> str:
    return "".join(c.swapcase() if rng.random() < 0.5 else c for c in text)


def _halves(needle: str) -> tuple[str, str]:
    k = len(needle) // 2
    return needle[:k], needle[k:]


def _node(field: str, modifier: str, needle: str) -> ConditionFieldEqualsValueExpression:
    a, b = _halves(needle)
    pattern = {
        "eq": needle,
        "contains": f"*{needle}*",
        "startswith": f"{needle}*",
        "endswith": f"*{needle}",
        "prefix*suffix": f"{a}*{b}",
        "*a*b*": f"*{a}*{b}*",
    }[modifier]
    return ConditionFieldEqualsValueExpression(field, SigmaString(pattern))


def _ref_fold(text: str) -> str:
    """La regla documentada, escrita aparte: cada carácter por separado con `lower`; si eso lo
    alarga se deja igual; la sigma final es sigma. (Una referencia con `str.lower` de cadena
    entera heredaría su dependencia del contexto.)"""
    out = []
    for c in text:
        low = c.lower()
        out.append(c if len(low) > 1 else {"ς": "σ"}.get(low, low))
    return "".join(out)


def _ref_text(modifier: str, needle: str, text: str) -> bool:
    t, n = _ref_fold(text), _ref_fold(needle)
    if modifier == "eq":
        return t == n
    if modifier == "contains":
        return n in t
    if modifier == "startswith":
        return t.startswith(n)
    if modifier == "endswith":
        return t.endswith(n)
    a, b = (_ref_fold(h) for h in _halves(needle))
    if modifier == "prefix*suffix":
        return len(t) >= len(a) + len(b) and t.startswith(a) and t.endswith(b)
    i = t.find(a)
    return i >= 0 and t.find(b, i + len(a)) >= 0


def _ref_leaf(field: str, modifier: str, needle: str, event: Event) -> bool:
    if field not in event:
        return False
    value = event[field]
    items = value if isinstance(value, list) else [value]
    return any(_ref_text(modifier, needle, str(v)) for v in items)


def _event_value(rng: random.Random, needle: str) -> Any:
    """Valores que a menudo casan: la aguja con otras mayúsculas, con relleno o recortada."""
    kind = rng.random()
    if kind < 0.35:
        return _swap_case(rng, needle)
    if kind < 0.6:
        return _word(rng, 0, 3) + _swap_case(rng, needle) + _word(rng, 0, 3)
    if kind < 0.7:
        return rng.randint(0, 99)
    if kind < 0.85:
        return [_word(rng, 0, 4), _swap_case(rng, needle), _word(rng, 0, 4)][: rng.randint(0, 3)]
    return _word(rng, 0, 8)


def _event(rng: random.Random, needles: dict[str, str]) -> Event:
    return {f: _event_value(rng, n) for f, n in needles.items() if rng.random() < 0.9}


def test_modificadores_de_texto_equivalen_a_la_referencia_directa() -> None:
    rng = random.Random(41_001)
    for _ in range(2500):
        modifier = rng.choice(_MODIFIERS)
        needle = _word(rng, 1, 5)
        pred = compile_leaf("F", _node("F", modifier, needle).value)
        event = _event(rng, {"F": needle})
        assert pred(event) == _ref_leaf("F", modifier, needle, event), (modifier, needle, event)


# Árbol de condición: ("leaf", campo, modificador, aguja) | ("not", t) | ("and"|"or", [t, ...]).
Tree = tuple[Any, ...]


def _tree(rng: random.Random, depth: int) -> Tree:
    if depth == 0 or rng.random() < 0.3:
        return ("leaf", rng.choice(_FIELDS), rng.choice(_MODIFIERS), _word(rng, 1, 3))
    if rng.random() < 0.25:
        return ("not", _tree(rng, depth - 1))
    return (
        rng.choice(("and", "or")),
        [_tree(rng, depth - 1) for _ in range(rng.randint(1, 3))],
    )


def _build(tree: Tree) -> Any:
    if tree[0] == "leaf":
        return _node(tree[1], tree[2], tree[3])
    if tree[0] == "not":
        return ConditionNOT([_build(tree[1])])
    cls = ConditionAND if tree[0] == "and" else ConditionOR
    return cls([_build(t) for t in tree[1]])


def _ref(tree: Tree, event: Event) -> bool:
    if tree[0] == "leaf":
        return _ref_leaf(tree[1], tree[2], tree[3], event)
    if tree[0] == "not":
        return not _ref(tree[1], event)
    results = (_ref(t, event) for t in tree[1])
    return all(results) if tree[0] == "and" else any(results)


def _needles(tree: Tree) -> list[str]:
    if tree[0] == "leaf":
        return [tree[3]]
    return _needles(tree[1]) if tree[0] == "not" else [n for t in tree[1] for n in _needles(t)]


def _events_for(rng: random.Random, tree: Tree, count: int) -> list[Event]:
    needles = _needles(tree)
    return [_event(rng, {f: rng.choice(needles) for f in _FIELDS}) for _ in range(count)]


def _same(a: Predicate, b: Predicate, events: list[Event]) -> bool:
    return all(a(e) == b(e) for e in events)


def test_condicion_compilada_equivale_a_la_referencia() -> None:
    rng = random.Random(41_002)
    for _ in range(600):
        tree = _tree(rng, 3)
        pred = compile_condition(_build(tree))
        for event in _events_for(rng, tree, 6):
            assert pred(event) == _ref(tree, event), (tree, event)


def test_doble_negacion_es_la_identidad() -> None:
    rng = random.Random(41_003)
    for _ in range(600):
        tree = _tree(rng, 2)
        plain = compile_condition(_build(tree))
        double = compile_condition(_build(("not", ("not", tree))))
        assert _same(plain, double, _events_for(rng, tree, 6)), tree


def test_de_morgan_para_and_y_or() -> None:
    rng = random.Random(41_004)
    for _ in range(600):
        args = [_tree(rng, 2) for _ in range(rng.randint(1, 3))]
        events = _events_for(rng, ("and", args), 6)
        for op, dual in (("and", "or"), ("or", "and")):
            lhs = compile_condition(_build(("not", (op, args))))
            rhs = compile_condition(_build((dual, [("not", t) for t in args])))
            assert _same(lhs, rhs, events), (op, args)


def test_el_orden_de_una_lista_and_or_no_cambia_el_resultado() -> None:
    rng = random.Random(41_005)
    for _ in range(600):
        op = rng.choice(("and", "or"))
        args = [_tree(rng, 2) for _ in range(rng.randint(2, 4))]
        shuffled = list(args)
        rng.shuffle(shuffled)
        a = compile_condition(_build((op, args)))
        b = compile_condition(_build((op, shuffled)))
        assert _same(a, b, _events_for(rng, (op, args), 6)), (op, args)


# ---------------------------------------------------------------------------------------------
# clean_author
# ---------------------------------------------------------------------------------------------

_AUTHOR_TOKENS = (
    "Ana", "Beto", "ana@ejemplo.org", "<beto@ejemplo.org>", "mailto:c@ejemplo.org",
    "x+y@sub.ejemplo.org", "@alias", "(@alias)", "(", ")", "[", "]", "<", ">", ",", ";",
    "/", "-", ".", "@", "ejemplo.org", "\t", "\n", "  ", "x@", "u@mailto:",
    "x@<a@ejemplo.org>ejemplo.org", "x@(a@ejemplo.org)ejemplo.org",
)  # fmt: skip


def _author(rng: random.Random) -> str:
    glue = ("", " ", " ", ", ")
    return "".join(rng.choice(_AUTHOR_TOKENS) + rng.choice(glue) for _ in range(rng.randint(0, 9)))


def test_clean_author_no_empalma_un_correo_al_quitar_otro() -> None:
    # Quitar `<a@ejemplo.org>` de `x@<a@ejemplo.org>ejemplo.org` junta `x@` con `ejemplo.org`.
    # Casos simples en test_integracion; aquí, el tope de pasadas con 100 niveles anidados.
    raw = "x@<" * 100 + "a@ejemplo.org" + ">ejemplo.org" * 100
    out, removed = clean_author(raw)
    assert removed
    assert out is None or EMAIL_RE.search(out) is None, out


def test_clean_author_sin_correo_devuelve_la_entrada_intacta() -> None:
    rng = random.Random(41_006)
    seen = 0
    for _ in range(3000):
        raw = _author(rng)
        out, removed = clean_author(raw)
        assert removed == (EMAIL_RE.search(raw) is not None), raw
        if not removed:
            seen += 1
            assert out == raw
    assert seen > 100  # la propiedad se ejerce de verdad


def test_clean_author_nunca_deja_un_correo() -> None:
    rng = random.Random(41_007)
    for _ in range(3000):
        raw = _author(rng)
        out, _removed = clean_author(raw)
        if out is None:
            continue
        assert EMAIL_RE.search(out) is None, (raw, out)
        assert clean_author(out) == (out, False), (raw, out)


def test_clean_author_solo_crece_por_los_espacios_tras_separador() -> None:
    rng = random.Random(41_008)
    for _ in range(3000):
        raw = _author(rng)
        out, _removed = clean_author(raw)
        assert out is None or len(out) <= len(raw) + raw.count(",") + raw.count(";"), (raw, out)


# ---------------------------------------------------------------------------------------------
# Métricas e informe
# ---------------------------------------------------------------------------------------------

_TECHNIQUES = ("T1059", "T1059.001", "T1059.003", "T1070", "T1070.001", "T1218.011")
_TACTIC_POOL = ("execution", "defense-evasion", "stealth", "defense-impairment", "discovery")
_VARIANT_SETS: tuple[tuple[str, ...] | None, ...] = (None, ("A",), ("A", "B"))
_STATUSES = (None, "stable", "test", "experimental")


def _subset(rng: random.Random, pool: tuple[str, ...], chance: float) -> frozenset[str]:
    return frozenset(x for x in pool if rng.random() < chance)


def _random_run(rng: random.Random) -> RunResult:
    variants_reported = rng.random() < 0.5
    rules = [
        RuleInfo(
            rule_id=f"r{i:03d}",
            title=f"Regla {i}",
            techniques=_subset(rng, _TECHNIQUES, 0.25),
            tactics=_subset(rng, _TACTIC_POOL, 0.25),
            source=f"rules/{rng.choice(['a', 'b'])}/r{i:03d}.yml",
            status=rng.choice(_STATUSES),
            level=rng.choice((None, "low", "high")),
            origin=rng.choice((None, "rules", "rules-emerging")),
            variants=rng.choice(_VARIANT_SETS) if variants_reported else None,
        )
        for i in range(rng.randint(0, 8))
    ]
    samples: list[SampleResult] = []
    for j in range(rng.randint(0, 10)):
        sample = Sample(
            f"dir{rng.randint(0, 2)}/m{j:03d}.json",
            Path(f"m{j:03d}.json"),
            _subset(rng, _TECHNIQUES, 0.3),
            _subset(rng, _TACTIC_POOL, 0.3),
        )
        fired = {r.rule_id: rng.randint(1, 5) for r in rules if rng.random() < 0.4}
        variant_fired = (
            {v: {k: n for k, n in fired.items() if rng.random() < 0.7} for v in ("A", "B")}
            if variants_reported
            else None
        )
        failed = rng.random() < 0.15
        samples.append(
            SampleResult(
                sample,
                0 if failed else rng.randint(0, 50),
                {} if failed else fired,
                error="ValueError: roto" if failed else None,
                records_skipped=rng.choice((0, 0, 3)),
                variant_fired=None if failed else variant_fired,
            )
        )
    return RunResult(rules=rules, samples=samples, variants_reported=variants_reported)


def _report(run: RunResult) -> dict[str, Any]:
    return build_report(
        run,
        compute(run),
        engine="toy",
        reader="json",
        rules_digest="0" * 64,
        samples_digest="1" * 64,
        sidecar=None,
    )


def test_tasas_en_rango_y_fuera_de_blanco_acotado() -> None:
    rng = random.Random(41_009)
    rates_seen = 0
    for _ in range(700):
        report = _report(_random_run(rng))
        summary = report["summary"]
        for key in ("technique_detection_rate", "tactic_detection_rate"):
            rate = summary[key]
            assert rate is None or 0.0 <= rate <= 1.0, (key, rate)
            rates_seen += rate is not None
        for rule in report["rules"]:
            rate = rule["off_target_rate"]
            assert rate is None or 0.0 <= rate <= 1.0, rule
            assert (rate is None) == (rule["off_target_opportunities"] == 0), rule
            assert rule["off_target"] <= rule["off_target_opportunities"], rule
            assert rule["off_target"] + rule["hits"] + rule["unscored"] == rule["fired_samples"]
        assert summary["techniques_detected"] <= summary["techniques_total"]
        assert summary["tactics_detected"] <= summary["tactics_total"]
    assert rates_seen > 100


def _canonical(report: dict[str, Any]) -> str:
    """JSON con las dos listas que siguen el orden de las muestras ordenadas por ruta.

    El orden de las muestras lo fija `discover_samples` (por ruta), no el informe: el informe
    conserva el de la ejecución. El resto debe ser independiente de él.
    """
    report = json.loads(to_json(report))
    report["samples"].sort(key=lambda s: s["path"])
    report["summary"]["samples_partial"].sort()
    return to_json(report)


def test_permutar_muestras_o_reglas_no_cambia_el_informe() -> None:
    rng = random.Random(41_010)
    for _ in range(500):
        run = _random_run(rng)
        baseline = _canonical(_report(run))
        samples, rules = list(run.samples), list(run.rules)
        rng.shuffle(samples)
        rng.shuffle(rules)
        shuffled = replace(run, samples=samples, rules=rules)
        assert _canonical(_report(shuffled)) == baseline


def test_el_orden_de_las_reglas_no_toca_ni_un_byte_del_informe() -> None:
    """Las reglas se ordenan por id en `compute`: aquí no hace falta normalizar nada."""
    rng = random.Random(41_011)
    for _ in range(500):
        run = _random_run(rng)
        rules = list(run.rules)
        rng.shuffle(rules)
        assert to_json(_report(replace(run, rules=rules))) == to_json(_report(run))


def test_el_orden_de_las_muestras_solo_mueve_las_listas_por_muestra() -> None:
    rng = random.Random(41_012)
    for _ in range(300):
        run = _random_run(rng)
        samples = list(reversed(run.samples))
        a = json.loads(to_json(_report(run)))
        b = json.loads(to_json(_report(replace(run, samples=samples))))
        assert [s["path"] for s in b["samples"]] == [s["path"] for s in reversed(a["samples"])]
        for doc in (a, b):
            del doc["samples"]
            del doc["summary"]["samples_partial"]
        assert a == b


# ---------------------------------------------------------------------------------------------
# Etiquetado
# ---------------------------------------------------------------------------------------------

_TECH_NOISE = "tT0123456789. \tabx-_"


def _tech_candidate(rng: random.Random) -> tuple[str, str | None]:
    """(texto, ID esperado). El ruido no tiene esperado conocido (puede ser válido por azar)."""
    if rng.random() < 0.5:
        digits = f"{rng.randint(0, 9999):04d}"
        sub = f".{rng.randint(0, 999):03d}" if rng.random() < 0.5 else ""
        pad = rng.choice(("", " ", "\t")), rng.choice(("", " "))
        return pad[0] + rng.choice("tT") + digits + sub + pad[1], f"T{digits}{sub}"
    return "".join(rng.choice(_TECH_NOISE) for _ in range(rng.randint(0, 9))), None


def test_normalizar_tecnica_es_idempotente_y_mayuscula() -> None:
    rng = random.Random(41_013)
    valid = 0
    for _ in range(3000):
        raw, expected = _tech_candidate(rng)
        once = normalize_technique(raw)
        if expected is not None:
            assert once == expected, raw
        if once is None:
            continue
        valid += 1
        assert once == once.upper() and once == once.strip()
        assert normalize_technique(once) == once
    assert valid > 500


def test_normalizar_tactica_es_idempotente() -> None:
    rng = random.Random(41_014)
    pool = sorted(TACTICS) + ["", "x", "defense evasion x", "t1059"]
    valid = 0
    for _ in range(3000):
        name = raw = rng.choice(pool)
        raw = "".join(rng.choice((c.upper(), c.lower())) for c in raw)
        raw = raw.replace("-", rng.choice(("-", " ", "_", "  ")))
        raw = rng.choice(("", " ", "\t")) + raw + rng.choice(("", " "))
        once = normalize_tactic(raw)
        if once is None:
            continue
        valid += 1
        assert name in TACTICS and once == name, (name, raw, once)
        assert normalize_tactic(once) == once
    assert valid > 1000


def test_etiquetas_de_la_ruta_son_las_que_se_pusieron_en_ella() -> None:
    # `labels_from_path` solo admite «/» (los separadores se normalizan antes, al descubrir las
    # muestras con `as_posix`): con «\» el nombre del directorio no se reconoce, así que no hay
    # propiedad que comprobar para ese separador.
    rng = random.Random(41_015)
    noise = ("datos", "dir", "x9", "muestras", "run")
    tactic_names = sorted(TACTICS)
    for _ in range(1500):
        parts: list[str] = []
        techniques: set[str] = set()
        tactics: set[str] = set()
        for _p in range(rng.randint(1, 5)):
            kind = rng.random()
            if kind < 0.35:
                name = rng.choice(tactic_names)
                tactics.add(name)
                shown = name.replace("-", rng.choice(("-", " ", "_")))
                parts.append("".join(rng.choice((c.upper(), c.lower())) for c in shown))
            elif kind < 0.7:
                num = f"{rng.randint(0, 9999):04d}"
                sub = f".{rng.randint(0, 999):03d}" if rng.random() < 0.5 else ""
                techniques.add(f"T{num}{sub}")
                parts.append(f"{rng.choice('tT')}{num}{sub}")
            elif kind < 0.8:
                # Dos IDs en una misma parte, unidos por `_` o `-`: cuentan los dos.
                ids = [f"T{rng.randint(0, 9999):04d}" for _ in range(2)]
                techniques.update(ids)
                parts.append(rng.choice("_-").join(ids))
            elif kind < 0.9:
                # Pegados a letras o dígitos no son IDs: `xT1059`, `T10590`.
                num = f"{rng.randint(0, 9999):04d}"
                parts.append(
                    rng.choice((f"x{rng.choice('tT')}{num}", f"T{num}{rng.randint(0, 9)}"))
                )
            else:
                parts.append(rng.choice(noise))
        parts.append("m.evtx")
        assert labels_from_path("/".join(parts)) == (
            frozenset(techniques),
            frozenset(tactics),
        ), parts
