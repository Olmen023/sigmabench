"""Métricas por etiqueta (técnica/táctica) y por regla. Definiciones en docs/diseno.md."""

from __future__ import annotations

from dataclasses import dataclass

from sigmabench.labeling import rule_matches_sample, tactics_match, techniques_match
from sigmabench.models import RuleInfo
from sigmabench.runner import RunResult, SampleResult


@dataclass(frozen=True)
class LabelMetric:
    label: str
    kind: str  # "technique" | "tactic"
    samples: int  # incluye las muestras con error (cuentan como no detectadas)
    samples_errored: int
    samples_detected: int
    detected: bool
    rules_available: int  # reglas evaluadas que declaran esta etiqueta (o una táctica equivalente)
    detecting_rules: tuple[str, ...]


@dataclass(frozen=True)
class RuleMetric:
    rule_id: str
    title: str
    hits: int  # muestras con etiqueta coincidente donde dispara
    off_target: int  # muestras comparables con etiqueta NO coincidente donde dispara
    unscored: int  # disparos en muestras sin etiquetas comparables (no puntúan)
    fired_samples: int
    # Muestras sin error y etiquetadas donde la regla es comparable y la etiqueta NO coincide:
    # las ocasiones en que un disparo contaría como off_target. No es una tasa de FP.
    off_target_opportunities: int
    # {variante: {"samples": muestras, "events": eventos}} sobre las muestras sin error, si el
    # motor desglosa por variante; None si no (motor de juguete). Una variante que la regla no
    # tiene vale None.
    variants: dict[str, dict[str, int] | None] | None = None


# Variantes de pipeline que desglosa el informe (las del motor `pysigma-ast`).
VARIANT_NAMES: tuple[str, ...] = ("A", "B")

# Campos de `RuleInfo` por los que se desglosan las reglas evaluadas.
BREAKDOWN_FIELDS: tuple[str, ...] = ("origin", "status", "level")
NO_VALUE = "(sin valor)"  # clave del desglose cuando la regla no trae ese campo


@dataclass(frozen=True)
class Metrics:
    labels: list[LabelMetric]
    rules: list[RuleMetric]
    samples_total: int
    samples_labelled: int
    samples_unlabelled: int
    samples_errored: int
    technique_coverage: tuple[int, int]  # (detectadas, total)
    tactic_coverage: tuple[int, int]
    records_skipped: int = 0  # registros ilegibles saltados, sumados en todas las muestras
    # Muestras sin error con registros saltados (`records_skipped > 0`), por ruta.
    samples_partial: tuple[str, ...] = ()
    # {campo: {valor: {"rules", "rules_fired", "rules_with_hits"}}} de las reglas evaluadas.
    rules_breakdown: dict[str, dict[str, dict[str, int]]] | None = None


def _rule_hits_label(rule: RuleInfo, label: str, kind: str) -> bool:
    if kind == "technique":
        return any(techniques_match(r, label) for r in rule.techniques)
    return any(tactics_match(r, label) for r in rule.tactics)


def _label_metrics(
    results: list[SampleResult], rules: list[RuleInfo], kind: str
) -> list[LabelMetric]:
    by_label: dict[str, list[SampleResult]] = {}
    for r in results:
        labels = r.sample.techniques if kind == "technique" else r.sample.tactics
        for label in labels:
            by_label.setdefault(label, []).append(r)
    out: list[LabelMetric] = []
    for label in sorted(by_label):
        group = by_label[label]
        matching = [x for x in rules if _rule_hits_label(x, label, kind)]
        detected_samples = 0
        detecting: set[str] = set()
        for r in group:
            if r.error is not None:
                continue
            # Crédito solo si la regla declara la etiqueta Y es comparable y coincide con la
            # muestra (verdict True); una regla que declara T1 y T2 no puntúa una muestra de
            # otra técnica ni por la táctica compartida.
            hit = {
                x.rule_id
                for x in matching
                if x.rule_id in r.fired and rule_matches_sample(x, r.sample) is True
            }
            if hit:
                detected_samples += 1
                detecting |= hit
        out.append(
            LabelMetric(
                label,
                kind,
                len(group),
                sum(1 for r in group if r.error is not None),
                detected_samples,
                detected_samples > 0,
                len(matching),
                tuple(sorted(detecting)),
            )
        )
    return out


def compute(run: RunResult) -> Metrics:
    rules = sorted(run.rules, key=lambda r: r.rule_id)
    ok = [r for r in run.samples if r.error is None]
    labels = _label_metrics(run.samples, rules, "technique") + _label_metrics(
        run.samples, rules, "tactic"
    )

    rule_metrics: list[RuleMetric] = []
    for rule in rules:
        hits = off = unscored = fired = opportunities = 0
        for r in ok:
            verdict = rule_matches_sample(rule, r.sample) if r.sample.labelled else None
            if verdict is False:
                opportunities += 1
            if rule.rule_id not in r.fired:
                continue
            fired += 1
            if verdict is True:
                hits += 1
            elif verdict is False:
                off += 1
            else:
                unscored += 1
        rule_metrics.append(
            RuleMetric(
                rule.rule_id,
                rule.title,
                hits,
                off,
                unscored,
                fired,
                opportunities,
                _variants(rule, ok) if run.variants_reported else None,
            )
        )

    def cov(kind: str) -> tuple[int, int]:
        sel = [m for m in labels if m.kind == kind]
        return sum(1 for m in sel if m.detected), len(sel)

    return Metrics(
        labels=labels,
        rules=rule_metrics,
        samples_total=len(run.samples),
        samples_labelled=sum(1 for r in run.samples if r.sample.labelled),
        samples_unlabelled=sum(1 for r in run.samples if not r.sample.labelled),
        samples_errored=len(run.samples) - len(ok),
        technique_coverage=cov("technique"),
        tactic_coverage=cov("tactic"),
        records_skipped=sum(r.records_skipped for r in run.samples),
        samples_partial=tuple(r.sample.rel_path for r in ok if r.records_skipped > 0),
        rules_breakdown=_breakdown(rules, rule_metrics),
    )


def _variants(rule: RuleInfo, ok: list[SampleResult]) -> dict[str, dict[str, int] | None]:
    """Muestras y eventos en que dispara cada variante de la regla (muestras sin error).

    Una variante que la regla no tiene (p. ej. sin B) vale None, no `0/0`: así se distingue de
    una variante que existe y no dispara.
    """
    # Se parte de ceros: sin ninguna muestra válida la forma sigue siendo la documentada.
    counts = {v: {"samples": 0, "events": 0} for v in VARIANT_NAMES}
    for r in ok:
        for variant, by_rule in (r.variant_fired or {}).items():
            slot = counts.setdefault(variant, {"samples": 0, "events": 0})
            events = by_rule.get(rule.rule_id, 0)
            if events:
                slot["samples"] += 1
                slot["events"] += events
    own = rule.variants
    return {v: (c if own is None or v in own else None) for v, c in sorted(counts.items())}


@dataclass(frozen=True)
class BenignRuleMetric:
    """Regla que dispara en los registros benignos del usuario: recuentos, sin tasas."""

    rule_id: str
    files: int
    events: int
    # Como `RuleMetric.variants`, con {"files", "events"}.
    variants: dict[str, dict[str, int] | None] | None = None


def compute_benign(run: RunResult) -> list[BenignRuleMetric]:
    """Solo las reglas que disparan en algún fichero, por id. Las etiquetas no intervienen."""
    ok = [r for r in run.samples if r.error is None]
    out: list[BenignRuleMetric] = []
    for rule in sorted(run.rules, key=lambda r: r.rule_id):
        events = [r.fired[rule.rule_id] for r in ok if rule.rule_id in r.fired]
        if not events:
            continue
        variants = None
        if run.variants_reported:
            variants = {
                v: None if c is None else {"files": c["samples"], "events": c["events"]}
                for v, c in _variants(rule, ok).items()
            }
        out.append(BenignRuleMetric(rule.rule_id, len(events), sum(events), variants))
    return out


def _breakdown(
    rules: list[RuleInfo], rule_metrics: list[RuleMetric]
) -> dict[str, dict[str, dict[str, int]]]:
    """Reglas evaluadas por origen, status y level: cuántas hay, disparan y aciertan."""
    by_id = {m.rule_id: m for m in rule_metrics}
    out: dict[str, dict[str, dict[str, int]]] = {}
    for name in BREAKDOWN_FIELDS:
        table: dict[str, dict[str, int]] = {}
        for rule in rules:
            value = getattr(rule, name)
            row = table.setdefault(
                NO_VALUE if value is None else str(value),
                {"rules": 0, "rules_fired": 0, "rules_with_hits": 0},
            )
            m = by_id[rule.rule_id]
            row["rules"] += 1
            row["rules_fired"] += m.fired_samples > 0
            row["rules_with_hits"] += m.hits > 0
        out[name] = dict(sorted(table.items()))
    return out
