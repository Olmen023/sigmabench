"""Métricas por etiqueta (técnica/táctica) y por regla. Definiciones en docs/diseno.md."""

from __future__ import annotations

from dataclasses import dataclass

from sigma_bench.labeling import rule_matches_sample, techniques_match
from sigma_bench.models import RuleInfo
from sigma_bench.runner import RunResult, SampleResult


@dataclass(frozen=True)
class LabelMetric:
    label: str
    kind: str  # "technique" | "tactic"
    samples: int  # incluye las muestras con error (cuentan como no detectadas)
    samples_errored: int
    samples_detected: int
    detected: bool
    rules_available: int  # reglas cargadas que declaran esta etiqueta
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


def _rule_hits_label(rule: RuleInfo, label: str, kind: str) -> bool:
    if kind == "technique":
        return any(techniques_match(r, label) for r in rule.techniques)
    return label in rule.tactics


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
            RuleMetric(rule.rule_id, rule.title, hits, off, unscored, fired, opportunities)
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
    )
