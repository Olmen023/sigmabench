from pathlib import Path

from sigmabench.labeling import discover_samples
from sigmabench.metrics import Metrics, compute
from sigmabench.models import RuleInfo, Sample
from sigmabench.runner import RunResult, SampleResult, run
from sigmabench.toy import JsonEventReader, ToyRuleEngine


def _run_dir(rules: Path, samples: Path) -> RunResult:
    engine, reader = ToyRuleEngine(), JsonEventReader()
    return run(
        engine, reader, engine.load_rules(rules), discover_samples(samples, reader.extensions)
    )


def test_label_metrics_detected_and_missed(metrics: Metrics) -> None:
    by = {(m.kind, m.label): m for m in metrics.labels}
    assert by[("technique", "T1059.001")].detected
    assert by[("technique", "T1059.001")].detecting_rules == ("toy-ps-enc",)
    assert by[("technique", "T1070.001")].detected
    miss = by[("technique", "T1218.011")]
    assert not miss.detected and miss.rules_available == 0
    assert by[("tactic", "defense-evasion")].samples == 2
    assert by[("tactic", "defense-evasion")].samples_detected == 1
    assert by[("tactic", "discovery")].detected
    assert metrics.technique_coverage == (2, 3)
    assert metrics.tactic_coverage == (3, 3)


def test_rule_metrics_off_target_is_not_counted_as_hit(metrics: Metrics) -> None:
    r = {m.rule_id: m for m in metrics.rules}
    # whoami dispara en: muestra T1059.001 (fuera de etiqueta), Discovery (acierto por
    # táctica) y Other/events.json (sin etiquetas: no puntúa).
    w = r["toy-whoami"]
    assert (w.hits, w.off_target, w.unscored, w.fired_samples) == (1, 1, 1, 3)
    # Oportunidades: muestras etiquetadas sin error donde la etiqueta NO coincide (T1070.001,
    # T1218.011 y T1059.001); Discovery coincide y Other/events.json no está etiquetada.
    assert w.off_target_opportunities == 3
    assert (r["toy-ps-enc"].hits, r["toy-ps-enc"].off_target) == (1, 0)
    assert r["toy-lsass"].fired_samples == 0
    assert r["toy-lsass"].off_target_opportunities == 4


def test_broken_sample_is_reported_and_excluded(metrics: Metrics, run_result: RunResult) -> None:
    assert metrics.samples_errored == 1
    assert metrics.samples_unlabelled == 2  # Other/broken.json y Other/events.json
    broken = next(s for s in run_result.samples if s.sample.rel_path == "Other/broken.json")
    assert broken.error is not None and broken.error.startswith("JSONDecodeError")


def test_label_with_only_errored_samples_stays_as_undetected(tmp_path: Path) -> None:
    rules, samples = tmp_path / "rules", tmp_path / "samples"
    (rules).mkdir()
    (samples / "Execution").mkdir(parents=True)
    (rules / "r.json").write_text(
        '{"id": "r", "tags": ["attack.execution"], "detection": {"EventID": 1}}', encoding="utf-8"
    )
    (samples / "Execution" / "roto.json").write_text("{ no es json", encoding="utf-8")
    m = compute(_run_dir(rules, samples))
    (label,) = m.labels
    assert (label.label, label.samples, label.samples_errored) == ("execution", 1, 1)
    assert not label.detected and label.rules_available == 1
    assert m.tactic_coverage == (0, 1)


def test_errored_samples_are_not_off_target_opportunities(tmp_path: Path) -> None:
    rules, samples = tmp_path / "rules", tmp_path / "samples"
    rules.mkdir()
    (samples / "Execution").mkdir(parents=True)
    (samples / "Discovery").mkdir()
    (rules / "r.json").write_text(
        '{"id": "r", "tags": ["attack.execution"], "detection": {"EventID": 1}}', encoding="utf-8"
    )
    # Regla de otra táctica que dispararía en la muestra rota si se pudiera leer.
    (rules / "o.json").write_text(
        '{"id": "o", "tags": ["attack.discovery"], "detection": {"EventID": 1}}', encoding="utf-8"
    )
    (samples / "Execution" / "roto.json").write_text("{ no es json", encoding="utf-8")
    m = compute(_run_dir(rules, samples))
    other = {r.rule_id: r for r in m.rules}["o"]
    assert other.off_target_opportunities == 0


def test_split_defense_evasion_tactics_count_and_detect(tmp_path: Path) -> None:
    # Decisión 26: reglas stealth / defense-impairment cuentan y puntúan en la muestra de
    # «Defense Evasion»; la regla defense-evasion antigua, en la de stealth; stealth e
    # impairment no se cruzan.
    rules, samples = tmp_path / "rules", tmp_path / "samples"
    rules.mkdir()
    for d in ("Defense Evasion", "Stealth", "Defense Impairment"):
        (samples / d).mkdir(parents=True)
        (samples / d / "e.json").write_text('[{"EventID": 1}]', encoding="utf-8")
    for rid, tag in (("s", "stealth"), ("i", "defense-impairment"), ("d", "defense-evasion")):
        (rules / f"{rid}.json").write_text(
            f'{{"id": "{rid}", "tags": ["attack.{tag}"], "detection": {{"EventID": 1}}}}',
            encoding="utf-8",
        )
    m = compute(_run_dir(rules, samples))
    by = {x.label: x for x in m.labels if x.kind == "tactic"}
    assert by["defense-evasion"].rules_available == 3
    assert by["defense-evasion"].detecting_rules == ("d", "i", "s")
    assert by["stealth"].rules_available == 2
    assert by["stealth"].detecting_rules == ("d", "s")
    assert by["defense-impairment"].detecting_rules == ("d", "i")
    r = {x.rule_id: x for x in m.rules}
    assert (r["s"].hits, r["s"].off_target) == (2, 1)  # off_target en Defense Impairment
    assert (r["d"].hits, r["d"].off_target) == (3, 0)


def test_rule_of_another_technique_gives_no_credit(tmp_path: Path) -> None:
    # La regla declara la táctica de la muestra pero una técnica distinta: dispara y aun así no
    # puntúa ni por técnica ni por táctica (la muestra tiene técnica, se compara por técnica).
    rules, samples = tmp_path / "rules", tmp_path / "samples"
    rules.mkdir()
    (samples / "Defense Evasion" / "T1070.001_x").mkdir(parents=True)
    (rules / "x.json").write_text(
        '{"id": "x", "tags": ["attack.t1218.011", "attack.defense-evasion"],'
        ' "detection": {"EventID": 1}}',
        encoding="utf-8",
    )
    (samples / "Defense Evasion" / "T1070.001_x" / "e.json").write_text(
        '[{"EventID": 1}]', encoding="utf-8"
    )
    m = compute(_run_dir(rules, samples))
    by = {(x.kind, x.label): x for x in m.labels}
    assert not by[("tactic", "defense-evasion")].detected
    assert by[("tactic", "defense-evasion")].rules_available == 1
    assert not by[("technique", "T1070.001")].detected
    assert by[("technique", "T1070.001")].rules_available == 0
    (rm,) = m.rules
    assert (rm.hits, rm.off_target, rm.off_target_opportunities) == (0, 1, 1)


# --- ronda 3 de mutación (decisión 37) -----------------------------------------------------


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_parent_technique_rule_counts_and_detects_subtechnique(tmp_path: Path) -> None:
    # Una regla de la técnica padre cuenta como disponible y detecta la subtécnica.
    rules, samples = tmp_path / "rules", tmp_path / "samples"
    _write(rules / "p.json", '{"id": "p", "tags": ["attack.t1059"], "detection": {"EventID": 1}}')
    _write(samples / "T1059.001_x" / "e.json", '[{"EventID": 1}]')
    m = compute(_run_dir(rules, samples))
    (label,) = m.labels
    assert (label.label, label.rules_available, label.detecting_rules) == ("T1059.001", 1, ("p",))


def test_errored_labelled_sample_counts_as_labelled(tmp_path: Path) -> None:
    rules, samples = tmp_path / "rules", tmp_path / "samples"
    rules.mkdir()
    _write(samples / "Execution" / "roto.json", "{ no es json")
    m = compute(_run_dir(rules, samples))
    assert (m.samples_labelled, m.samples_unlabelled, m.samples_errored) == (1, 0, 1)


def test_breakdown_rules_with_hits_ignores_off_target_fires(tmp_path: Path) -> None:
    # La regla dispara solo fuera de su etiqueta: cuenta en rules_fired, no en rules_with_hits.
    rules, samples = tmp_path / "rules", tmp_path / "samples"
    _write(
        rules / "r.json", '{"id": "r", "tags": ["attack.discovery"], "detection": {"EventID": 1}}'
    )
    _write(samples / "Execution" / "e.json", '[{"EventID": 1}]')
    m = compute(_run_dir(rules, samples))
    assert m.rules_breakdown is not None
    assert m.rules_breakdown["origin"] == {
        "(sin valor)": {"rules": 1, "rules_fired": 1, "rules_with_hits": 0}
    }


def test_errored_sample_gives_no_credit_even_with_hits() -> None:
    # `compute` no se fía de que una muestra con error venga sin disparos: no puntúa ni entra
    # en el desglose por variante.
    rule = RuleInfo("r", "r", frozenset(), frozenset({"execution"}), "r.json", variants=("A",))
    sample = Sample("Execution/x.evtx", Path("x.evtx"), frozenset(), frozenset({"execution"}))
    bad = SampleResult(sample, 0, {"r": 1}, error="ValueError: x", variant_fired={"A": {"r": 1}})
    m = compute(RunResult([rule], [bad], variants_reported=True))
    (label,) = m.labels
    assert (label.samples_errored, label.samples_detected, label.detected) == (1, 0, False)
    (rm,) = m.rules
    assert (rm.fired_samples, rm.hits) == (0, 0)
    assert rm.variants == {"A": {"samples": 0, "events": 0}, "B": None}
