import hashlib
from collections.abc import Callable
from pathlib import Path

import pytest

from sigmabench.labeling import (
    TACTIC_EQUIVALENCES,
    discover_samples,
    labels_from_path,
    labels_from_sigma_tags,
    load_sidecar,
    missing_from_sidecar,
    rule_matches_sample,
    tactics_match,
    techniques_match,
)
from sigmabench.models import RuleInfo, Sample


def test_path_gives_technique_and_tactic() -> None:
    techs, tactics = labels_from_path("Defense Evasion/T1070.001_clear_logs/events.evtx")
    assert techs == {"T1070.001"}
    assert tactics == {"defense-evasion"}


def test_path_without_ids_only_gives_tactic() -> None:
    # Caso real de EVTX-ATTACK-SAMPLES: carpeta de táctica y nombre sin ID de técnica.
    techs, tactics = labels_from_path("Command and Control/DE_RDP_Tunneling_4624.evtx")
    assert techs == frozenset()
    assert tactics == {"command-and-control"}


def test_path_does_not_invent_techniques_from_other_numbers() -> None:
    techs, _ = labels_from_path("Execution/sysmon_1_10_T12345_x.evtx")
    assert techs == frozenset()


def test_unknown_directory_is_unlabelled() -> None:
    assert labels_from_path("Other/x.evtx") == (frozenset(), frozenset())


def test_sigma_tags_ignore_groups_and_software() -> None:
    techs, tactics = labels_from_sigma_tags(
        ["attack.t1059.001", "attack.execution", "attack.g0001", "cve.2020-1472"]
    )
    assert techs == {"T1059.001"}
    assert tactics == {"execution"}


def test_technique_matching_parent_child_but_not_siblings() -> None:
    assert techniques_match("T1059", "T1059.001")
    assert techniques_match("T1059.001", "T1059")
    assert not techniques_match("T1059.001", "T1059.003")
    assert not techniques_match("T1059", "T1055")


def _sample(techs: set[str], tactics: set[str]) -> Sample:
    return Sample("x", Path("x"), frozenset(techs), frozenset(tactics))


def _rule(techs: set[str], tactics: set[str]) -> RuleInfo:
    return RuleInfo("r", "r", frozenset(techs), frozenset(tactics), "r.json")


def test_rule_sample_comparison_levels() -> None:
    # La muestra con técnicas se compara solo por técnica, aunque la táctica coincida.
    assert (
        rule_matches_sample(_rule({"T1033"}, {"discovery"}), _sample({"T1059"}, {"discovery"}))
        is False
    )
    # Regla solo con táctica frente a muestra con técnica: no comparable.
    assert rule_matches_sample(_rule(set(), {"execution"}), _sample({"T1059"}, set())) is None
    # Muestra solo con táctica: se compara por táctica.
    assert (
        rule_matches_sample(_rule({"T1033"}, {"discovery"}), _sample(set(), {"discovery"})) is True
    )
    assert rule_matches_sample(_rule({"T1033"}, {"discovery"}), _sample(set(), set())) is None


def test_new_attack_tactics_are_known() -> None:
    _, tactics = labels_from_sigma_tags(["attack.stealth", "attack.defense-impairment"])
    assert tactics == {"stealth", "defense-impairment"}


def test_tactic_equivalence_table_is_symmetric() -> None:
    for a, others in TACTIC_EQUIVALENCES.items():
        assert a not in others
        for b in others:
            assert a in TACTIC_EQUIVALENCES[b]
            assert tactics_match(a, b) and tactics_match(b, a)


def test_defense_evasion_sample_matches_split_tactic_rules() -> None:
    sample = _sample(set(), {"defense-evasion"})
    assert rule_matches_sample(_rule(set(), {"stealth"}), sample) is True
    assert rule_matches_sample(_rule(set(), {"defense-impairment"}), sample) is True
    assert rule_matches_sample(_rule(set(), {"execution"}), sample) is False


def test_old_defense_evasion_rule_matches_split_tactic_samples() -> None:
    rule = _rule(set(), {"defense-evasion"})
    assert rule_matches_sample(rule, _sample(set(), {"stealth"})) is True
    assert rule_matches_sample(rule, _sample(set(), {"defense-impairment"})) is True


def test_stealth_and_defense_impairment_do_not_match_each_other() -> None:
    # La tabla no lo dice: la equivalencia no es transitiva a través de defense-evasion.
    assert "defense-impairment" not in TACTIC_EQUIVALENCES["stealth"]
    assert not tactics_match("stealth", "defense-impairment")
    assert (
        rule_matches_sample(_rule(set(), {"stealth"}), _sample(set(), {"defense-impairment"}))
        is False
    )
    assert (
        rule_matches_sample(_rule(set(), {"defense-impairment"}), _sample(set(), {"stealth"}))
        is False
    )


COMMIT = "4ceed2f4706daf601c212a8f91c113dd85349a2c"  # el mismo que usa el fixture make_sidecar
SIDECAR = Callable[..., Path]


def test_sidecar_replaces_path_labels(make_sidecar: SIDECAR, fixtures_dir: Path) -> None:
    side = load_sidecar(
        make_sidecar(
            {"Discovery/events.json": ["T1033"], "Execution/T1059.001_powershell/events.json": []}
        )
    )
    assert (side.status, side.dataset_name, side.dataset_commit) == ("draft", "toy", COMMIT)
    samples = {s.rel_path: s for s in discover_samples(fixtures_dir / "samples", (".json",), side)}
    # Sustituye: la táctica de la carpeta ya no cuenta.
    disc = samples["Discovery/events.json"]
    assert disc.techniques == {"T1033"} and disc.tactics == frozenset()
    # Lista vacía: sin etiquetar a propósito aunque la ruta lleve un ID y una táctica.
    assert not samples["Execution/T1059.001_powershell/events.json"].labelled
    # Ausente del sidecar: sin etiquetar.
    assert not samples["Defense Evasion/T1070.001_clear_logs/events.json"].labelled
    missing = missing_from_sidecar(samples.values(), side)
    assert len(missing) == 4
    assert "Execution/T1059.001_powershell/events.json" not in missing


def test_sidecar_orphan_keys_are_an_error(make_sidecar: SIDECAR, fixtures_dir: Path) -> None:
    side = load_sidecar(make_sidecar({"Discovery/events.json": [], "no/existe.json": ["T1033"]}))
    with pytest.raises(ValueError, match="no casan.*no/existe.json"):
        discover_samples(fixtures_dir / "samples", (".json",), side)


@pytest.mark.parametrize(
    ("over", "message"),
    [
        ({"format": "otro/9"}, "formato desconocido"),
        ({"status": "final"}, "estado desconocido"),
        ({"dataset": {"name": "x", "commit": "abc123"}}, "40 caracteres"),
        ({"dataset": {"name": "x", "commit": "g" * 40}}, "40 caracteres"),
        ({"dataset": {"commit": COMMIT}}, "dataset"),
        ({"labels": {"a.json": ["T10X9"]}}, "etiqueta desconocida"),
        ({"labels": {"a.json": "T1033"}}, "lista de textos"),
        ({"labels": []}, "'labels'"),
    ],
)
def test_sidecar_rejects_invalid_documents(
    make_sidecar: SIDECAR, over: dict[str, object], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        load_sidecar(make_sidecar({}, **over))


def test_sidecar_rejects_duplicate_keys(tmp_path: Path) -> None:
    head = f'{{"format": "sigmabench-labels/1", "dataset": {{"name": "x", "commit": "{COMMIT}"}}, '
    exact = tmp_path / "a.labels.json"
    exact.write_text(
        head + '"status": "draft", "labels": {"a.json": ["T1033"], "a.json": []}}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="clave duplicada 'a.json'"):
        load_sidecar(exact)
    top = tmp_path / "b.labels.json"
    top.write_text(head + '"status": "draft", "status": "frozen", "labels": {}}', encoding="utf-8")
    with pytest.raises(ValueError, match="clave duplicada 'status'"):
        load_sidecar(top)


def test_sidecar_rejects_keys_colliding_after_normalizing_separators(
    make_sidecar: SIDECAR,
) -> None:
    path = make_sidecar({"a\\b.json": ["T1033"], "a/b.json": ["T1059"]})
    with pytest.raises(ValueError, match="tras normalizar"):
        load_sidecar(path)


def test_sidecar_digest_is_over_raw_bytes(make_sidecar: SIDECAR) -> None:
    path = make_sidecar({"a.json": ["T1033"]})
    first = load_sidecar(path)
    assert first.digest_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert load_sidecar(path).digest_sha256 == first.digest_sha256
    # Mismo contenido JSON con otros espacios: otra huella.
    path.write_bytes(path.read_bytes() + b"\n")
    assert load_sidecar(path).digest_sha256 != first.digest_sha256


def test_samples_sorted_by_posix_string_not_by_path_object(tmp_path: Path) -> None:
    # WindowsPath ordena sin distinguir mayúsculas (a, B); por código de carácter es B, a.
    for name in ("a.json", "B.json"):
        (tmp_path / name).write_text("[]", encoding="utf-8")
    assert [s.rel_path for s in discover_samples(tmp_path, (".json",))] == ["B.json", "a.json"]


# --- ronda 3 de mutación (decisión 37) -----------------------------------------------------


def test_path_technique_with_lowercase_t_is_normalized() -> None:
    techs, _ = labels_from_path("Execution/t1059.001_x/events.evtx")
    assert techs == {"T1059.001"}


def test_path_technique_inside_a_word_is_not_a_technique() -> None:
    techs, _ = labels_from_path("Execution/AT1059_x/ST1033.evtx")
    assert techs == frozenset()


def test_path_tactic_with_underscores() -> None:
    _, tactics = labels_from_path("Defense_Evasion/x.evtx")
    assert tactics == {"defense-evasion"}


def test_sidecar_commit_is_lowercased(make_sidecar: SIDECAR) -> None:
    side = load_sidecar(make_sidecar({}, dataset={"name": "x", "commit": COMMIT.upper()}))
    assert side.dataset_commit == COMMIT


def test_sidecar_rejects_commit_longer_than_40(make_sidecar: SIDECAR) -> None:
    with pytest.raises(ValueError, match="40 caracteres"):
        load_sidecar(make_sidecar({}, dataset={"name": "x", "commit": COMMIT + "a"}))


def test_sidecar_tactic_labels_reach_the_sample(make_sidecar: SIDECAR, fixtures_dir: Path) -> None:
    side = load_sidecar(make_sidecar({"Discovery/events.json": ["T1033", "discovery"]}))
    samples = {s.rel_path: s for s in discover_samples(fixtures_dir / "samples", (".json",), side)}
    disc = samples["Discovery/events.json"]
    assert disc.techniques == {"T1033"} and disc.tactics == {"discovery"}


def test_extension_match_ignores_case(tmp_path: Path) -> None:
    (tmp_path / "x.JSON").write_text("[]", encoding="utf-8")
    assert [s.rel_path for s in discover_samples(tmp_path, (".json",))] == ["x.JSON"]
