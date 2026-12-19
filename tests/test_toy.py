from pathlib import Path
from typing import Any

import pytest

from sigma_bench.toy import JsonEventReader, ToyRuleEngine


def test_toy_engine_counts_events_and_is_case_insensitive(tmp_path: Path) -> None:
    (tmp_path / "r.json").write_text(
        '{"id": "a", "tags": [], '
        '"detection": {"Image|endswith": "\\\\CMD.EXE", "EventID": [1, 2]}}',
        encoding="utf-8",
    )
    engine = ToyRuleEngine()
    engine.load_rules(tmp_path)
    events: list[dict[str, Any]] = [
        {"Image": "c:\\windows\\cmd.exe", "EventID": 2},
        {"Image": "c:\\windows\\cmd.exe", "EventID": 9},
        {"EventID": 1},
    ]
    assert engine.match(events) == {"a": 1}


def test_toy_engine_rejects_unsupported_modifier_and_duplicate_ids(tmp_path: Path) -> None:
    (tmp_path / "r.json").write_text('{"id": "a", "detection": {"X|re": "."}}', encoding="utf-8")
    with pytest.raises(ValueError, match="modificador"):
        ToyRuleEngine().load_rules(tmp_path)
    (tmp_path / "r.json").write_text('{"id": "a", "detection": {"X": 1}}', encoding="utf-8")
    (tmp_path / "s.json").write_text('{"id": "a", "detection": {"X": 1}}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicados"):
        ToyRuleEngine().load_rules(tmp_path)


@pytest.mark.parametrize(
    "content", ["[1]", '{"id": "a", "detection": [1]}', '{"id": "a"}', "{ roto"]
)
def test_toy_engine_rejects_malformed_rule_files_naming_the_file(
    tmp_path: Path, content: str
) -> None:
    (tmp_path / "mala.json").write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=r"^mala\.json: "):
        ToyRuleEngine().load_rules(tmp_path)


def test_json_reader_supports_jsonl_and_rejects_non_objects(tmp_path: Path) -> None:
    jl = tmp_path / "e.jsonl"
    jl.write_text('{"a": 1}\n\n{"a": 2}\n', encoding="utf-8")
    assert [e["a"] for e in JsonEventReader().read(jl)] == [1, 2]
    bad = tmp_path / "b.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ValueError, match="objeto"):
        list(JsonEventReader().read(bad))


def test_toy_engine_reads_status_level_and_sorts_by_posix_path(tmp_path: Path) -> None:
    # Orden por código de carácter: B.json antes que a.json (WindowsPath las invertiría).
    (tmp_path / "a.json").write_text('{"id": "a", "detection": {"X": 1}}', encoding="utf-8")
    (tmp_path / "B.json").write_text(
        '{"id": "b", "status": "stable", "level": "high", "detection": {"X": 1}}', encoding="utf-8"
    )
    rules = ToyRuleEngine().load_rules(tmp_path)
    assert [r.rule_id for r in rules] == ["b", "a"]
    assert (rules[0].status, rules[0].level) == ("stable", "high")
    assert (rules[1].status, rules[1].level) == (None, None)
