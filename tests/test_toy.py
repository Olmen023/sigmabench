import json
from pathlib import Path
from typing import Any

import pytest

from sigmabench.toy import JsonEventReader, ToyRuleEngine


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


def test_jsonl_separa_solo_por_salto_de_linea(tmp_path: Path) -> None:
    # U+2028, U+2029 y U+0085 pueden ir sin escapar dentro de una cadena JSON válida; `splitlines`
    # las tomaba por fin de línea y rompía el evento (error real hallado por la ronda 5).
    raw = {"a": "x\u2028y", "b": "p\u2029q", "c": "m\x85n"}
    path = tmp_path / "e.jsonl"
    path.write_text(
        json.dumps(raw, ensure_ascii=False) + "\r\n" + json.dumps({"z": 1}) + "\n",
        encoding="utf-8",
        newline="",
    )
    assert list(JsonEventReader().read(path)) == [raw, {"z": 1}]


# --- Ronda 5 de mutación sobre toy.py (decisión 41b): una prueba por mutante superviviente ----


def _write_rule(root: Path, name: str, **fields: Any) -> None:
    """Escribe una regla JSON mínima (`detection` por defecto: X == 1); crea las subcarpetas."""
    rule: dict[str, Any] = {"detection": {"X": 1}, **fields}
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rule, ensure_ascii=False), encoding="utf-8")


def test_reglas_de_subcarpetas_ordenadas_por_ruta_posix(tmp_path: Path) -> None:
    # `/` (0x2F) va antes que `0` (0x30); `\` (0x5C) iría después: el orden por `str(ruta)` de
    # Windows lo invertiría. El recorrido baja a las subcarpetas.
    _write_rule(tmp_path, "a0.json", id="plana")
    _write_rule(tmp_path, "a/x.json", id="subcarpeta")
    _write_rule(tmp_path, "a/b/y.json", id="honda")
    rules = ToyRuleEngine().load_rules(tmp_path)
    assert [(r.rule_id, r.source) for r in rules] == [
        ("honda", "a/b/y.json"),
        ("subcarpeta", "a/x.json"),
        ("plana", "a0.json"),
    ]


def test_recargar_vacia_las_reglas_anteriores(tmp_path: Path) -> None:
    _write_rule(tmp_path, "r.json", id="a")
    engine = ToyRuleEngine()
    assert [r.rule_id for r in engine.load_rules(tmp_path)] == ["a"]
    assert [r.rule_id for r in engine.load_rules(tmp_path)] == ["a"]  # sin «duplicados»
    assert engine.match([{"X": 1}]) == {"a": 1}


def test_ids_duplicados_se_detectan_aunque_no_sean_consecutivos(tmp_path: Path) -> None:
    _write_rule(tmp_path, "a.json", id="x")
    _write_rule(tmp_path, "b.json", id="y")
    _write_rule(tmp_path, "c.json", id="x", title="otro título")
    with pytest.raises(ValueError, match="duplicados"):
        ToyRuleEngine().load_rules(tmp_path)


def test_el_duplicado_es_del_id_no_del_titulo(tmp_path: Path) -> None:
    _write_rule(tmp_path, "a.json", id="a", title="igual")
    _write_rule(tmp_path, "b.json", id="b", title="igual")
    assert [r.rule_id for r in ToyRuleEngine().load_rules(tmp_path)] == ["a", "b"]


def test_id_y_titulo_se_guardan_como_texto(tmp_path: Path) -> None:
    _write_rule(tmp_path, "a.json", id=5)
    _write_rule(tmp_path, "b.json", id="b", title=7)
    engine = ToyRuleEngine()
    a, b = engine.load_rules(tmp_path)
    assert (a.rule_id, a.title) == ("5", "5")  # sin `title`, el título es el id
    assert (b.rule_id, b.title) == ("b", "7")
    assert engine.match([{"X": 1}]) == {"5": 1, "b": 1}


def test_tags_author_y_campos_opcionales_de_la_regla(tmp_path: Path) -> None:
    _write_rule(
        tmp_path,
        "a.json",
        id="a",
        tags=["attack.t1059.001", "attack.execution", "cve.2020-1"],
        author="Ana <ana@ejemplo.org>",
    )
    _write_rule(tmp_path, "b.json", id="b", author=123, status="", level=0)
    _write_rule(tmp_path, "c.json", id="c")
    a, b, c = ToyRuleEngine().load_rules(tmp_path)
    assert (a.techniques, a.tactics) == (frozenset({"T1059.001"}), frozenset({"execution"}))
    assert (a.author, a.author_email_omitted) == ("Ana", True)
    assert (b.author, b.author_email_omitted) == ("123", False)
    assert (b.status, b.level) == ("", "0")  # un valor falso no es «sin valor»
    assert (c.techniques, c.tactics, c.author, c.status) == (frozenset(), frozenset(), None, None)


# (modificador, valor de la regla, valor del evento, ¿casa?)
MODIFICADORES = [
    ("", "abc", "ABC", True),
    ("", "abc", "xabcx", False),  # la igualdad no es «contiene»
    ("contains", "abc", "xABCx", True),
    ("contains", "xabcx", "abc", False),  # ni «contiene» está invertido
    ("startswith", "ab", "ABc", True),
    ("startswith", "ab", "cab", False),
    ("", "straße", "STRASSE", False),  # se pliega con `lower`, no con `casefold`
    ("", "STRASSE", "straße", False),
    ("", "4688", 4688, True),  # el evento lo trae como número...
    ("", 4688, "4688", True),  # ...o la regla
    ("", True, "TRUE", True),
]


@pytest.mark.parametrize(("modifier", "expected", "value", "matches"), MODIFICADORES)
def test_comparaciones_del_motor_de_juguete(
    tmp_path: Path, modifier: str, expected: Any, value: Any, matches: bool
) -> None:
    key = f"X|{modifier}" if modifier else "X"
    _write_rule(tmp_path, "r.json", id="a", detection={key: expected})
    engine = ToyRuleEngine()
    engine.load_rules(tmp_path)
    assert engine.match([{"X": value}]) == ({"a": 1} if matches else {})


def test_match_cuenta_eventos_no_reglas(tmp_path: Path) -> None:
    _write_rule(tmp_path, "r.json", id="a")
    engine = ToyRuleEngine()
    engine.load_rules(tmp_path)
    assert engine.match([{"X": 1}, {"X": 2}, {"X": 1}, {"X": 1}]) == {"a": 3}


def test_regla_con_texto_no_ascii_se_lee_en_utf8(tmp_path: Path) -> None:
    _write_rule(tmp_path, "r.json", id="a", title="Ejecución ñ ✓")
    assert ToyRuleEngine().load_rules(tmp_path)[0].title == "Ejecución ñ ✓"


def test_lector_extension_jsonl_en_mayusculas_y_lineas_en_blanco(tmp_path: Path) -> None:
    path = tmp_path / "E.JSONL"
    path.write_text('{"a": 1}\n   \n\t\n{"a": 2}\n', encoding="utf-8")
    assert [e["a"] for e in JsonEventReader().read(path)] == [1, 2]


@pytest.mark.parametrize("content", ["{}", '{"a": 1}'])
def test_lector_json_exige_una_lista_aunque_sea_un_objeto(tmp_path: Path, content: str) -> None:
    path = tmp_path / "e.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="lista"):
        list(JsonEventReader().read(path))
