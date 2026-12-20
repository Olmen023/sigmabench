import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from sigmabench.evtx_reader import MAX_CONSECUTIVE_FAILURES, EvtxEventReader, flatten_record
from sigmabench.interfaces import CountsSkipped, EventReader
from sigmabench.models import Event, Sample
from sigmabench.runner import run
from sigmabench.toy import ToyRuleEngine


def _record(system: dict[str, Any], **body: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "Provider": {"#attributes": {"Name": "Prov", "Guid": "{x}"}},
        "EventID": 1,
        "Level": 4,
        "Task": 7,
        "Channel": "Chan",
        "Computer": "PC",
        "EventRecordID": 42,
    }
    base.update(system)
    return {"Event": {"System": base, **body}}


def test_system_keys_and_event_id_forms() -> None:
    plain = flatten_record(_record({}))
    assert plain == {
        "EventID": 1,
        "Level": 4,
        "Task": 7,
        "Channel": "Chan",
        "Provider_Name": "Prov",
        "Computer": "PC",
        "EventRecordID": 42,
    }
    qual = {"#attributes": {"Qualifiers": 16384}, "#text": 4625}
    assert flatten_record(_record({"EventID": qual}))["EventID"] == 4625
    text = flatten_record(_record({"EventID": "4688", "Task": "12"}))
    assert (text["EventID"], text["Task"]) == (4688, 12)
    with pytest.raises(ValueError, match="EventID"):
        flatten_record(_record({"EventID": "no"}))


def test_event_data_named_unnamed_repeated_and_empty() -> None:
    event = flatten_record(
        _record(
            {},
            EventData={
                "Image": "C:\\x.exe",
                "ProcessId": 8796,
                "Flag": True,
                "Hashes": "SHA1=AB,MD5=CD",
                "Vacio": None,
                "Data": [
                    {"#attributes": {"Name": "Rep"}, "#text": "a"},
                    {"#attributes": {"Name": "Rep"}, "#text": "b"},
                    {"#attributes": {"Name": "Rep"}, "#text": "c"},
                    {"#attributes": {"Name": "ConAttr"}, "#text": None},
                    {"#text": "u1"},
                    None,
                ],
            },
        )
    )
    assert event["Image"] == "C:\\x.exe" and event["ProcessId"] == 8796 and event["Flag"] is True
    assert event["Hashes"] == "SHA1=AB,MD5=CD"  # sin trocear
    assert event["Vacio"] == "" and event["ConAttr"] == ""
    assert event["Rep"] == ["a", "b", "c"]
    assert event["Data"] == ["u1", ""]


def test_unnamed_data_text_list_and_scalar() -> None:
    assert flatten_record(_record({}, EventData={"Data": {"#text": ["a", "b"]}}))["Data"] == [
        "a",
        "b",
    ]
    assert flatten_record(_record({}, EventData={"Data": "solo"}))["Data"] == ["solo"]
    assert flatten_record(_record({}, EventData={"Data": None}))["Data"] == [""]


def test_event_data_collision_with_system_goes_to_prefixed_key() -> None:
    event = flatten_record(
        _record(
            {},
            EventData={"Channel": "otra", "Computer": "otro", "EventID": 9, "Task": "t"},
        )
    )
    assert event["Channel"] == "Chan" and event["Computer"] == "PC"
    assert event["EventID"] == 1 and event["Task"] == 7
    assert event["EventData.Channel"] == "otra" and event["EventData.Task"] == "t"
    assert event["EventData.EventID"] == 9


def test_user_data_takes_leaves_of_first_child() -> None:
    event = flatten_record(
        _record(
            {},
            UserData={
                "LogFileCleared": {
                    "#attributes": {"xmlns": "http://x"},
                    "SubjectUserName": "usuario",
                    "Canal": None,
                    "Channel": "choque",
                },
                "Otro": {"Ignorado": "x"},
            },
        )
    )
    assert event["SubjectUserName"] == "usuario" and event["Canal"] == ""
    assert event["Channel"] == "Chan" and event["EventData.Channel"] == "choque"
    assert "Ignorado" not in event and "xmlns" not in event and "LogFileCleared" not in event


def test_named_data_called_data_joins_the_unnamed_list() -> None:
    named = {"#attributes": {"Name": "Data"}, "#text": "n"}
    mixed = flatten_record(_record({}, EventData={"Data": [named, {"#text": "u"}, "v", None]}))
    assert mixed["Data"] == ["n", "u", "v", ""]  # en orden de documento, sin pisarse
    assert "EventData.Data" not in mixed
    after = flatten_record(_record({}, EventData={"Data": [{"#text": "u"}, named]}))
    assert after["Data"] == ["u", "n"]
    # Solo el nombrado: la clave `Data` con su valor, como cualquier `<Data Name=X>`.
    assert flatten_record(_record({}, EventData={"Data": [named]}))["Data"] == "n"


def test_user_data_key_equal_to_event_data_key_accumulates() -> None:
    event = flatten_record(
        _record(
            {},
            EventData={"Image": "a", "Channel": "ed"},
            UserData={"Hijo": {"Image": "b", "Channel": "ud", "Solo": "s"}},
        )
    )
    assert event["Image"] == ["a", "b"]
    assert event["EventData.Channel"] == ["ed", "ud"] and event["Channel"] == "Chan"
    assert event["Solo"] == "s"


def test_missing_optional_system_fields_are_omitted() -> None:
    event = flatten_record({"Event": {"System": {"EventID": 7}}})
    assert event == {"EventID": 7}


# --- ronda 3 de mutación (decisión 37) -----------------------------------------------------


def test_event_id_forms_hex_separators_and_bool() -> None:
    # Base autodetectada (`0x`) y separadores ASCII 0x1c-0x1f, que `str.strip` quita e `int` no.
    assert flatten_record(_record({"EventID": "0x10"}))["EventID"] == 16
    assert flatten_record(_record({"EventID": "\x1f4688\x1c"}))["EventID"] == 4688
    with pytest.raises(ValueError, match="EventID"):
        flatten_record(_record({"EventID": True}))


def test_null_level_and_provider_without_name_are_omitted() -> None:
    event = flatten_record(
        {"Event": {"System": {"EventID": 7, "Level": None, "Provider": {"#attributes": {}}}}}
    )
    assert event == {"EventID": 7}


def test_event_record_id_collision_goes_to_prefixed_key() -> None:
    event = flatten_record(_record({}, EventData={"EventRecordID": "otro"}))
    assert event["EventRecordID"] == 42 and event["EventData.EventRecordID"] == "otro"


# --- lector con un parser falso (no hay .evtx en el repositorio) -------------------------


def _raw(system: dict[str, Any] | None = None, **body: Any) -> dict[str, Any]:
    return {"data": json.dumps(_record(system or {}, **body))}


class _Boom(RuntimeError):
    pass


class _FlakyIterator:
    """Iterador en el que un `next` puede fallar y el siguiente seguir, como el de `evtx`."""

    def __init__(self, items: list[Any]) -> None:
        self._items = iter(items)

    def __iter__(self) -> "_FlakyIterator":
        return self

    def __next__(self) -> Any:
        item = next(self._items)
        if isinstance(item, BaseException):
            raise item
        return item


def _flaky(items: list[Any]) -> EvtxEventReader:
    return EvtxEventReader(lambda _p: iter(_FlakyIterator(items)))


def test_reader_protocols_and_metadata() -> None:
    reader = EvtxEventReader()
    typed: EventReader = reader  # mypy comprueba que cumple el protocolo
    assert typed is reader and isinstance(reader, CountsSkipped)
    assert reader.name == "evtx" and reader.extensions == (".evtx",)


def test_reads_valid_records_and_skips_bad_ones() -> None:
    reader = _flaky(
        [
            _raw(),
            _Boom("registro roto"),
            {"data": "no es json"},
            {"data": json.dumps({"Event": {}})},  # sin System
            None,
            _raw({"EventID": 2}),
        ]
    )
    events = list(reader.read(Path("x.evtx")))
    assert [e["EventID"] for e in events] == [1, 2]
    assert reader.records_skipped == 4


def test_zero_records_is_valid() -> None:
    reader = _flaky([])
    assert list(reader.read(Path("x.evtx"))) == []
    assert reader.records_skipped == 0


def test_all_records_failed_is_error() -> None:
    reader = _flaky([_Boom("a"), _Boom("b")])
    with pytest.raises(ValueError, match="ningún registro"):
        list(reader.read(Path("x.evtx")))
    assert reader.records_skipped == 2


def test_consecutive_failure_cap_is_error() -> None:
    bad = [_Boom("x")] * MAX_CONSECUTIVE_FAILURES
    reader = _flaky([_raw(), *bad, _raw()])
    got: list[Event] = []
    with pytest.raises(ValueError, match="seguidos"):
        for ev in reader.read(Path("x.evtx")):
            got.append(ev)
    assert len(got) == 1 and reader.records_skipped == MAX_CONSECUTIVE_FAILURES


def test_scattered_failures_below_cap_do_not_trip_it() -> None:
    items: list[Any] = []
    for _ in range(3):
        items += [_Boom("x")] * (MAX_CONSECUTIVE_FAILURES - 1) + [_raw()]
    reader = _flaky(items)
    assert len(list(reader.read(Path("x.evtx")))) == 3


def test_records_skipped_resets_on_each_read() -> None:
    batches: list[list[Any]] = [[_raw(), _Boom("x")], [_raw()]]
    reader = EvtxEventReader(lambda _p: iter(_FlakyIterator(batches.pop(0))))
    list(reader.read(Path("a.evtx")))
    assert reader.records_skipped == 1
    list(reader.read(Path("b.evtx")))
    assert reader.records_skipped == 0


def test_open_failure_is_valueerror_without_absolute_path(tmp_path: Path) -> None:
    path = tmp_path / "malo.evtx"

    def source(p: Path) -> Iterator[Any]:
        raise RuntimeError(f"cabecera inválida en {p}")

    with pytest.raises(ValueError) as info:
        EvtxEventReader(source).read(path)
    assert "malo.evtx" in str(info.value)
    assert str(tmp_path) not in str(info.value) and tmp_path.as_posix() not in str(info.value)


class _FakePanic(BaseException):
    """Como `pyo3_runtime.PanicException` de `evtx`: hereda de BaseException, no de Exception."""


def test_panic_in_a_record_is_skipped() -> None:
    reader = _flaky([_raw(), _FakePanic("pánico en un registro"), _raw({"EventID": 2})])
    assert [e["EventID"] for e in reader.read(Path("x.evtx"))] == [1, 2]
    assert reader.records_skipped == 1


def test_panic_in_every_record_is_error() -> None:
    reader = _flaky([_FakePanic("a"), _FakePanic("b")])
    with pytest.raises(ValueError, match="ningún registro"):
        list(reader.read(Path("x.evtx")))


def test_panic_on_open_is_valueerror_without_absolute_path(tmp_path: Path) -> None:
    path = tmp_path / "panico.evtx"

    def source(p: Path) -> Iterator[Any]:
        raise _FakePanic(f"pánico abriendo {p}")

    with pytest.raises(ValueError, match="no se pudo abrir") as info:
        EvtxEventReader(source).read(path)
    assert "_FakePanic" in str(info.value) and "panico.evtx" in str(info.value)
    assert str(tmp_path) not in str(info.value)


@pytest.mark.parametrize("exc_type", [KeyboardInterrupt, SystemExit, GeneratorExit])
def test_interrupts_are_never_swallowed(exc_type: type[BaseException]) -> None:
    with pytest.raises(exc_type):
        list(_flaky([_raw(), exc_type()]).read(Path("x.evtx")))

    def source(_p: Path) -> Iterator[Any]:
        raise exc_type()

    with pytest.raises(exc_type):
        EvtxEventReader(source).read(Path("x.evtx"))


def test_open_oserror_passes_through(tmp_path: Path) -> None:
    def source(p: Path) -> Iterator[Any]:
        raise FileNotFoundError(2, "No such file", str(p))

    with pytest.raises(FileNotFoundError):
        EvtxEventReader(source).read(tmp_path / "falta.evtx")


def test_runner_reports_skipped_and_error(tmp_path: Path) -> None:
    ok = Sample("a.evtx", tmp_path / "a.evtx", frozenset(), frozenset())
    bad = Sample("b.evtx", tmp_path / "b.evtx", frozenset(), frozenset())
    sources: dict[str, list[Any]] = {
        "a.evtx": [_raw(), _Boom("x")],
        "b.evtx": [_Boom("x"), _Boom("y")],
    }
    reader = EvtxEventReader(lambda p: iter(_FlakyIterator(list(sources[p.name]))))
    res_ok, res_bad = run(ToyRuleEngine(), reader, [], [ok, bad]).samples
    assert (res_ok.event_count, res_ok.records_skipped, res_ok.error) == (1, 1, None)
    assert res_bad.records_skipped == 2
    assert res_bad.error is not None and res_bad.error.startswith("ValueError: ningún registro")
