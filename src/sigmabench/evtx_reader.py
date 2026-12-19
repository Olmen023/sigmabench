"""Lector de ficheros .evtx (registros de eventos de Windows) con la biblioteca `evtx`.

Cada registro se aplana a un dict según la decisión 16 de `docs/decisiones.md`; el tratamiento de
registros corruptos es el de la decisión 17. `flatten_record` es una función pura para poder
probarla con dicts escritos a mano, sin ningún .evtx.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

from evtx import PyEvtxParser

from sigmabench.models import Event

# Claves planas que salen de `System`; si EventData/UserData trae una igual, gana System.
SYSTEM_KEYS = frozenset(
    {"EventID", "Level", "Task", "Channel", "Provider_Name", "Computer", "EventRecordID"}
)

# Fallos consecutivos tras los que se da el fichero por corrupto en vez de seguir intentándolo.
MAX_CONSECUTIVE_FAILURES = 1000

# Errores de un registro suelto: los de la biblioteca (RuntimeError) y los de su aplanado.
_RECORD_ERRORS = (RuntimeError, ValueError, TypeError, KeyError, AttributeError)

# Lo que nunca se captura: interrupciones y cierre de generadores.
_PASS_THROUGH = (KeyboardInterrupt, SystemExit, GeneratorExit)


def _is_panic(exc: BaseException) -> bool:
    """¿Es un pánico de Rust? `evtx` usa pyo3, cuyo `pyo3_runtime.PanicException` hereda de
    `BaseException` (no de `Exception`) y no se expone como atributo del módulo: se reconoce
    como cualquier `BaseException` que no sea `Exception` ni una de `_PASS_THROUGH`."""
    return not isinstance(exc, (Exception, *_PASS_THROUGH))


RecordSource = Callable[[Path], Iterator[Any]]


def _native_records(path: Path) -> Iterator[Any]:
    return iter(PyEvtxParser(str(path)).records_json())


def _text(value: Any) -> Any:
    """El valor de un nodo: `#text` si es un dict con atributos, el propio valor si no."""
    if isinstance(value, Mapping):
        return value.get("#text")
    return value


def _to_int(value: Any, name: str) -> int:
    value = _text(value)
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{name} no es un entero")
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip(), 0)
    except ValueError:
        raise ValueError(f"{name} no es un entero") from None


def _data_value(value: Any) -> Any:
    """Hoja de EventData/UserData: `None` pasa a `""`; el resto se deja tal cual."""
    value = _text(value)
    return "" if value is None else value


class _Collector:
    """Acumula claves de EventData/UserData resolviendo repeticiones y choques con System.

    Un mismo colector sirve a EventData y a UserData, así que una clave que aparece en los dos
    se acumula en lista igual que un nombre repetido.
    """

    def __init__(self, out: Event) -> None:
        self._out = out
        self._seen: set[str] = set()

    def add(self, name: str, value: Any, *, as_list: bool = False) -> None:
        """Añade `name`; si ya estaba, acumula en lista. `as_list` la crea ya como lista."""
        key = f"EventData.{name}" if name in SYSTEM_KEYS else name
        if key in self._seen:
            current = self._out[key]
            if isinstance(current, list):
                current.append(value)
            else:
                self._out[key] = [current, value]
        else:
            self._seen.add(key)
            self._out[key] = [value] if as_list else value


def _unnamed_values(value: Any) -> list[Any]:
    if isinstance(value, list):
        return [_data_value(v) for v in value]
    return [_data_value(value)]


def _flatten_event_data(event_data: Any, collector: _Collector) -> None:
    """`<Data Name=X>` da la clave X; los `Data` sin nombre, la lista `Data`.

    Un `<Data Name="Data">` es la clave `Data` y por tanto se acumula, en orden de documento,
    en la misma lista que los `Data` sin nombre: un nombre repetido da lista (decisión 16).
    """
    if not isinstance(event_data, Mapping):
        return
    for key, value in event_data.items():
        if key == "#attributes":
            continue
        if key != "Data":
            collector.add(key, _data_value(value))
            continue
        items = value if isinstance(value, list) else [value]
        for item in items:
            attrs = item.get("#attributes") if isinstance(item, Mapping) else None
            name = attrs.get("Name") if isinstance(attrs, Mapping) else None
            if name is None:
                raw = item.get("#text") if isinstance(item, Mapping) else item
                for v in _unnamed_values(raw):
                    collector.add("Data", v, as_list=True)
            else:
                collector.add(str(name), _data_value(item))


def _flatten_user_data(user_data: Any, collector: _Collector) -> None:
    """Hojas del primer hijo de `UserData` (su propio nombre y atributos no cuentan)."""
    if not isinstance(user_data, Mapping):
        return
    first = next((v for k, v in user_data.items() if k != "#attributes"), None)
    if not isinstance(first, Mapping):
        return

    def walk(node: Mapping[str, Any]) -> None:
        for key, value in node.items():
            if key == "#attributes":
                continue
            if isinstance(value, Mapping) and any(
                k != "#attributes" and k != "#text" for k in value
            ):
                walk(value)
            else:
                collector.add(key, _data_value(value))

    walk(first)


def flatten_record(record: Mapping[str, Any]) -> Event:
    """Aplana un registro (el JSON de `Event`) a un dict plano de claves y valores."""
    event = record["Event"]
    system = event["System"]
    out: Event = {"EventID": _to_int(system["EventID"], "EventID")}
    for name in ("Level", "Task"):
        if system.get(name) is not None:
            out[name] = _to_int(system[name], name)
    for name in ("Channel", "Computer", "EventRecordID"):
        value = _text(system.get(name))
        if value is not None:
            out[name] = value
    provider = system.get("Provider")
    attrs = provider.get("#attributes") if isinstance(provider, Mapping) else None
    if isinstance(attrs, Mapping) and attrs.get("Name") is not None:
        out["Provider_Name"] = attrs["Name"]
    collector = _Collector(out)
    _flatten_event_data(event.get("EventData"), collector)
    _flatten_user_data(event.get("UserData"), collector)
    return out


class EvtxEventReader:
    """Lee .evtx. `records_skipped` cuenta los registros ilegibles de la última lectura."""

    name: str = "evtx"
    extensions: tuple[str, ...] = (".evtx",)

    def __init__(self, source: RecordSource = _native_records) -> None:
        self._source = source
        self.records_skipped = 0

    def read(self, path: Path) -> Iterator[Event]:
        """Abre el fichero ya (los fallos de apertura salen aquí) y devuelve los eventos."""
        self.records_skipped = 0
        try:
            records = self._source(path)
        except OSError:
            raise
        except BaseException as exc:  # propias de la biblioteca o pánico de Rust: sin rutas
            if not (isinstance(exc, Exception) or _is_panic(exc)):
                raise
            raise ValueError(f"no se pudo abrir el fichero EVTX: {_clean(exc, path)}") from None
        return self._events(records)

    def _events(self, records: Iterator[Any]) -> Iterator[Event]:
        valid = 0
        consecutive = 0
        while True:
            try:
                raw = next(records)
            except StopIteration:
                break
            except _RECORD_ERRORS:
                event = None
            except BaseException as exc:  # un pánico de Rust en un registro: se salta
                if not _is_panic(exc):
                    raise
                event = None
            else:
                try:
                    event = flatten_record(json.loads(raw["data"]))
                except _RECORD_ERRORS:  # json.JSONDecodeError es ValueError
                    event = None
            if event is None:
                self.records_skipped += 1
                consecutive += 1
                if consecutive >= MAX_CONSECUTIVE_FAILURES:
                    raise ValueError(
                        f"{consecutive} registros EVTX ilegibles seguidos: fichero corrupto"
                    )
                continue
            consecutive = 0
            valid += 1
            yield event
        if valid == 0 and self.records_skipped > 0:
            raise ValueError(f"ningún registro EVTX legible ({self.records_skipped} fallidos)")


def _clean(exc: BaseException, path: Path) -> str:
    text = str(exc).replace(str(path), path.name).replace(path.as_posix(), path.name)
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__
