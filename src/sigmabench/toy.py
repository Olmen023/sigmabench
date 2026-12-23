"""Evaluador de JUGUETE, solo para pruebas y demostraciones del esqueleto.

NO es Sigma: no entiende condiciones, agregaciones ni la mayoría de los modificadores. Existe
para poder ejercitar la tubería completa (etiquetado -> evaluación -> métricas -> informe) sin
dependencias. Los resultados de este motor no dicen nada sobre reglas Sigma reales.

Formato de regla (JSON, un fichero = una regla):

    {"id": "toy-1", "title": "...", "tags": ["attack.t1059.001", "attack.execution"],
     "status": "test", "level": "medium", "author": "...",
     "detection": {"Image|endswith": "\\\\powershell.exe", "EventID": [1, 4688]}}

Todos los campos de `detection` deben cumplirse (AND); una lista significa "alguno de" (OR).
Modificadores: `endswith`, `startswith`, `contains`; sin modificador es igualdad. Los textos se
comparan sin distinguir mayúsculas.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from sigmabench.files import walk_files
from sigmabench.labeling import labels_from_sigma_tags
from sigmabench.models import Event, RuleInfo, clean_author


def _opt_str(value: Any) -> str | None:
    return None if value is None else str(value)


def _norm(value: Any) -> str:
    return str(value).lower()


def _field_matches(event_value: Any, modifier: str, expected: Any) -> bool:
    candidates = expected if isinstance(expected, list) else [expected]
    ev = _norm(event_value)
    for c in candidates:
        cv = _norm(c)
        if (
            (modifier == "" and ev == cv)
            or (modifier == "endswith" and ev.endswith(cv))
            or (modifier == "startswith" and ev.startswith(cv))
            or (modifier == "contains" and cv in ev)
        ):
            return True
    return False


class _ToyRule:
    def __init__(self, info: RuleInfo, detection: Mapping[str, Any]) -> None:
        self.info = info
        self.fields: list[tuple[str, str, Any]] = []
        for key, expected in detection.items():
            field, _, modifier = key.partition("|")
            if modifier not in ("", "endswith", "startswith", "contains"):
                raise ValueError(f"{info.rule_id}: modificador no soportado {modifier!r}")
            self.fields.append((field, modifier, expected))

    def matches(self, event: Event) -> bool:
        return all(
            field in event and _field_matches(event[field], modifier, expected)
            for field, modifier, expected in self.fields
        )


class ToyRuleEngine:
    name: str = "toy"

    def __init__(self) -> None:
        self._rules: list[_ToyRule] = []

    def load_rules(self, rules_dir: Path) -> Sequence[RuleInfo]:
        root = rules_dir.resolve()
        self._rules = []
        paths = (p for p in walk_files(root) if p.match("*.json"))
        for p in sorted(paths, key=lambda q: q.relative_to(root).as_posix()):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except ValueError as exc:  # también UTF-8 no válido
                raise ValueError(f"{p.name}: JSON no válido ({exc})") from exc
            except RecursionError:  # decisión 39
                raise ValueError(f"{p.name}: JSON demasiado anidado") from None
            if not isinstance(data, dict) or not isinstance(data.get("detection"), dict):
                raise ValueError(f"{p.name}: se esperaba un objeto con 'detection' como objeto")
            if "id" not in data:
                raise ValueError(f"{p.name}: falta 'id'")
            tags = data.get("tags", [])
            if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
                raise ValueError(f"{p.name}: 'tags' debe ser una lista de textos")
            techniques, tactics = labels_from_sigma_tags(tags)
            author, email_omitted = clean_author(_opt_str(data.get("author")))
            info = RuleInfo(
                rule_id=str(data["id"]),
                title=str(data.get("title", data["id"])),
                techniques=techniques,
                tactics=tactics,
                source=p.relative_to(root).as_posix(),
                status=_opt_str(data.get("status")),
                level=_opt_str(data.get("level")),
                author=author,
                author_email_omitted=email_omitted,
            )
            self._rules.append(_ToyRule(info, data["detection"]))
        ids = [r.info.rule_id for r in self._rules]
        if len(ids) != len(set(ids)):
            raise ValueError("ids de regla duplicados")
        return [r.info for r in self._rules]

    def match(self, events: Iterable[Event]) -> Mapping[str, int]:
        counts: dict[str, int] = {}
        for event in events:
            for rule in self._rules:
                if rule.matches(event):
                    counts[rule.info.rule_id] = counts.get(rule.info.rule_id, 0) + 1
        return counts


class JsonEventReader:
    """Lee eventos ya parseados: un JSON con una lista de objetos, o JSON Lines (.jsonl)."""

    name: str = "json"
    extensions: tuple[str, ...] = (".json", ".jsonl")

    def read(self, path: Path) -> Iterator[Event]:
        text = path.read_text(encoding="utf-8")
        try:
            if path.suffix.lower() == ".jsonl":
                items: list[Any] = [json.loads(line) for line in text.split("\n") if line.strip()]
            else:
                loaded = json.loads(text)
                if not isinstance(loaded, list):
                    raise ValueError(f"{path.name}: se esperaba una lista de eventos")
                items = loaded
        except RecursionError:  # decisión 39: error de la muestra, no de toda la ejecución
            raise ValueError(f"{path.name}: JSON demasiado anidado") from None
        for item in items:
            if not isinstance(item, dict):
                raise ValueError(f"{path.name}: cada evento debe ser un objeto")
            yield item
