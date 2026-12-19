"""Interfaces enchufables: motor de reglas y lector de eventos.

Más adelante un adaptador de pySigma implementará `RuleEngine` y un adaptador de python-evtx
(o equivalente) implementará `EventReader`. El resto del banco no los importa directamente.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Protocol

from sigma_bench.models import Event, RuleInfo


class RuleEngine(Protocol):
    """Carga reglas y dice cuántos eventos de un lote dispara cada una."""

    name: str

    def load_rules(self, rules_dir: Path) -> Sequence[RuleInfo]:
        """Carga todas las reglas de `rules_dir` (recursivo). Debe ser determinista."""
        ...

    def match(self, events: Iterable[Event]) -> Mapping[str, int]:
        """Devuelve {rule_id: nº de eventos que la regla dispara}; solo reglas con >= 1."""
        ...


class EventReader(Protocol):
    """Convierte un fichero de eventos en dicts ya parseados."""

    name: str
    extensions: tuple[str, ...]  # sufijos en minúscula, con punto, p. ej. (".evtx",)

    def read(self, path: Path) -> Iterator[Event]:
        """Itera los eventos del fichero. Lanza OSError/ValueError si no se puede leer."""
        ...
