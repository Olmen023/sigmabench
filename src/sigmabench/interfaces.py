"""Interfaces enchufables: motor de reglas y lector de eventos.

`PySigmaEngine` (pysigma_engine.py) implementa `RuleEngine` y `EvtxEventReader`
(evtx_reader.py) implementa `EventReader`; solo `cli.py` los importa. Los protocolos opcionales
(`CountsSkipped`, `ReportsExclusions`, `ReportsVariantHits`, `ReportsVariantFailures`) añaden
datos al informe si el adaptador los ofrece.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Protocol, runtime_checkable

from sigmabench.models import Event, ExcludedRule, RuleInfo, VariantFailure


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


@runtime_checkable
class CountsSkipped(Protocol):
    """Lector opcional que cuenta los registros ilegibles que salta.

    Debe reiniciar `records_skipped` a 0 al empezar cada `read`; el ejecutor lo consulta al
    terminar de consumir el iterador de esa muestra.
    """

    records_skipped: int


@runtime_checkable
class ReportsExclusions(Protocol):
    """Motor opcional que lista las reglas cargadas pero no evaluadas, con su motivo.

    `excluded` refleja el último `load_rules`.
    """

    @property
    def excluded(self) -> Sequence[ExcludedRule]: ...


@runtime_checkable
class ReportsVariantHits(Protocol):
    """Motor opcional que desglosa los disparos del último `match` por variante de pipeline.

    `last_variant_hits` es {variante: {rule_id: eventos}}; el ejecutor lo consulta al terminar
    de consumir el iterador de cada muestra.
    """

    @property
    def last_variant_hits(self) -> Mapping[str, Mapping[str, int]]: ...


@runtime_checkable
class ReportsVariantFailures(Protocol):
    """Motor opcional que lista las reglas evaluadas con una sola variante porque la otra falló.

    `variant_a_failed` (evaluadas solo con B) y `variant_b_failed` (evaluadas solo con A) son
    los fallos del último `load_rules`, ordenados por id (decisiones 28 y 29).
    """

    @property
    def variant_a_failed(self) -> Sequence[VariantFailure]: ...

    @property
    def variant_b_failed(self) -> Sequence[VariantFailure]: ...
