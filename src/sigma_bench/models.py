"""Tipos de datos compartidos. Sin dependencias externas."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

Event = dict[str, Any]


@dataclass(frozen=True)
class Sample:
    """Un fichero de eventos con sus etiquetas ATT&CK.

    `techniques` usa IDs en mayúsculas ("T1059", "T1059.001"); `tactics` usa el slug de
    Sigma/ATT&CK ("defense-evasion").
    """

    rel_path: str  # ruta relativa al directorio del conjunto, con "/" como separador
    path: Path
    techniques: frozenset[str]
    tactics: frozenset[str]

    @property
    def labelled(self) -> bool:
        return bool(self.techniques or self.tactics)


@dataclass(frozen=True)
class RuleInfo:
    """Metadatos de una regla que el banco necesita (no la lógica de detección)."""

    rule_id: str
    title: str
    techniques: frozenset[str]
    tactics: frozenset[str]
    source: str  # ruta relativa del fichero de la regla
    status: str | None = None  # campo `status` de la regla (stable, test, experimental...)
    level: str | None = None  # campo `level` de la regla (low, medium, high, critical...)
