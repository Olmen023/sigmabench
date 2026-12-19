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
    origin: str | None = None  # carpeta de primer nivel de la regla (p. ej. "rules")
    # Variantes de pipeline construidas para la regla ("A", "B"); None si el motor no usa variantes.
    variants: tuple[str, ...] | None = None


@dataclass(frozen=True)
class ExcludedRule:
    """Regla cargada pero no evaluada, con su motivo."""

    rule_id: str  # id UUID de la regla; la ruta relativa si no tiene id
    source: str  # ruta relativa del fichero, con "/"
    reason: str  # código estable (ver `pysigma_engine`)
    detail: str = ""  # texto corto sin rutas absolutas


@dataclass(frozen=True)
class VariantFailure:
    """Variante de pipeline que falló en una regla que sí se evalúa con la otra (decisión 29)."""

    rule_id: str
    error_type: str  # nombre de la clase de la excepción (SigmaError, Unsupported, TypeError...)
    reason: str  # código estable, como en `ExcludedRule` (error_pipeline, no_soportado...)
    detail: str = ""  # texto corto sin rutas absolutas (no va al informe)
