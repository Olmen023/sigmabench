"""Ejecuta un motor sobre las muestras y recoge qué reglas disparan en cada fichero."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from sigma_bench.interfaces import EventReader, RuleEngine
from sigma_bench.models import Event, RuleInfo, Sample


@dataclass(frozen=True)
class SampleResult:
    sample: Sample
    event_count: int
    fired: dict[str, int]  # rule_id -> eventos disparados
    error: str | None = None


@dataclass
class RunResult:
    rules: Sequence[RuleInfo]
    samples: list[SampleResult] = field(default_factory=list)


def run(
    engine: RuleEngine, reader: EventReader, rules: Sequence[RuleInfo], samples: Sequence[Sample]
) -> RunResult:
    """Un fichero ilegible no aborta la ejecución: queda con `error` y se declara en el informe."""
    result = RunResult(rules=rules)
    for sample in samples:
        try:
            counter = _Counter()
            fired = dict(engine.match(counter.wrap(reader.read(sample.path))))
            result.samples.append(SampleResult(sample, counter.n, fired))
        except (OSError, ValueError) as exc:
            result.samples.append(SampleResult(sample, 0, {}, error=_safe_error(exc, sample)))
    return result


# Ruta absoluta que quede tras las sustituciones: unidad de Windows, UNC o POSIX tras
# espacio, comilla o inicio. Consume hasta el siguiente espacio o comilla.
_ABS_PATH = re.compile(r"(^|[\s'\"(\[])(?:[A-Za-z]:[\\/]|\\\\|/(?=[^\s/'\"]))[^\s'\"),;\]]*")


def _safe_error(exc: OSError | ValueError, sample: Sample) -> str:
    """Texto de error sin rutas absolutas: el informe es público y debe ser reproducible."""
    kind = type(exc).__name__
    if isinstance(exc, OSError):
        return f"{kind}: {exc.strerror or 'error de E/S'}"
    text = str(exc)
    parent = sample.path.parent
    rel_parent = PurePosixPath(sample.rel_path).parent.as_posix()
    for old, new in (
        (str(sample.path), sample.rel_path),
        (sample.path.as_posix(), sample.rel_path),
        (str(parent), rel_parent),
        (parent.as_posix(), rel_parent),
    ):
        text = text.replace(old, new)
    text = _ABS_PATH.sub(r"\g<1><ruta>", text)
    return f"{kind}: {text}"


class _Counter:
    def __init__(self) -> None:
        self.n = 0

    def wrap(self, it: Iterator[Event]) -> Iterator[Event]:
        for item in it:
            self.n += 1
            yield item
