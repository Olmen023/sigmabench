"""Ejecuta un motor sobre las muestras y recoge qué reglas disparan en cada fichero."""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from sigmabench.interfaces import CountsSkipped, EventReader, ReportsVariantHits, RuleEngine
from sigmabench.models import Event, RuleInfo, Sample


@dataclass(frozen=True)
class SampleResult:
    sample: Sample
    event_count: int
    fired: dict[str, int]  # rule_id -> eventos disparados
    error: str | None = None
    records_skipped: int = 0  # registros EVTX ilegibles que el lector saltó
    # {variante: {rule_id: eventos}} si el motor desglosa por variante (`ReportsVariantHits`).
    variant_fired: dict[str, dict[str, int]] | None = None


@dataclass
class RunResult:
    rules: Sequence[RuleInfo]
    samples: list[SampleResult] = field(default_factory=list)
    variants_reported: bool = False  # el motor desglosa los disparos por variante


# Aviso de progreso: (nº de muestra empezando en 1, total, muestra).
Progress = Callable[[int, int, Sample], None]


def run(
    engine: RuleEngine,
    reader: EventReader,
    rules: Sequence[RuleInfo],
    samples: Sequence[Sample],
    progress: Progress | None = None,
) -> RunResult:
    """Un fichero ilegible no aborta la ejecución: queda con `error` y se declara en el informe."""
    reports_variants = isinstance(engine, ReportsVariantHits)
    result = RunResult(rules=rules, variants_reported=reports_variants)
    for n, sample in enumerate(samples, 1):
        if progress is not None:
            progress(n, len(samples), sample)
        try:
            counter = _Counter()
            fired = dict(engine.match(counter.wrap(reader.read(sample.path))))
            variant_fired = (
                {v: dict(h) for v, h in engine.last_variant_hits.items()}
                if isinstance(engine, ReportsVariantHits)
                else None
            )
            result.samples.append(
                SampleResult(
                    sample,
                    counter.n,
                    fired,
                    records_skipped=_skipped(reader),
                    variant_fired=variant_fired,
                )
            )
        except (OSError, ValueError) as exc:
            result.samples.append(
                SampleResult(
                    sample, 0, {}, error=_safe_error(exc, sample), records_skipped=_skipped(reader)
                )
            )
    return result


def _skipped(reader: EventReader) -> int:
    """Registros saltados en la última lectura, si el lector los cuenta (`CountsSkipped`)."""
    return reader.records_skipped if isinstance(reader, CountsSkipped) else 0


# Inicio de una ruta absoluta: unidad de Windows (sin exigir separador delante, así cubre
# `x=C:\a` y `file:///C:/a`), UNC, o `/` absoluto tras inicio, espacio, comilla, `=`, `:`,
# `(` o `[`. `a/b`, `3/4` o `http://host/x` no empiezan una ruta.
_PATH_START = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z]:[\\/]"
    r"|(?<![A-Za-z0-9\\])\\\\"
    r"|(?<![^\s'\"=:(\[])/(?=[^\s/'\"])"
)
# Resto de una ruta sin comillas: un tramo hasta espacio/comilla/`)`/`,`/`;`/`]`, y tramos
# siguientes separados por espacios mientras contengan un separador (`usuario ejemplo\x.json`).
_PATH_REST = re.compile(r"[^\s'\"),;\]]*(?:[ ]+(?=[^\s'\"),;\]\\/]*[\\/])[^\s'\"),;\]]+)*")


def _mask_absolute_paths(text: str) -> str:
    out: list[str] = []
    pos = 0
    while (m := _PATH_START.search(text, pos)) is not None:
        start = m.start()
        quote = text[start - 1] if start > 0 and text[start - 1] in "'\"" else ""
        close = text.find(quote, m.end()) if quote else -1
        if close != -1 and "\n" not in text[start:close]:
            end = close  # entre comillas: hasta la comilla de cierre
        else:
            rest = _PATH_REST.match(text, m.end())
            end = rest.end() if rest else m.end()
        out.append(text[pos:start])
        out.append("<ruta>")
        pos = max(end, m.end())
    out.append(text[pos:])
    return "".join(out)


def _mask_home(text: str) -> str:
    """Sustituye el directorio personal del usuario por `~` (incluido si tiene espacios)."""
    flags = re.IGNORECASE if os.name == "nt" else 0
    home = Path.home()
    for variant in {str(home), home.as_posix()}:
        if len(variant) > 3:
            text = re.sub(re.escape(variant) + r"(?![\w-])", "~", text, flags=flags)
    return text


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
    return f"{kind}: {_mask_absolute_paths(_mask_home(text))}"


class _Counter:
    def __init__(self) -> None:
        self.n = 0

    def wrap(self, it: Iterator[Event]) -> Iterator[Event]:
        for item in it:
            self.n += 1
            yield item
