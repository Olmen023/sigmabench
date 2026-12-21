"""Tipos de datos compartidos. Sin dependencias externas."""

from __future__ import annotations

import re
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
    # Campo `author` de la regla sin correos (decisión 34); None si no lo trae o queda vacío.
    author: str | None = None
    author_email_omitted: bool = False  # se quitó algún correo del campo `author`


@dataclass(frozen=True)
class ExcludedRule:
    """Regla cargada pero no evaluada, con su motivo."""

    rule_id: str  # id UUID de la regla; la ruta relativa si no tiene id
    source: str  # ruta relativa del fichero, con "/"
    reason: str  # código estable (ver `pysigma_engine`)
    detail: str = ""  # texto corto sin rutas absolutas
    author: str | None = None  # campo `author` sin correos; None si no lo trae o queda vacío
    author_email_omitted: bool = False  # se quitó algún correo del campo `author`


@dataclass(frozen=True)
class VariantFailure:
    """Variante de pipeline que falló en una regla que sí se evalúa con la otra (decisión 29)."""

    rule_id: str
    error_type: str  # nombre de la clase de la excepción (SigmaError, Unsupported, TypeError...)
    reason: str  # código estable, como en `ExcludedRule` (error_pipeline, no_soportado...)
    detail: str = ""  # texto corto sin rutas absolutas (no va al informe)


# Decisión 34: los correos nunca llegan al informe. La atribución DRL la completa el enlace a la
# regla fijado por commit, que lleva al campo `author` íntegro en SigmaHQ.
EMAIL_RE = re.compile(r"<?(?:mailto:)?[\w.+-]+@[\w-]+(?:\.[\w-]+)+>?")
_EMPTY_BRACKETS = re.compile(r"\(\s*\)|\[\s*\]|<\s*>")
_ONLY_ALIAS = re.compile(r"\((@[\w.-]+)\)")
_MAX_PASSES = 32
_SEPARATORS = re.compile(r"\s*([,;])\s*(?:[,;]\s*)*")


# Como EMAIL_RE, pero la parte local solo empieza donde empieza un tramo de `[\w.+-]`. Con
# `search`, EMAIL_RE probaba cada posición del tramo y recorría el resto: coste cuadrático en un
# tramo largo sin correo (decisión 39). Dentro de un tramo, todas las posiciones casan o fallan a
# la vez (la parte local llega hasta el final del tramo), así que basta con su inicio.
_EMAIL_AT_RUN_START = re.compile(r"<?(?:mailto:)?(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+>?")


def remove_emails(text: str) -> tuple[str, int]:
    """Igual que `EMAIL_RE.subn("", text)`, en tiempo lineal."""
    parts: list[str] = []
    pos = count = 0
    while True:
        # Tras un correo, la búsqueda sigue a media palabra (`a@b.c+d@e.f`): esa posición se
        # prueba aparte, como hacía `subn`; el resto del tramo falla igual que ella.
        m = EMAIL_RE.match(text, pos) or _EMAIL_AT_RUN_START.search(text, pos)
        if m is None:
            break
        parts.append(text[pos : m.start()])
        pos = m.end()
        count += 1
    parts.append(text[pos:])
    return "".join(parts), count


def _tidy(text: str) -> str:
    """Limpia huecos y signos que deja un correo quitado, hasta un punto fijo (con tope)."""
    # Quitar un hueco puede dejar otro alrededor; el autor es entrada no confiable y cada
    # pasada solo quita un nivel de corchetes vacíos anidados.
    for _ in range(_MAX_PASSES):
        previous = text
        text = re.sub(r"\s+", " ", text)
        text = _SEPARATORS.sub(lambda m: f"{m.group(1)} ", text)  # «a, , b» -> «a, b»
        text = re.sub(r"([(\[<])\s*[,;]\s*", r"\1", text)  # «(, x» -> «(x»
        text = re.sub(r"\s*[,;]\s*([)\]>])", r"\1", text)  # «x, )» -> «x)»
        text = re.sub(r"\s+([)\]>.])", r"\1", text)  # «x )» -> «x)»
        text = _EMPTY_BRACKETS.sub("", text)
        if text == previous:
            break
    text = text.strip(" ,;/-.")
    text = re.sub(r"\(\s*(@[\w.-]+)\s*\)", r"(\1)", text)
    if _ONLY_ALIAS.fullmatch(text):
        text = text[1:-1]
    return text


def clean_author(raw: str | None) -> tuple[str | None, bool]:
    """(`author` sin correos, si se quitó alguno). Vacío tras limpiar -> None."""
    if raw is None:
        return None, False
    text, removed = remove_emails(raw)
    if not removed:
        return raw, False
    # Quitar un correo o limpiar los huecos puede juntar dos mitades en otro correo nuevo
    # (`x@<a@ejemplo.org>ejemplo.org` -> `x@ejemplo.org`): se repite hasta que no quede
    # ninguno, con tope. Si aun así queda alguno, no se conserva nada del texto.
    for _ in range(_MAX_PASSES):
        text = _tidy(text)
        stripped, again = remove_emails(text)
        if not again:
            return (text or None), True
        text = stripped
    return None, True
