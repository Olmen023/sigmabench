"""Evaluador puro de condiciones Sigma ya parseadas por pySigma (decisión 19).

Recibe el árbol que devuelve `SigmaCondition.parse()` (nodos de `sigma.conditions` y valores de
`sigma.types`, con los modificadores ya aplicados por pySigma) y lo convierte en funciones
`evento -> bool` con los regex precompilados. No conoce pipelines ni carga ficheros.

Semántica (Sigma estándar, decisión 19):

- Texto sin distinguir mayúsculas, salvo `cased` y `re`. Comodines `*` y `?` (ambos cruzan saltos
  de línea); sin comodines, la cadena entera. Las mayúsculas se pliegan con `fold_text`:
  `str.lower` carácter a carácter (sin contexto y conservando la longitud; la sigma final cuenta
  como sigma).
- Números y booleanos de la regla se comparan como texto; solo `gt/gte/lt/lte` comparan números.
- Campo ausente: toda comparación positiva es falsa (bajo `not`, la negación la hace verdadera).
  `null` casa con ausente o `""`; `''` solo con `""`.
- Valor del evento que es lista: casa si casa algún elemento.
- `re` usa `re.search` de Python (con flags i/m/s si la regla los pide); un patrón que Python no
  compila lanza `Unsupported` y la regla se excluye.
- `cidr` con `ipaddress` (un valor que no es IP no casa), `exists`, `fieldref`.
- `neq` se evalúa como negación (así lo entrega pySigma 2.x).
- Keywords (valores sin campo), placeholders, modificadores de marca de tiempo y cualquier
  tipo desconocido lanzan `Unsupported`: nunca se convierten en un falso «no dispara».
"""

from __future__ import annotations

import functools
import ipaddress
import math
import operator
import re
from collections.abc import Callable, Iterator
from typing import Any, Final

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SigmaTimestampPart,
    SigmaType,
    SpecialChars,
)

from sigmabench.models import Event

Predicate = Callable[[Event], bool]
TextMatcher = Callable[[str], bool]

# Motivos de `Unsupported` (códigos estables que usa el informe de exclusiones).
NO_SOPORTADO: Final = "no_soportado"
KEYWORDS: Final = "keywords"
PLACEHOLDER: Final = "placeholder"
REGEX_INVALIDO: Final = "regex_invalido"

_MISSING: Final = object()


class Unsupported(Exception):
    """Algo de la regla que el evaluador no sabe evaluar; la regla se excluye con este motivo."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


def _text(value: Any) -> str:
    if isinstance(value, bool):  # como en el XML de Windows, no el «True» de Python
        return "true" if value else "false"
    return "" if value is None else str(value)


def _texts(value: Any) -> list[str]:
    if isinstance(value, list | tuple):
        return [_text(v) for v in value]
    return [_text(value)]


def _on_text(field: str, matcher: TextMatcher) -> Predicate:
    """Predicado sobre el texto del campo (o de algún elemento si es una lista)."""

    def pred(event: Event) -> bool:
        value = event.get(field, _MISSING)
        if value is _MISSING:
            return False
        if isinstance(value, str):
            return matcher(value)
        if isinstance(value, list | tuple):
            return any(matcher(_text(v)) for v in value)
        return matcher(_text(value))

    return pred


def _on_elements(field: str, test: Callable[[Any], bool]) -> Predicate:
    """Como `_on_text` pero el criterio recibe el elemento sin convertir a texto."""

    def pred(event: Event) -> bool:
        value = event.get(field, _MISSING)
        if value is _MISSING:
            return False
        if isinstance(value, list | tuple):
            return any(test(v) for v in value)
        return test(value)

    return pred


@functools.lru_cache(maxsize=4096)
def _fold_char(c: str) -> str:
    low = c.lower()
    if len(low) != 1:
        return c  # «İ» -> «i̇» cambiaría la longitud (y lo que cuenta `?`): se deja igual
    return "σ" if low == "ς" else low


def fold_text(text: str) -> str:
    """Plegado de mayúsculas de las comparaciones de texto (tramo 9).

    `str.lower` sobre la cadena entera depende del contexto («ΑΣ» -> «ας», «ΑΣx» -> «ασx») y
    puede alargarla («İ» -> «i̇»): una regla dejaría de casar con su propio texto o `?` contaría
    mal. Se pliega carácter a carácter. Consecuencia: «İ» solo casa consigo misma, no con «i».
    """
    if text.isascii():
        return text.lower()
    low = text.lower()
    if len(low) == len(text):
        # En CPython la única regla de contexto de `lower` es la sigma final y el único carácter
        # que se alarga es U+0130 («İ»): sin «İ», basta igualar las sigmas (mismo resultado que
        # carácter a carácter, unas 13 veces más rápido con textos largos).
        return low.replace("ς", "σ")
    return "".join(map(_fold_char, text))


def _string_matcher(value: SigmaString) -> TextMatcher:
    cased = isinstance(value, SigmaCasedString)
    parts: list[str | SpecialChars] = []
    for part in value.s:
        if isinstance(part, str):
            if parts and isinstance(parts[-1], str):
                parts[-1] += part
            elif part:
                parts.append(part)
        elif isinstance(part, SpecialChars):
            parts.append(part)
        else:
            raise Unsupported(PLACEHOLDER, "valor con marcador de posición (|expand)")
    multi = SpecialChars.WILDCARD_MULTI

    def fold(text: str) -> str:
        return text if cased else fold_text(text)

    if not parts:
        return lambda t: t == ""
    if all(isinstance(p, str) for p in parts):
        literal = fold("".join(p for p in parts if isinstance(p, str)))
        if cased:
            return lambda t: t == literal
        return lambda t: fold_text(t) == literal
    if parts == [multi]:
        return lambda t: True
    if len(parts) == 2 and parts[0] == multi and isinstance(parts[1], str):
        suffix = fold(parts[1])
        return (
            (lambda t: t.endswith(suffix)) if cased else (lambda t: fold_text(t).endswith(suffix))
        )
    if len(parts) == 2 and parts[1] == multi and isinstance(parts[0], str):
        prefix = fold(parts[0])
        return (
            (lambda t: t.startswith(prefix))
            if cased
            else (lambda t: fold_text(t).startswith(prefix))
        )
    if len(parts) == 3 and parts[0] == multi and parts[2] == multi and isinstance(parts[1], str):
        needle = fold(parts[1])
        return (lambda t: needle in t) if cased else (lambda t: needle in fold_text(t))
    # Tramos entre `*`, cada uno de longitud fija (literales y `?`). Traducir cada `*` a `.*` daba
    # un retroceso n^k con k asteriscos (decisión 39). Basta la primera aparición de cada tramo
    # intermedio: una posterior deja menos texto al resto, que empieza por `*`. El grupo atómico
    # fija esa primera aparición; el último tramo va pegado al final por `fullmatch`.
    segments = [""]
    for p in parts:
        if p == multi:
            segments.append("")
        else:
            segments[-1] += re.escape(fold(p)) if isinstance(p, str) else "."
    pattern = segments[0]
    if len(segments) > 1:
        pattern += "".join(f"(?>.*?{s})" for s in segments[1:-1] if s) + ".*" + segments[-1]
    # Se pliega con `fold_text`, como en los atajos de arriba, y no con `re.IGNORECASE`: este
    # casa «ı» con «I», y la misma regla daría resultados distintos según dónde vayan los
    # comodines.
    compiled = re.compile(pattern, re.DOTALL)
    if cased:
        return lambda t: compiled.fullmatch(t) is not None
    return lambda t: compiled.fullmatch(fold_text(t)) is not None


def _regex_leaf(field: str, value: SigmaRegularExpression) -> Predicate:
    flags = 0
    for flag in value.flags:
        flags |= value.sigma_to_python_flags[flag]
    try:
        compiled = re.compile(str(value.regexp), flags)
    except (re.error, OverflowError, RecursionError) as exc:
        # RE2 acepta patrones que `re` rechaza con OverflowError (repetición enorme) o con
        # RecursionError (anidamiento profundo): son la misma clase de regla no evaluable.
        raise Unsupported(REGEX_INVALIDO, f"Python no compila el patrón: {exc}") from exc
    return _on_text(field, lambda t: compiled.search(t) is not None)


def _cidr_leaf(field: str, value: SigmaCIDRExpression) -> Predicate:
    network = value.network

    def test(text: str) -> bool:
        try:
            address = ipaddress.ip_address(text.strip())
        except ValueError:
            return False
        return address.version == network.version and address in network

    return _on_text(field, test)


_COMPARE: Final[dict[CompareOperators, Callable[[Any, Any], bool]]] = {
    CompareOperators.LT: operator.lt,
    CompareOperators.LTE: operator.le,
    CompareOperators.GT: operator.gt,
    CompareOperators.GTE: operator.ge,
}


def _as_number(value: Any) -> float | int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        try:
            number = float(value.strip())
        except ValueError:
            return None
        return number if math.isfinite(number) else None
    return None


def _compare_leaf(field: str, value: SigmaCompareExpression) -> Predicate:
    compare = _COMPARE.get(value.op)
    if compare is None:
        raise Unsupported(NO_SOPORTADO, f"modificador de comparación {value.op.name.lower()}")
    limit = value.number.number

    def test(item: Any) -> bool:
        number = _as_number(item)
        return number is not None and compare(number, limit)

    return _on_elements(field, test)


def _fieldref_leaf(field: str, ref: SigmaFieldReference) -> Predicate:
    other, cased, starts, ends = ref.field, ref.cased, ref.starts_with, ref.ends_with

    def compare(a: str, b: str) -> bool:
        if not cased:
            a, b = fold_text(a), fold_text(b)
        if starts and ends:
            return b in a
        if starts:
            return a.startswith(b)
        if ends:
            return a.endswith(b)
        return a == b

    def pred(event: Event) -> bool:
        left = event.get(field, _MISSING)
        right = event.get(other, _MISSING)
        if left is _MISSING or right is _MISSING:
            return False
        rights = _texts(right)
        return any(compare(a, b) for a in _texts(left) for b in rights)

    return pred


def _null_leaf(field: str) -> Predicate:
    def pred(event: Event) -> bool:
        value = event.get(field, _MISSING)
        if value is _MISSING:
            return True
        if isinstance(value, list | tuple):
            return any(v is None or v == "" for v in value)
        return value is None or value == ""

    return pred


def _expansion_values(value: SigmaExpansion) -> Iterator[SigmaType]:
    for item in value.values:
        if isinstance(item, SigmaExpansion):
            yield from _expansion_values(item)
        else:
            yield item


def _any(preds: list[Predicate]) -> Predicate:
    if len(preds) == 1:
        return preds[0]
    ps = tuple(preds)

    def pred(event: Event) -> bool:
        return any(p(event) for p in ps)

    return pred


def all_of(preds: list[Predicate]) -> Predicate:
    """Conjunción con cortocircuito; la conjunción vacía es verdadera."""
    if len(preds) == 1:
        return preds[0]
    ps = tuple(preds)

    def pred(event: Event) -> bool:
        for p in ps:  # noqa: SIM110 - bucle explícito: es el camino caliente
            if not p(event):
                return False
        return True

    return pred


def compile_leaf(field: str, value: SigmaType) -> Predicate:
    """Compila `campo <modificadores> valor` a un predicado."""
    # Orden importa: las subclases antes que sus bases.
    if isinstance(value, SigmaExpansion):
        return _any([compile_leaf(field, v) for v in _expansion_values(value)])
    if isinstance(value, SigmaNull):
        return _null_leaf(field)
    if isinstance(value, SigmaExists):
        wanted = bool(value.exists)
        return lambda event: (field in event) == wanted
    if isinstance(value, SigmaRegularExpression):
        return _regex_leaf(field, value)
    if isinstance(value, SigmaCIDRExpression):
        return _cidr_leaf(field, value)
    if isinstance(value, SigmaCompareExpression):
        return _compare_leaf(field, value)
    if isinstance(value, SigmaFieldReference):
        return _fieldref_leaf(field, value)
    if isinstance(value, SigmaTimestampPart):
        raise Unsupported(NO_SOPORTADO, "modificador de marca de tiempo")
    if isinstance(value, SigmaString):  # incluye SigmaCasedString
        return _on_text(field, _string_matcher(value))
    if isinstance(value, SigmaNumber):
        literal = str(value.number).lower()
        return _on_text(field, lambda t: fold_text(t) == literal)
    if isinstance(value, SigmaBool):
        literal = str(value.boolean).lower()
        return _on_text(field, lambda t: fold_text(t) == literal)
    raise Unsupported(NO_SOPORTADO, f"tipo de valor {type(value).__name__}")


def compile_condition(node: Any) -> Predicate:
    """Compila un nodo del árbol de condición de pySigma."""
    if isinstance(node, ConditionAND):
        return all_of([compile_condition(arg) for arg in node.args])
    if isinstance(node, ConditionOR):
        return _any([compile_condition(arg) for arg in node.args])
    if isinstance(node, ConditionNOT):
        if len(node.args) != 1:
            raise Unsupported(NO_SOPORTADO, "negación con argumentos inesperados")
        inner = compile_condition(node.args[0])
        return lambda event: not inner(event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return compile_leaf(node.field, node.value)
    if isinstance(node, ConditionValueExpression):
        raise Unsupported(KEYWORDS, "valores sin campo (EVTX no trae el mensaje renderizado)")
    raise Unsupported(NO_SOPORTADO, f"nodo {type(node).__name__}")


def flatten_and(node: Any) -> list[Any]:
    """Aplana las conjunciones anidadas: `a and (b and c)` -> [a, b, c]."""
    if isinstance(node, ConditionAND):
        out: list[Any] = []
        for arg in node.args:
            out.extend(flatten_and(arg))
        return out
    return [node]


def node_key(node: Any) -> str:
    """Clave canónica (insensible al orden de AND/OR) para agrupar condiciones idénticas."""
    if isinstance(node, ConditionAND | ConditionOR):
        op = "and" if isinstance(node, ConditionAND) else "or"
        return f"{op}({','.join(sorted(node_key(a) for a in node.args))})"
    if isinstance(node, ConditionNOT):
        return f"not({','.join(node_key(a) for a in node.args)})"
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return f"{node.field}={type(node.value).__name__}:{node.value!r}"
    return f"{type(node).__name__}"
