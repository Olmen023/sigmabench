"""Semántica del evaluador (decisión 19): un caso por modificador, con reglas escritas a mano.

Cada regla se construye con pySigma desde un dict, así que los modificadores (`contains`,
`base64offset`, `windash`...) los aplica pySigma y el evaluador solo ve los valores resultantes.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest
from sigma.rule import SigmaRule

from sigmabench.sigma_eval import (
    KEYWORDS,
    NO_SOPORTADO,
    PLACEHOLDER,
    REGEX_INVALIDO,
    Unsupported,
    compile_condition,
)

Event = dict[str, Any]


def _predicate(selection: dict[str, Any] | None = None, **extra: Any) -> Any:
    """Compila una regla; `selection` es la detección `selection`, `extra` otras (y condition)."""
    detection: dict[str, Any] = dict(extra)
    if selection is not None:
        detection["selection"] = selection
    detection.setdefault("condition", "selection")
    rule = SigmaRule.from_dict(
        {
            "title": "t",
            "logsource": {"product": "windows", "service": "security"},
            "detection": detection,
        }
    )
    tree = rule.detection.parsed_condition[0].parse()
    return compile_condition(tree)


# (identificador, selección, evento, ¿dispara?)
CASES: list[tuple[str, dict[str, Any], Event, bool]] = [
    # Texto: igualdad sin distinguir mayúsculas y de cadena completa.
    ("igual-ignora-mayusculas", {"F": "Abc"}, {"F": "aBC"}, True),
    ("igual-es-cadena-completa", {"F": "abc"}, {"F": "abcd"}, False),
    ("contains", {"F|contains": "bc"}, {"F": "aBCd"}, True),
    ("contains-no", {"F|contains": "xx"}, {"F": "abcd"}, False),
    ("startswith", {"F|startswith": "ab"}, {"F": "ABcd"}, True),
    ("startswith-no", {"F|startswith": "cd"}, {"F": "abcd"}, False),
    ("endswith", {"F|endswith": "cd"}, {"F": "abCD"}, True),
    ("endswith-no", {"F|endswith": "ab"}, {"F": "abcd"}, False),
    ("contains-all-si", {"F|contains|all": ["a", "d"]}, {"F": "abcd"}, True),
    ("contains-all-no", {"F|contains|all": ["a", "z"]}, {"F": "abcd"}, False),
    # Comodines y escapes.
    ("comodin-multi", {"F": "a*d"}, {"F": "abcd"}, True),
    ("comodin-multi-cruza-saltos", {"F": "a*c"}, {"F": "a\nb\nc"}, True),
    ("comodin-multi-en-medio-y-final", {"F": "a*c*"}, {"F": "abcd"}, True),
    ("comodin-simple", {"F": "a?c"}, {"F": "abc"}, True),
    ("comodin-simple-no-es-vacio", {"F": "a?c"}, {"F": "ac"}, False),
    ("comodin-simple-cruza-saltos", {"F": "a?c"}, {"F": "a\nc"}, True),
    ("escape-asterisco-literal", {"F": r"a\*b"}, {"F": "a*b"}, True),
    ("escape-asterisco-no-comodin", {"F": r"a\*b"}, {"F": "axb"}, False),
    ("escape-interrogante-literal", {"F": r"a\?b"}, {"F": "axb"}, False),
    ("barra-doble-luego-comodin", {"F": r"C:\\*"}, {"F": "C:\\Windows"}, True),
    ("barra-simple-ante-letra-es-literal", {"F": r"C:\Windows"}, {"F": "c:\\windows"}, True),
    ("regex-metacaracteres-en-literal", {"F|contains": "a.b(c)"}, {"F": "xa.b(c)x"}, True),
    ("regex-metacaracteres-no-son-regex", {"F|contains": "a.b"}, {"F": "axb"}, False),
    # Camino general de comodines (regex con fullmatch); ver docs/mutaciones.md.
    ("comodin-multi-admite-vacio", {"F": "a*d"}, {"F": "ad"}, True),
    ("comodin-en-medio-ignora-mayusculas", {"F": "a*D"}, {"F": "ABcd"}, True),
    ("comodin-es-cadena-completa", {"F": "a?c"}, {"F": "xabcx"}, False),
    ("comodin-literal-con-metacaracteres", {"F": "x.y?"}, {"F": "x.yq"}, True),
    ("comodin-metacaracteres-no-son-regex", {"F": "x.y?"}, {"F": "xzyq"}, False),
    # Plegado sin contexto y que conserva la longitud (tramo 9): `str.lower` pliega la sigma
    # final según lo que la rodea («ΑΣ» -> «ας», «ΑΣx» -> «ασx») e «İ» en dos caracteres.
    ("sigma-final-igual-literal", {"F": "ΑΣ"}, {"F": "ας"}, True),
    ("sigma-final-startswith", {"F|startswith": "ΑΣ"}, {"F": "ΑΣx"}, True),
    ("sigma-final-contains", {"F|contains": "ΑΣ"}, {"F": "ΑΣx"}, True),
    ("sigma-final-comodin-en-medio", {"F": "ΑΣ*Β"}, {"F": "ΑΣxΒ"}, True),
    ("sigma-final-comodines-ordenados", {"F": "*ΑΣ*Β*"}, {"F": "ΑΣxΒ"}, True),
    ("sigma-final-sufijo-comodin", {"F": "x*σ"}, {"F": "xΣ"}, True),
    ("i-con-punto-es-un-caracter-para-interrogacion", {"F": "a?b"}, {"F": "aİb"}, True),
    ("i-sin-punto-no-es-i", {"F": "a*ı"}, {"F": "aI"}, False),
    # cased
    ("cased-si", {"F|cased": "Abc"}, {"F": "Abc"}, True),
    # Un booleano del evento se compara como lo escribe Windows en el XML: `true`, no `True`.
    ("booleano-evento-cased", {"F|cased": "true"}, {"F": True}, True),
    ("booleano-evento-re", {"F|re": "^false$"}, {"F": [False]}, True),
    # pySigma redondea a float un límite mayor que 2^53: el evento se redondea igual (decisión 48).
    ("gte-entero-enorme-igual", {"N|gte": 2**64 - 1}, {"N": str(2**64 - 1)}, True),
    ("cased-no", {"F|cased": "Abc"}, {"F": "abc"}, False),
    ("cased-contains-no", {"F|cased|contains": "ABC"}, {"F": "xabcx"}, False),
    # Vía rápida de prefijo/sufijo: con `cased` no se pliegan mayúsculas (ni regla ni evento).
    ("cased-startswith-si", {"F|cased|startswith": "Abc"}, {"F": "Abcd"}, True),
    ("cased-startswith-no-minusculas", {"F|cased|startswith": "Abc"}, {"F": "abcd"}, False),
    ("cased-startswith-no-mayusculas", {"F|cased|startswith": "abc"}, {"F": "ABCd"}, False),
    ("cased-endswith-si", {"F|cased|endswith": "Exe"}, {"F": "a.Exe"}, True),
    ("cased-endswith-no-minusculas", {"F|cased|endswith": "Exe"}, {"F": "a.exe"}, False),
    ("cased-endswith-no-mayusculas", {"F|cased|endswith": "exe"}, {"F": "a.EXE"}, False),
    # re: búsqueda (no cadena completa), distingue mayúsculas, flags i/m/s.
    ("re-busca", {"F|re": "b.d"}, {"F": "abcde"}, True),
    ("re-distingue-mayusculas", {"F|re": "ABC"}, {"F": "abc"}, False),
    ("re-flag-i", {"F|re|i": "ABC"}, {"F": "abc"}, True),
    ("re-sin-m-no-ancla-lineas", {"F|re": "^b$"}, {"F": "a\nb\nc"}, False),
    ("re-flag-m", {"F|re|m": "^b$"}, {"F": "a\nb\nc"}, True),
    ("re-sin-s-punto-no-cruza", {"F|re": "a.b"}, {"F": "a\nb"}, False),
    ("re-flag-s", {"F|re|s": "a.b"}, {"F": "a\nb"}, True),
    ("re-no-casa", {"F|re": "^z"}, {"F": "abc"}, False),
    # cidr
    ("cidr-v4-dentro", {"IP|cidr": "10.0.0.0/8"}, {"IP": "10.1.2.3"}, True),
    ("cidr-v4-fuera", {"IP|cidr": "10.0.0.0/8"}, {"IP": "11.0.0.1"}, False),
    ("cidr-no-es-ip", {"IP|cidr": "10.0.0.0/8"}, {"IP": "no-es-ip"}, False),
    ("cidr-v6-dentro", {"IP|cidr": "fe80::/10"}, {"IP": "fe80::1"}, True),
    ("cidr-version-distinta", {"IP|cidr": "10.0.0.0/8"}, {"IP": "::1"}, False),
    ("cidr-con-espacios", {"IP|cidr": "10.0.0.0/8"}, {"IP": " 10.1.2.3 "}, True),
    # exists
    ("exists-true-presente", {"F|exists": True}, {"F": "x"}, True),
    ("exists-true-presente-vacio", {"F|exists": True}, {"F": ""}, True),
    ("exists-true-ausente", {"F|exists": True}, {"G": "x"}, False),
    ("exists-false-ausente", {"F|exists": False}, {"G": "x"}, True),
    ("exists-false-presente", {"F|exists": False}, {"F": "x"}, False),
    # Comparaciones numéricas
    ("gt-si", {"N|gt": 5}, {"N": 6}, True),
    ("gt-igual-no", {"N|gt": 5}, {"N": 5}, False),
    ("gt-texto-numerico", {"N|gt": 5}, {"N": "7"}, True),
    ("gt-decimal", {"N|gt": 5}, {"N": "5.5"}, True),
    ("gt-no-numerico", {"N|gt": 5}, {"N": "abc"}, False),
    ("gt-ausente", {"N|gt": 5}, {"M": 9}, False),
    ("gt-booleano-no-es-numero", {"N|gt": 0}, {"N": True}, False),
    ("gt-infinito-no-es-numero", {"N|gt": 5}, {"N": "inf"}, False),
    ("gte-igual", {"N|gte": 5}, {"N": 5}, True),
    ("gte-menor", {"N|gte": 5}, {"N": 4}, False),
    ("lt-si", {"N|lt": 5}, {"N": 4}, True),
    ("lt-igual-no", {"N|lt": 5}, {"N": 5}, False),
    ("lte-igual", {"N|lte": 5}, {"N": 5}, True),
    ("lte-mayor", {"N|lte": 5}, {"N": 6}, False),
    # fieldref
    ("fieldref-igual", {"A|fieldref": "B"}, {"A": "x", "B": "X"}, True),
    ("fieldref-distinto", {"A|fieldref": "B"}, {"A": "x", "B": "y"}, False),
    ("fieldref-otro-ausente", {"A|fieldref": "B"}, {"A": "x"}, False),
    ("fieldref-startswith", {"A|fieldref|startswith": "B"}, {"A": "foobar", "B": "FOO"}, True),
    ("fieldref-endswith", {"A|fieldref|endswith": "B"}, {"A": "foobar", "B": "bar"}, True),
    ("fieldref-contains", {"A|fieldref|contains": "B"}, {"A": "xfoox", "B": "foo"}, True),
    ("fieldref-contains-no", {"A|fieldref|contains": "B"}, {"A": "xfox", "B": "foo"}, False),
    ("fieldref-cased-no", {"A|cased|fieldref": "B"}, {"A": "x", "B": "X"}, False),
    ("fieldref-lista-alguno", {"A|fieldref": "B"}, {"A": ["x", "y"], "B": "Y"}, True),
    # null y cadena vacía
    ("null-ausente", {"F": None}, {"G": "x"}, True),
    ("null-vacio", {"F": None}, {"F": ""}, True),
    ("null-con-valor", {"F": None}, {"F": "x"}, False),
    ("null-none-del-evento", {"F": None}, {"F": None}, True),
    ("null-lista-con-vacio", {"F": None}, {"F": ["a", ""]}, True),
    ("vacio-ausente-no-casa", {"F": ""}, {"G": "x"}, False),
    ("vacio-casa-vacio", {"F": ""}, {"F": ""}, True),
    ("vacio-no-casa-con-valor", {"F": ""}, {"F": "x"}, False),
    # Campo ausente: toda comparación positiva es falsa
    ("ausente-igual", {"F": "x"}, {"G": "x"}, False),
    ("ausente-contains", {"F|contains": "x"}, {"G": "x"}, False),
    ("ausente-re", {"F|re": ".*"}, {"G": "x"}, False),
    ("ausente-cidr", {"F|cidr": "0.0.0.0/0"}, {"G": "1.1.1.1"}, False),
    ("ausente-comodin-total", {"F": "*"}, {"G": "x"}, False),
    ("comodin-total-presente-vacio", {"F": "*"}, {"F": ""}, True),
    # Lista en la regla: alguno de, o todos con `all`
    ("lista-regla-alguno", {"F": ["a", "b"]}, {"F": "B"}, True),
    ("lista-regla-ninguno", {"F": ["a", "b"]}, {"F": "c"}, False),
    ("lista-regla-endswith", {"F|endswith": [".exe", ".dll"]}, {"F": "x.DLL"}, True),
    # Lista en el evento: casa si casa algún elemento
    ("lista-evento-alguno", {"F": "b"}, {"F": ["a", "B"]}, True),
    ("lista-evento-ninguno", {"F": "z"}, {"F": ["a", "b"]}, False),
    ("lista-evento-contains", {"F|contains": "cm"}, {"F": ["x", "a cmd b"]}, True),
    ("lista-evento-numeros", {"N|gt": 5}, {"N": [1, 9]}, True),
    ("lista-evento-vacia-no-casa", {"F": "a"}, {"F": []}, False),
    # Número y texto
    ("numero-regla-entero-evento", {"EventID": 4688}, {"EventID": 4688}, True),
    ("numero-regla-texto-evento", {"EventID": 4688}, {"EventID": "4688"}, True),
    ("numero-regla-otro", {"EventID": 4688}, {"EventID": 4689}, False),
    ("texto-regla-entero-evento", {"F": "4688"}, {"F": 4688}, True),
    ("numero-no-es-prefijo", {"F": 46}, {"F": 4688}, False),
    ("booleano", {"F": True}, {"F": True}, True),
    ("booleano-falso", {"F": True}, {"F": False}, False),
    # Expansiones de pySigma: base64, base64offset, wide, windash
    ("base64", {"F|base64": "foo"}, {"F": base64.b64encode(b"foo").decode()}, True),
    ("base64-otro", {"F|base64": "foo"}, {"F": base64.b64encode(b"bar").decode()}, False),
    (
        "base64offset-desplazamiento-0",
        {"F|base64offset|contains": "foo"},
        {"F": base64.b64encode(b"foo and more text").decode()},
        True,
    ),
    (
        "base64offset-desplazamiento-1",
        {"F|base64offset|contains": "foo"},
        {"F": base64.b64encode(b"A foo and more text").decode()},
        True,
    ),
    (
        "base64offset-desplazamiento-2",
        {"F|base64offset|contains": "foo"},
        {"F": base64.b64encode(b"AB foo and more text").decode()},
        True,
    ),
    (
        "base64offset-sin-texto",
        {"F|base64offset|contains": "foo"},
        {"F": base64.b64encode(b"nothing to see").decode()},
        False,
    ),
    ("wide", {"F|wide": "ab"}, {"F": "a\x00b\x00"}, True),
    ("wide-no-es-ascii", {"F|wide": "ab"}, {"F": "ab"}, False),
    ("windash-guion", {"F|contains|windash": " -enc"}, {"F": "ps -enc abc"}, True),
    ("windash-barra", {"F|contains|windash": " -enc"}, {"F": "ps /enc abc"}, True),
    ("windash-raya", {"F|contains|windash": " -enc"}, {"F": "ps \u2013enc abc"}, True),
    ("windash-ninguno", {"F|contains|windash": " -enc"}, {"F": "ps enc abc"}, False),
    # neq en pySigma 2.x es la negación
    ("neq-niega", {"F|neq": "x"}, {"F": "y"}, True),
    ("neq-ausente-es-verdadero", {"F|neq": "x"}, {"G": "y"}, True),
    ("neq-igual-no", {"F|neq": "x"}, {"F": "x"}, False),
]


@pytest.mark.parametrize(
    ("selection", "event", "expected"),
    [pytest.param(s, e, x, id=i) for i, s, e, x in CASES],
)
def test_modificador(selection: dict[str, Any], event: Event, expected: bool) -> None:
    assert _predicate(selection)(event) is expected


def test_campo_ausente_bajo_not_es_verdadero() -> None:
    pred = _predicate({"F": "x"}, filtro={"G": "y"}, condition="selection and not filtro")
    assert pred({"F": "x"}) is True  # G ausente: la comparación positiva es falsa, el not la voltea
    assert pred({"F": "x", "G": "y"}) is False
    assert pred({"F": "x", "G": "z"}) is True


def test_valor_lista_del_evento_bajo_not() -> None:
    pred = _predicate({"F": "x"}, filtro={"G": "b"}, condition="selection and not filtro")
    assert pred({"F": "x", "G": ["a", "b"]}) is False  # un elemento casa: el filtro dispara
    assert pred({"F": "x", "G": ["a", "c"]}) is True


@pytest.mark.parametrize(
    ("quantifier", "event", "expected"),
    [
        ("1 of sel_*", {"A": "a"}, True),
        ("1 of sel_*", {"A": "zz", "B": "b"}, True),
        ("1 of sel_*", {"A": "zz", "B": "zz"}, False),
        ("all of sel_*", {"A": "a", "B": "b"}, True),
        ("all of sel_*", {"A": "a"}, False),
        ("any of sel_*", {"B": "b"}, True),
        ("1 of them", {"B": "b"}, True),
        ("all of them", {"A": "a"}, False),
    ],
)
def test_uno_o_todos_con_patron(quantifier: str, event: Event, expected: bool) -> None:
    pred = _predicate(
        None,
        sel_a={"A": "a"},
        sel_b={"B": "b"},
        condition=quantifier,
    )
    assert pred(event) is expected


def test_or_y_and_entre_detecciones() -> None:
    pred = _predicate(
        {"A": "a"}, otra={"B": "b"}, condition="selection or (otra and not selection)"
    )
    assert pred({"A": "a"}) is True
    assert pred({"B": "b"}) is True
    assert pred({"C": "c"}) is False


def test_keywords_se_rechazan() -> None:
    with pytest.raises(Unsupported) as info:
        _predicate(None, kw=["texto suelto"], condition="kw")
    assert info.value.reason == KEYWORDS


def test_marca_de_tiempo_no_soportada() -> None:
    with pytest.raises(Unsupported) as info:
        _predicate({"T|hour": 3})
    assert info.value.reason == NO_SOPORTADO


def test_placeholder_no_soportado() -> None:
    with pytest.raises(Unsupported) as info:
        _predicate({"F|expand": "%admins%"})
    assert info.value.reason == PLACEHOLDER


def test_regex_que_python_no_compila() -> None:
    # RE2 (el motor de validación de pySigma) acepta \pL; `re` de Python no.
    with pytest.raises(Unsupported) as info:
        _predicate({"F|re": r"\pL+"})
    assert info.value.reason == REGEX_INVALIDO
