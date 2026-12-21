"""Pruebas que matan los supervivientes de la ronda 6 de mutación (decisión 44).

Cada prueba cita el mutante de `docs/mutaciones.md` que mata.
"""

from __future__ import annotations

from typing import Any

from sigma.rule import SigmaRule

from sigmabench.models import clean_author
from sigmabench.sigma_eval import compile_condition


def _predicate(selection: dict[str, Any]) -> Any:
    rule = SigmaRule.from_dict(
        {
            "title": "t",
            "logsource": {"product": "windows", "service": "security"},
            "detection": {"selection": selection, "condition": "selection"},
        }
    )
    return compile_condition(rule.detection.parsed_condition[0].parse())


def test_fieldref_pliega_la_sigma_final_sin_contexto() -> None:
    # L16: `str.lower` pone «ς» en «ΑΣ» (final de palabra) y «σ» en «ασ»; `fold_text` los iguala.
    pred = _predicate({"A|fieldref": "B"})
    assert pred({"A": "ΑΣ", "B": "ασ"}) is True
    assert pred({"A": "ασ", "B": "ΑΣ"}) is True


def test_numero_en_texto_se_compara_sin_distinguir_mayusculas() -> None:
    # L18: el literal es «1.5e-07» y el evento llega como texto «1.5E-07». (Con un valor entero no
    # hay exponente: pySigma convierte 1.5e20 en el entero 150000000000000000000.)
    pred = _predicate({"F": 1.5e-7})
    assert pred({"F": "1.5E-07"}) is True
    assert pred({"F": 1.5e-7}) is True
    assert pred({"F": "1.5E-08"}) is False


def test_clean_author_necesita_varias_pasadas_con_correos_anidados() -> None:
    # L29: cada pasada quita un nivel de `x@<...>ejemplo.org`; con cinco niveles hacen falta más
    # de dos pasadas y el resultado no es `None` (el tope solo salta con muchos más niveles).
    raw = "Equipo A " + "x@<" * 5 + "a@ejemplo.org" + ">ejemplo.org" * 5 + " fin"
    assert clean_author(raw) == ("Equipo A fin", True)
