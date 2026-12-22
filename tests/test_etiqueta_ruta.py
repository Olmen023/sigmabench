"""Cuándo un ID de técnica del nombre del fichero etiqueta la muestra."""

from __future__ import annotations

from sigmabench.labeling import labels_from_path


def test_con_tactica_en_la_carpeta_no_se_usa_el_id_del_fichero() -> None:
    # La táctica puede estar en cualquier carpeta de la ruta, no solo en la que contiene el fichero.
    assert labels_from_path("sub/Execution/muestra_t1098.evtx") == (
        frozenset(),
        frozenset({"execution"}),
    )


def test_sin_tactica_en_la_carpeta_se_usa_el_id_del_fichero() -> None:
    assert labels_from_path("Other/muestra_t1098.evtx") == (frozenset({"T1098"}), frozenset())


def test_el_id_de_una_carpeta_cuenta_aunque_haya_tactica() -> None:
    assert labels_from_path("Execution/T1059.001_x/muestra_t1098.evtx") == (
        frozenset({"T1059.001"}),
        frozenset({"execution"}),
    )
