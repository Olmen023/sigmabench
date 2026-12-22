"""Casos representativos de la campaña de fuzzing de la CLI (`docs/robustez.md`, tramo 14).

Toda entrada mala acaba en código 2 con una línea `error: ...`, sin traza, sin rutas absolutas y
sin informe a medias.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from conftest import COMMIT, FIXTURES

from sigmabench.cli import main

MakeSidecar = Callable[..., Path]


def _args(rules: Path, out: Path, *extra: str) -> list[str]:
    base = ["run", "--rules", str(rules), "--samples", str(FIXTURES / "samples")]
    return [*base, "--out", str(out), *extra]


def _usage_error(argv: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> str:
    assert main(argv) == 2
    captured = capsys.readouterr()
    last = captured.err.strip().splitlines()[-1]
    assert last.startswith("error: ")
    for private in (str(tmp_path), tmp_path.as_posix()):
        assert private not in captured.out + captured.err
    return last


@pytest.mark.parametrize("status", [[], {}])
def test_sidecar_con_status_no_texto(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    make_sidecar: MakeSidecar,
    status: object,
) -> None:
    side = make_sidecar({}, status=status)
    argv = _args(FIXTURES / "rules", tmp_path / "out", "--labels", str(side))
    assert "estado desconocido" in _usage_error(argv, tmp_path, capsys)
    assert not (tmp_path / "out").exists()


def test_sidecar_con_salto_de_linea_tras_el_commit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], make_sidecar: MakeSidecar
) -> None:
    side = make_sidecar({}, dataset={"name": "toy", "commit": COMMIT + "\n"})
    argv = ["labels", "--samples", str(FIXTURES / "samples"), "--labels", str(side)]
    assert "dataset.commit" in _usage_error(argv, tmp_path, capsys)


@pytest.mark.parametrize("option", ["--labels", "--inputs-meta"])
@pytest.mark.parametrize("data", [b"\xff{}", b"\xef\xbb\xbf{}"])
def test_json_ilegible_nombra_el_fichero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], option: str, data: bytes
) -> None:
    bad = tmp_path / "malo.json"
    bad.write_bytes(data)
    argv = _args(FIXTURES / "rules", tmp_path / "out", option, str(bad))
    assert "malo.json" in _usage_error(argv, tmp_path, capsys)


def test_inputs_meta_con_clave_repetida(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    meta = tmp_path / "meta.json"
    meta.write_text(f'{{"rules_commit": "{COMMIT}", "rules_commit": "{COMMIT}"}}', "utf-8")
    argv = _args(FIXTURES / "rules", tmp_path / "out", "--inputs-meta", str(meta))
    assert "clave duplicada 'rules_commit'" in _usage_error(argv, tmp_path, capsys)


@pytest.mark.parametrize(
    "text",
    [
        '{"id": "x", "detection": {}, "tags": 5}',
        '{"id": "x", "detection": {}, "tags": ["attack.execution", 5]}',
        '{"detection": {}}',
    ],
)
def test_regla_de_juguete_mala_nombra_el_fichero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "mala.json").write_bytes(text.encode("utf-8"))
    assert "mala.json" in _usage_error(_args(rules, tmp_path / "out"), tmp_path, capsys)


def test_destino_que_es_un_directorio_no_deja_medio_informe(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    (out / "report.md").mkdir(parents=True)
    _usage_error(_args(FIXTURES / "rules", out), tmp_path, capsys)
    assert [p.name for p in out.iterdir()] == ["report.md"]


def test_texto_no_codificable_no_toca_el_informe_anterior(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rules = tmp_path / "rules"
    shutil.copytree(FIXTURES / "rules", rules)
    rule = json.loads((rules / "whoami.json").read_text(encoding="utf-8"))
    rule["title"] = "\ud800"  # sustituto suelto: se carga, pero no se puede escribir en UTF-8
    (rules / "whoami.json").write_text(json.dumps(rule), encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    for name in ("report.json", "report.md"):
        (out / name).write_text("anterior", encoding="utf-8")
    assert "UTF-8" in _usage_error(_args(rules, out), tmp_path, capsys)
    assert {p.name: p.read_text(encoding="utf-8") for p in out.iterdir()} == {
        "report.json": "anterior",
        "report.md": "anterior",
    }


def test_un_fallo_al_escribir_no_deja_temporales_ni_informe(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    real = Path.write_bytes

    def _disco_lleno(self: Path, data: bytes) -> int:
        if "report.md" in self.name:
            real(self, data[:10])
            raise OSError(28, "No space left on device", str(self))
        return real(self, data)

    monkeypatch.setattr(Path, "write_bytes", _disco_lleno)
    out = tmp_path / "out"
    _usage_error(_args(FIXTURES / "rules", out), tmp_path, capsys)
    assert list(out.iterdir()) == []


def test_no_toca_un_fichero_ajeno_con_nombre_de_temporal(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / ".report.json.tmp").write_text("ajeno", encoding="utf-8")
    assert main(_args(FIXTURES / "rules", out)) == 0
    assert (out / ".report.json.tmp").read_text(encoding="utf-8") == "ajeno"
    assert len(list(out.iterdir())) == 3


def test_fallo_al_sustituir_nombra_el_informe_y_limpia(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    real = Path.replace

    def _abierto(self: Path, target: Path) -> Path:
        if target.name == "report.md":
            raise PermissionError(13, "Access denied", str(self), None, str(target))
        return real(self, target)

    monkeypatch.setattr(Path, "replace", _abierto)
    out = tmp_path / "out"
    assert _usage_error(_args(FIXTURES / "rules", out), tmp_path, capsys).endswith(": report.md")
    assert [p.name for p in out.iterdir()] == ["report.json"]


def test_entrada_valida_escribe_los_dos_informes_y_nada_mas(
    tmp_path: Path, make_sidecar: MakeSidecar
) -> None:
    side = make_sidecar({})
    meta = tmp_path / "meta.json"
    meta.write_text(json.dumps({"dataset_commit": COMMIT}), encoding="utf-8")
    out = tmp_path / "out"
    extra = ("--labels", str(side), "--inputs-meta", str(meta))
    # Dos veces: la segunda sustituye el informe de la primera.
    for _ in range(2):
        assert main(_args(FIXTURES / "rules", out, *extra)) == 0
    assert sorted(p.name for p in out.iterdir()) == ["report.json", "report.md"]
