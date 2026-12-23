"""Reproducibilidad del informe (decisión 40 a).

El informe JSON y el Markdown, con el motor de juguete y con `pysigma-ast`, salen idénticos byte
a byte aunque cambien el orden del sistema de ficheros, el directorio de trabajo, la zona horaria,
la configuración regional, `PYTHONHASHSEED` o la forma de la ruta de `--rules`/`--samples`.
"""

from __future__ import annotations

import contextlib
import locale
import os
import random
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from sigmabench.cli import main
from sigmabench.files import walk_files

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SRC = Path(__file__).resolve().parents[1] / "src"
SAMPLES = FIXTURES / "samples"
# (motor, directorio de reglas): el de juguete y el real sobre las reglas Sigma de prueba.
ENGINES = [("toy", FIXTURES / "rules"), ("pysigma-ast", FIXTURES / "sigma")]
IDS = [e for e, _ in ENGINES]


def _report(engine: str, rules: Path | str, samples: Path | str, out: Path) -> tuple[bytes, bytes]:
    code = main(
        [
            "run",
            "--engine",
            engine,
            "--rules",
            str(rules),
            "--samples",
            str(samples),
            "--out",
            str(out),
        ]
    )
    assert code == 0
    return (out / "report.json").read_bytes(), (out / "report.md").read_bytes()


@pytest.fixture(params=ENGINES, ids=IDS)
def baseline(request: pytest.FixtureRequest, tmp_path: Path) -> tuple[str, Path, bytes, bytes]:
    engine, rules = request.param
    js, md = _report(engine, rules, SAMPLES, tmp_path / "base")
    return engine, rules, js, md


def _shuffled(original: Any, seed: int) -> Any:
    rnd = random.Random(seed)

    def wrapper(self: Path, *args: Any, **kwargs: Any) -> Iterator[Any]:
        items = list(original(self, *args, **kwargs))
        rnd.shuffle(items)
        for _, _, names in items:
            rnd.shuffle(names)
        return iter(items)

    return wrapper


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_orden_del_sistema_de_ficheros(
    baseline: tuple[str, Path, bytes, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    seed: int,
) -> None:
    engine, rules, js, md = baseline
    natural = [p.name for p in walk_files(SAMPLES)]
    monkeypatch.setattr(Path, "walk", _shuffled(Path.walk, seed))
    # El barajado de verdad cambia el orden (si no, la prueba no probaría nada).
    assert any([p.name for p in walk_files(SAMPLES)] != natural for _ in range(5))
    assert _report(engine, rules, SAMPLES, tmp_path / "shuffled") == (js, md)


def test_directorio_de_trabajo(
    baseline: tuple[str, Path, bytes, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, rules, js, md = baseline
    for n, cwd in enumerate((tmp_path, FIXTURES, rules)):
        monkeypatch.chdir(cwd)
        assert _report(engine, rules, SAMPLES, tmp_path / f"cwd{n}") == (js, md)


@pytest.fixture
def _locale_restaurado(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Restaura la configuración regional y la zona horaria aunque la prueba falle."""
    saved = locale.setlocale(locale.LC_ALL)
    yield
    locale.setlocale(locale.LC_ALL, saved)
    monkeypatch.undo()  # devuelve TZ/LC_ALL/LANG al entorno original...
    if hasattr(time, "tzset"):
        time.tzset()  # ...y la zona horaria del proceso


_ZONES = ("Pacific/Kiritimati", "America/Adak", "UTC")
_LOCALES = ("tr_TR.UTF-8", "de_DE.UTF-8", "es_ES.UTF-8", "Turkish_Turkey.1254", "German_Germany")


@pytest.mark.usefixtures("_locale_restaurado")
def test_zona_horaria_y_configuracion_regional(
    baseline: tuple[str, Path, bytes, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, rules, js, md = baseline
    for n, (tz, loc) in enumerate(zip(_ZONES, _LOCALES[:3], strict=True)):
        monkeypatch.setenv("TZ", tz)
        monkeypatch.setenv("LC_ALL", loc)
        monkeypatch.setenv("LANG", loc)
        if hasattr(time, "tzset"):
            time.tzset()
        with contextlib.suppress(locale.Error):  # no instalada: al menos cambia el entorno
            locale.setlocale(locale.LC_ALL, loc)
        assert _report(engine, rules, SAMPLES, tmp_path / f"tz{n}") == (js, md)
    # También con cada configuración regional disponible que no se probó arriba.
    for loc in _LOCALES[3:]:
        try:
            locale.setlocale(locale.LC_ALL, loc)
        except locale.Error:
            continue
        assert _report(engine, rules, SAMPLES, tmp_path / f"loc-{loc}") == (js, md)
    # Sin ninguna configuración regional de prueba instalada (habitual en ubuntu-latest) la prueba
    # sigue valiendo para TZ y el entorno: no se marca como omitida. `src/` no usa fechas ni
    # formatos regionales; esto es una guarda frente a regresiones.


_CLI = """\
import sys
sys.path.insert(0, sys.argv[1])
from sigmabench.cli import main
sys.exit(main(["run", "--engine", sys.argv[2], "--rules", sys.argv[3], "--samples", sys.argv[4],
               "--out", sys.argv[5]]))
"""


def test_pythonhashseed(baseline: tuple[str, Path, bytes, bytes], tmp_path: Path) -> None:
    engine, rules, js, md = baseline
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHASHSEED")}
    for seed in ("1", "12345"):
        out = tmp_path / f"seed{seed}"
        proc = subprocess.run(
            [sys.executable, "-c", _CLI, str(SRC), engine, str(rules), str(SAMPLES), str(out)],
            env={**env, "PYTHONHASHSEED": seed},
            cwd=tmp_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert (out / "report.json").read_bytes() == js, seed
        assert (out / "report.md").read_bytes() == md, seed


def test_forma_de_la_ruta(
    baseline: tuple[str, Path, bytes, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, rules, js, md = baseline
    monkeypatch.chdir(FIXTURES)
    rel_rules = rules.relative_to(FIXTURES)
    forms: list[tuple[Path | str, Path | str]] = [
        (rel_rules, "samples"),  # relativas
        (rules, SAMPLES),  # absolutas
        (FIXTURES / "samples" / ".." / rel_rules, SAMPLES / ".." / "samples"),  # con `..`
        (
            Path("samples") / ".." / rel_rules,
            Path("rules") / ".." / "samples",
        ),  # relativas, `..`
    ]
    for n, (r, s) in enumerate(forms):
        assert _report(engine, r, s, tmp_path / f"form{n}") == (js, md), (r, s)
