from collections.abc import Iterator
from pathlib import Path

from sigma_bench.models import Event, Sample
from sigma_bench.runner import run
from sigma_bench.toy import JsonEventReader, ToyRuleEngine


def _sample(path: Path, rel: str) -> Sample:
    return Sample(rel, path, frozenset(), frozenset())


def test_oserror_text_has_no_absolute_path(tmp_path: Path) -> None:
    sample = _sample(tmp_path / "datos" / "falta.json", "datos/falta.json")
    (res,) = run(ToyRuleEngine(), JsonEventReader(), [], [sample]).samples
    assert res.error is not None and res.error.startswith("FileNotFoundError: ")
    assert str(tmp_path) not in res.error and tmp_path.as_posix() not in res.error


class _LeakyReader:
    name: str = "leaky"
    extensions: tuple[str, ...] = (".json",)

    def read(self, path: Path) -> Iterator[Event]:
        raise ValueError(f"mal formato en {path} (carpeta {path.parent})")
        yield {}  # pragma: no cover


def test_valueerror_text_uses_relative_path(tmp_path: Path) -> None:
    sample = _sample(tmp_path / "d" / "x.json", "d/x.json")
    (res,) = run(ToyRuleEngine(), _LeakyReader(), [], [sample]).samples
    assert res.error == "ValueError: mal formato en d/x.json (carpeta d)"


class _ForeignPathReader:
    name: str = "foreign"
    extensions: tuple[str, ...] = (".json",)

    def read(self, path: Path) -> Iterator[Event]:
        raise ValueError(
            r"cargando C:\Users\ajeno\x.json, \\srv\share\y.json y '/home/ajeno/z.json'"
            " (ver /var/log/w.log) sin tocar a/b ni 3/4"
        )
        yield {}  # pragma: no cover


def test_valueerror_foreign_absolute_paths_are_masked(tmp_path: Path) -> None:
    sample = _sample(tmp_path / "d" / "x.json", "d/x.json")
    (res,) = run(ToyRuleEngine(), _ForeignPathReader(), [], [sample]).samples
    assert (
        res.error
        == "ValueError: cargando <ruta>, <ruta> y '<ruta>' (ver <ruta>) sin tocar a/b ni 3/4"
    )
