from collections.abc import Iterator
from pathlib import Path

import pytest

from sigmabench.models import Event, Sample
from sigmabench.runner import run
from sigmabench.toy import JsonEventReader, ToyRuleEngine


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


class _MessageReader:
    name: str = "msg"
    extensions: tuple[str, ...] = (".json",)

    def __init__(self, message: str) -> None:
        self.message = message

    def read(self, path: Path) -> Iterator[Event]:
        raise ValueError(self.message)
        yield {}  # pragma: no cover


def _error_for(message: str, tmp_path: Path) -> str:
    sample = _sample(tmp_path / "d" / "x.json", "d/x.json")
    (res,) = run(ToyRuleEngine(), _MessageReader(message), [], [sample]).samples
    assert res.error is not None
    return res.error


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (r"leyendo C:\Users\usuario ejemplo\x.json fallo", "leyendo <ruta> fallo"),
        (r"ruta=C:\Users\usuario\x", "ruta=<ruta>"),
        ("url file:///C:/Users/usuario/x.json", "url file:///<ruta>"),
        (r"""abre 'C:\Users\usuario ejemplo\x y.json' ya""", "abre '<ruta>' ya"),
        (r'abre "C:\Users\usuario ejemplo\x y.json" ya', 'abre "<ruta>" ya'),
        ("abre '/home/usuario ejemplo/x y.json' ya", "abre '<ruta>' ya"),
        ("abre /home/usuario ejemplo/x.json, luego", "abre <ruta>, luego"),
        ("x=/var/tmp/a;y", "x=<ruta>;y"),
        (r"en (\\srv\share dir\y.json) fin", "en (<ruta>) fin"),
        ("ruta:/tmp/x", "ruta:<ruta>"),
        ("a/b 3/4 ratio 1:2 http://host/x https://host/a/b", None),
    ],
)
def test_foreign_paths_masked_and_plain_text_untouched(
    tmp_path: Path, message: str, expected: str | None
) -> None:
    got = _error_for(message, tmp_path)
    assert got == "ValueError: " + (message if expected is None else expected)


def test_home_with_space_is_masked_case_insensitively(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "usuario ejemplo"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    got = _error_for(f"fallo en {home}\\Docs\\x.json y {home.as_posix().upper()}/y", tmp_path)
    assert "usuario" not in got.lower() and "ejemplo" not in got.lower()
    assert str(tmp_path) not in got
    assert got.startswith("ValueError: fallo en ~")


def test_home_prefix_of_other_name_is_not_cut(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "usr"))
    got = _error_for(f"ver {tmp_path / 'usrx' / 'x'}", tmp_path)
    # `usr` no debe recortar `usrx` dejando `~x`: la ruta entera se enmascara.
    assert "usrx" not in got and "~x" not in got
