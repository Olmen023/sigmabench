"""Recorrido de los directorios de entrada, igual en Windows y en POSIX.

`Path.rglob` entra en las uniones NTFS (con un ciclo, repite ficheros sin fin) y calla los
subdirectorios que no puede leer.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path


def walk_files(root: Path) -> Iterator[Path]:
    """Ficheros bajo `root`, sin orden fijo; no entra en enlaces a directorios ni en uniones."""
    for folder, _, names in root.walk():
        for name in names:
            path = folder / name
            if path.is_file():
                yield path


def unvisited_dirs(root: Path) -> tuple[list[str], list[str]]:
    """Subdirectorios que `walk_files` se salta: (enlaces o uniones, ilegibles), relativos."""
    unreadable: list[str] = []

    def failed(exc: OSError) -> None:
        unreadable.append(Path(exc.filename).relative_to(root).as_posix())

    linked = [
        path.relative_to(root).as_posix()
        for folder, dirs, names in root.walk(on_error=failed)
        for path in (folder / name for name in (*dirs, *names))
        if (path.is_symlink() or path.is_junction()) and path.is_dir()
    ]
    return sorted(linked), sorted(unreadable)
