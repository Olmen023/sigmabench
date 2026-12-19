"""CLI: `sigma-bench run` y `sigma-bench labels`."""

from __future__ import annotations

import argparse
import io
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from sigma_bench import __version__
from sigma_bench.interfaces import EventReader, RuleEngine
from sigma_bench.labeling import Sidecar, discover_samples, load_sidecar, missing_from_sidecar
from sigma_bench.metrics import compute
from sigma_bench.models import Sample
from sigma_bench.report import build_report, digest_files, digest_names, to_json, to_markdown
from sigma_bench.runner import run
from sigma_bench.toy import JsonEventReader, ToyRuleEngine

ENGINES: dict[str, Callable[[], RuleEngine]] = {"toy": ToyRuleEngine}
READERS: dict[str, Callable[[], EventReader]] = {"json": JsonEventReader}
RULE_SUFFIXES = (".json", ".yml", ".yaml")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sigma-bench", description=__doc__)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="evalúa reglas sobre muestras y escribe el informe")
    r.add_argument("--rules", type=Path, required=True, help="directorio de reglas")
    r.add_argument("--samples", type=Path, required=True, help="directorio de muestras")
    r.add_argument(
        "--labels", type=Path, help="<algo>.labels.json (sustituye a las etiquetas por ruta)"
    )
    r.add_argument("--engine", choices=sorted(ENGINES), default="toy")
    r.add_argument("--reader", choices=sorted(READERS), default="json")
    r.add_argument("--out", type=Path, help="directorio de salida (por defecto, solo stdout)")
    r.add_argument("--format", choices=("json", "md", "both"), default="both")

    lb = sub.add_parser("labels", help="lista las muestras y las etiquetas deducidas")
    lb.add_argument("--samples", type=Path, required=True)
    lb.add_argument("--labels", type=Path)
    lb.add_argument("--reader", choices=sorted(READERS), default="json")
    return p


def _require_dir(path: Path) -> None:
    if not path.is_dir():
        raise OSError(f"no es un directorio: {path.name}")


def _warn_missing(samples: list[Sample], sidecar: Sidecar | None) -> None:
    if sidecar is None:
        return
    missing = missing_from_sidecar(samples, sidecar)
    if missing:
        print(
            f"aviso: {len(missing)} muestras no figuran en el fichero de etiquetas",
            file=sys.stderr,
        )
        for rel in missing[:10]:
            print(f"  {rel}", file=sys.stderr)
        if len(missing) > 10:
            print(f"  ... y {len(missing) - 10} más", file=sys.stderr)


def _describe_error(exc: Exception) -> str:
    """Texto de error sin rutas absolutas (solo el nombre del fichero, si lo hay)."""
    if isinstance(exc, OSError):
        text = f"{type(exc).__name__}: {exc.strerror or exc}"
        if exc.filename:
            text += f": {Path(str(exc.filename)).name}"
        return text
    return f"{type(exc).__name__}: {exc}"


def _cmd_labels(args: argparse.Namespace) -> int:
    reader = READERS[args.reader]()
    _require_dir(args.samples)
    sidecar = load_sidecar(args.labels) if args.labels else None
    samples = discover_samples(args.samples, reader.extensions, sidecar)
    _warn_missing(samples, sidecar)
    for s in samples:
        labels = ",".join(sorted(s.techniques) + sorted(s.tactics)) or "(sin etiquetas)"
        print(f"{s.rel_path}\t{labels}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    engine = ENGINES[args.engine]()
    reader = READERS[args.reader]()
    _require_dir(args.rules)
    _require_dir(args.samples)
    sidecar = load_sidecar(args.labels) if args.labels else None
    rules = engine.load_rules(args.rules)
    samples = discover_samples(args.samples, reader.extensions, sidecar)
    _warn_missing(samples, sidecar)
    result = run(engine, reader, rules, samples)
    report = build_report(
        result,
        compute(result),
        engine=engine.name,
        reader=reader.name,
        rules_digest=digest_files(args.rules, RULE_SUFFIXES),
        samples_digest=digest_names(s.rel_path for s in samples),
        sidecar=sidecar,
    )
    text_json, text_md = to_json(report), to_markdown(report)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        if args.format in ("json", "both"):
            (args.out / "report.json").write_text(text_json, encoding="utf-8", newline="\n")
        if args.format in ("md", "both"):
            (args.out / "report.md").write_text(text_md, encoding="utf-8", newline="\n")
        print(f"informe escrito en {args.out}")
    else:
        sys.stdout.write(text_md if args.format == "md" else text_json)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    # Salida estable en UTF-8 y LF también en consolas de Windows con otra página de códigos.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    try:
        return _cmd_labels(args) if args.command == "labels" else _cmd_run(args)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {_describe_error(exc)}", file=sys.stderr)
        return 2
