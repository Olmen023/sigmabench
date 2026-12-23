"""CLI: `sigmabench run`, `labels`, `compare` y `navigator`."""

from __future__ import annotations

import argparse
import io
import json
import platform
import re
import sys
import uuid
from collections import Counter
from collections.abc import Callable, Sequence
from importlib import metadata
from pathlib import Path
from typing import Any

from sigmabench import __version__
from sigmabench.compare import compare_reports
from sigmabench.compare_input import load_report
from sigmabench.compare_report import comparison_markdown
from sigmabench.files import unvisited_dirs
from sigmabench.interfaces import (
    EventReader,
    ReportsExclusions,
    ReportsVariantFailures,
    RuleEngine,
)
from sigmabench.labeling import (
    Sidecar,
    discover_samples,
    load_sidecar,
    missing_from_sidecar,
    no_duplicates,
)
from sigmabench.metrics import compute
from sigmabench.models import Sample
from sigmabench.navigator import navigator_layer
from sigmabench.report import (
    BenignCorpus,
    build_report,
    check_rules_root,
    digest_files,
    digest_names,
    digest_samples,
    to_json,
    to_markdown,
)
from sigmabench.runner import run
from sigmabench.toy import JsonEventReader, ToyRuleEngine


class MissingDependency(Exception):
    """Falta una dependencia opcional del motor o del lector (decisión 30)."""

    def __init__(self, module: str) -> None:
        super().__init__(module)
        self.module = module


# Paquetes raíz de las dependencias opcionales. Se compara la raíz exacta (no el prefijo «sigma»)
# para no confundir un módulo propio ausente (`sigmabench.*`) con una dependencia sin instalar.
OPTIONAL_ROOTS = frozenset({"sigma", "evtx"})


def _missing_optional(exc: ImportError) -> MissingDependency | None:
    if exc.name and exc.name.split(".", 1)[0] in OPTIONAL_ROOTS:
        return MissingDependency(exc.name)
    return None


# Importación diferida: `sigma` y `evtx` solo se cargan si se elige el motor o el lector que los
# usa, así `toy`/`json` funcionan aunque no estén instalados. Solo un `ImportError` de esas
# dependencias se convierte en un error claro; cualquier otro se relanza (decisión 30).
def _pysigma_engine() -> RuleEngine:
    try:
        from sigmabench.pysigma_engine import PySigmaEngine
    except ImportError as exc:
        missing = _missing_optional(exc)
        if missing is None:
            raise
        raise missing from None
    return PySigmaEngine()


def _evtx_reader() -> EventReader:
    try:
        from sigmabench.evtx_reader import EvtxEventReader
    except ImportError as exc:
        missing = _missing_optional(exc)
        if missing is None:
            raise
        raise missing from None
    return EvtxEventReader()


ENGINES: dict[str, Callable[[], RuleEngine]] = {
    "toy": ToyRuleEngine,
    "pysigma-ast": _pysigma_engine,
}
READERS: dict[str, Callable[[], EventReader]] = {
    "json": JsonEventReader,
    "evtx": _evtx_reader,
}
# Paquetes cuya versión va en `inputs.versions` según el motor y el lector (más python).
ENGINE_PACKAGES: dict[str, tuple[str, ...]] = {
    "toy": (),
    "pysigma-ast": ("pysigma", "pysigma-pipeline-sysmon", "pysigma-pipeline-windows"),
}
READER_PACKAGES: dict[str, tuple[str, ...]] = {"json": (), "evtx": ("evtx",)}
# Con `compare --fail-on-lost`. No es 1, que es lo que da Python con una excepción sin capturar.
EXIT_LOST = 3
RULE_SUFFIXES = (".json", ".yml", ".yaml")

# Lista blanca de --inputs-meta (decisiones 23 y 31): valores declarados, no verificados.
INPUTS_META_FORMATS: dict[str, re.Pattern[str]] = {
    "rules_release": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"),
    "rules_zip_sha256": re.compile(r"[0-9a-fA-F]{64}"),
    "rules_commit": re.compile(r"[0-9a-fA-F]{40}"),
    "dataset_commit": re.compile(r"[0-9a-fA-F]{40}"),
}


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sigmabench", description=__doc__)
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
    r.add_argument(
        "--benign",
        type=Path,
        help="directorio de registros que declaras benignos: cuenta qué reglas saltan en ellos",
    )
    r.add_argument(
        "--inputs-meta",
        type=Path,
        help=(
            "JSON con valores declarados: rules_release, rules_zip_sha256, rules_commit, "
            "dataset_commit"
        ),
    )
    r.add_argument("--out", type=Path, help="directorio de salida (por defecto, solo stdout)")
    r.add_argument("--format", choices=("json", "md", "both"), default="both")

    lb = sub.add_parser("labels", help="lista las muestras y las etiquetas deducidas")
    lb.add_argument("--samples", type=Path, required=True)
    lb.add_argument("--labels", type=Path)
    lb.add_argument("--reader", choices=sorted(READERS), default="json")

    c = sub.add_parser("compare", help="dice qué cambia entre dos informes report.json")
    c.add_argument("before", type=Path, metavar="antes.json", help="informe de partida")
    c.add_argument("after", type=Path, metavar="despues.json", help="informe nuevo")
    c.add_argument("--out", type=Path, help="directorio de salida (por defecto, solo stdout)")
    c.add_argument("--format", choices=("json", "md", "both"), default="both")
    c.add_argument(
        "--fail-on-lost",
        action="store_true",
        help=f"sale con código {EXIT_LOST} si alguna muestra deja de detectarse",
    )

    n = sub.add_parser("navigator", help="capa de ATT&CK Navigator con las técnicas detectadas")
    n.add_argument("report", type=Path, metavar="informe.json")
    n.add_argument("--out", type=Path, help="directorio de salida (por defecto, solo stdout)")
    n.add_argument("--attack-version", help="versión de ATT&CK que declara la capa, p. ej. 18")
    return p


def _require_dir(path: Path) -> None:
    if not path.is_dir():
        raise OSError(f"no es un directorio: {path.name}")


def _inside(path: Path, root: Path) -> bool:
    """¿`path` es `root` o está dentro? Resuelve enlaces y compara ficheros, no texto."""
    real = path.resolve()
    return any(p.samefile(root) for p in (real, *real.parents))


def _warn_unvisited(option: str, root: Path) -> None:
    """Avisa de los subdirectorios que quedan fuera: el informe no los menciona."""
    linked, unreadable = unvisited_dirs(root.resolve())
    if linked:
        print(
            f"aviso: {option}: {len(linked)} subdirectorios son enlaces y no se recorren",
            file=sys.stderr,
        )
    if unreadable:
        shown = ", ".join(unreadable[:10]) + (", ..." if len(unreadable) > 10 else "")
        print(
            f"aviso: {option}: {len(unreadable)} subdirectorios no se pueden leer y se omiten: "
            f"{shown}",
            file=sys.stderr,
        )


def _file_ids(samples: list[Sample]) -> set[tuple[int, int]]:
    """Identidad de cada fichero, la misma por cualquier enlace, también duro."""
    return {(st.st_dev, st.st_ino) for st in (s.path.stat() for s in samples)}


def _benign_samples(benign: Path, samples: Path, reader: EventReader) -> list[Sample]:
    """Ficheros de `--benign`, sin etiquetas; ValueError si no hay o se solapan con `--samples`."""
    if not benign.is_dir():
        raise OSError(f"--benign: no es un directorio: {benign.name}")
    found = discover_samples(benign, reader.extensions)
    attacks = discover_samples(samples, reader.extensions)
    # También fichero a fichero: un enlace dentro de un directorio puede apuntar al otro, o los
    # dos a un mismo fichero de fuera.
    if (
        _inside(benign, samples)
        or _inside(samples, benign)
        or any(_inside(s.path, samples) for s in found)
        or any(_inside(s.path, benign) for s in attacks)
        or _file_ids(found) & _file_ids(attacks)
    ):
        raise ValueError(
            "--benign y --samples se solapan (el mismo directorio o fichero, o uno dentro del otro)"
        )
    _warn_unvisited("--benign", benign)
    if not found:
        raise ValueError(
            f"--benign: no hay ningún fichero del lector {reader.name} "
            f"({', '.join(reader.extensions)})"
        )
    for s in found:
        try:
            s.rel_path.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError(
                f"--benign: nombre de fichero que no es UTF-8: {ascii(s.path.name)}"
            ) from None
    # Las etiquetas que daría la ruta no tienen sentido aquí.
    return [Sample(s.rel_path, s.path, frozenset(), frozenset()) for s in found]


def _benign_progress(n: int, total: int, sample: Sample) -> None:
    print(f"[benigno {n}/{total}] {sample.rel_path}", file=sys.stderr, flush=True)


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
        # Al renombrar hay dos rutas: interesa el destino, no el temporal.
        filename = exc.filename2 or exc.filename
        if filename:
            text += f": {Path(str(filename)).name}"
        return text
    return f"{type(exc).__name__}: {exc}"


def _cmd_labels(args: argparse.Namespace) -> int:
    reader = READERS[args.reader]()
    _require_dir(args.samples)
    _warn_unvisited("--samples", args.samples)
    sidecar = load_sidecar(args.labels) if args.labels else None
    samples = discover_samples(args.samples, reader.extensions, sidecar)
    _warn_missing(samples, sidecar)
    for s in samples:
        labels = ",".join(sorted(s.techniques) + sorted(s.tactics)) or "(sin etiquetas)"
        print(f"{s.rel_path}\t{labels}")
    return 0


def load_inputs_meta(path: Path) -> dict[str, str]:
    """Lee `--inputs-meta`: objeto JSON con claves de la lista blanca y formato válido.

    Clave desconocida, valor que no sea texto o formato inválido lanzan ValueError (salida 2).
    Los hexadecimales se guardan en minúsculas.
    """
    name = path.name
    try:
        data: Any = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)
    except RecursionError:  # decisión 39: entrada no válida (salida 2), no un fallo interno
        raise ValueError(f"{name}: JSON demasiado anidado") from None
    except ValueError as exc:  # UTF-8 o JSON no válidos: el mensaje debe decir qué fichero
        raise ValueError(f"{name}: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError(f"{name}: se esperaba un objeto JSON")
    unknown = sorted(set(data) - set(INPUTS_META_FORMATS))
    if unknown:
        raise ValueError(
            f"{name}: claves no admitidas {unknown} (admitidas: {sorted(INPUTS_META_FORMATS)})"
        )
    out: dict[str, str] = {}
    for key, value in data.items():
        if not isinstance(value, str) or not INPUTS_META_FORMATS[key].fullmatch(value):
            raise ValueError(f"{name}: valor con formato inválido en {key!r}")
        out[key] = value if key == "rules_release" else value.lower()
    return dict(sorted(out.items()))


def _check_meta_vs_sidecar(meta: dict[str, str] | None, sidecar: Sidecar | None) -> None:
    if meta is None or sidecar is None or "dataset_commit" not in meta:
        return
    if meta["dataset_commit"] != sidecar.dataset_commit:
        raise ValueError(
            "dataset_commit de --inputs-meta no coincide con el del fichero de etiquetas "
            f"({meta['dataset_commit'][:12]} frente a {sidecar.dataset_commit[:12]})"
        )


def package_versions(engine: str, reader: str) -> dict[str, str]:
    """Versiones de python y de los paquetes que usan el motor y el lector elegidos."""
    out = {"python": platform.python_version()}
    for package in (*ENGINE_PACKAGES.get(engine, ()), *READER_PACKAGES.get(reader, ())):
        try:
            out[package] = metadata.version(package)
        except metadata.PackageNotFoundError:
            out[package] = "desconocida"
    return dict(sorted(out.items()))


def _progress(n: int, total: int, sample: Sample) -> None:
    print(f"[{n}/{total}] {sample.rel_path}", file=sys.stderr, flush=True)


def _write_reports(out: Path, reports: dict[str, str]) -> None:
    """Escribe los informes pedidos sin dejarlos a medias.

    Se codifican y se escriben en temporales antes de sustituir ninguno. Solo un fallo del sistema
    entre los dos renombrados finales puede dejar uno nuevo y otro anterior.
    """
    try:
        data = {name: text.encode("utf-8") for name, text in reports.items()}
    except UnicodeEncodeError:
        raise ValueError(
            "el informe no se puede codificar en UTF-8 (hay un sustituto suelto, p. ej. "
            "\\ud800, en una regla o en un nombre de fichero)"
        ) from None
    out.mkdir(parents=True, exist_ok=True)
    for name in data:
        if (out / name).is_dir():
            raise OSError(f"el destino es un directorio: {name}")
    run_id = uuid.uuid4().hex  # nombre único: nunca pisa ni borra un fichero ajeno
    temps = {name: out / f".{name}.{run_id}.tmp" for name in data}
    try:
        for name, content in data.items():
            temps[name].write_bytes(content)
        for name, tmp in temps.items():
            tmp.replace(out / name)
    finally:
        for tmp in temps.values():
            tmp.unlink(missing_ok=True)


def _cmd_run(args: argparse.Namespace) -> int:
    engine = ENGINES[args.engine]()
    reader = READERS[args.reader]()
    _require_dir(args.rules)
    _require_dir(args.samples)
    _warn_unvisited("--rules", args.rules)
    _warn_unvisited("--samples", args.samples)
    benign_files = (
        None if args.benign is None else _benign_samples(args.benign, args.samples, reader)
    )
    # Antes de evaluar: si los registros crecen mientras tanto, la huella no es la de esos cambios.
    benign_digest = None if benign_files is None else digest_samples(benign_files)
    sidecar = load_sidecar(args.labels) if args.labels else None
    meta = load_inputs_meta(args.inputs_meta) if args.inputs_meta else None
    _check_meta_vs_sidecar(meta, sidecar)
    print("cargando reglas...", file=sys.stderr, flush=True)
    rules = engine.load_rules(args.rules)
    excluded = engine.excluded if isinstance(engine, ReportsExclusions) else None
    check_rules_root(
        [r.source for r in rules] + [x.source for x in excluded or ()], engine.name, meta
    )
    print(
        f"reglas evaluadas: {len(rules)}"
        + (f"; excluidas: {len(excluded)}" if excluded is not None else ""),
        file=sys.stderr,
        flush=True,
    )
    samples = discover_samples(args.samples, reader.extensions, sidecar)
    _warn_missing(samples, sidecar)
    result = run(engine, reader, rules, samples, progress=_progress)
    benign = None
    if (
        benign_files is not None and benign_digest is not None
    ):  # después de las muestras, con el mismo motor y lector
        benign = BenignCorpus(
            run(engine, reader, rules, benign_files, progress=_benign_progress),
            files_digest=digest_names(s.rel_path for s in benign_files),
            content_digest=benign_digest,
        )
    failures = engine if isinstance(engine, ReportsVariantFailures) else None
    report = build_report(
        result,
        compute(result),
        engine=engine.name,
        reader=reader.name,
        rules_digest=digest_files(args.rules, RULE_SUFFIXES),
        samples_digest=digest_names(s.rel_path for s in samples),
        sidecar=sidecar,
        versions=package_versions(args.engine, args.reader),
        excluded=excluded,
        declared_meta=meta,
        variant_a_failed=failures.variant_a_failed if failures else None,
        variant_b_failed=failures.variant_b_failed if failures else None,
        benign=benign,
    )
    _emit(args, "report", to_json(report), to_markdown(report))
    return 0


def _emit(args: argparse.Namespace, stem: str, text_json: str, text_md: str) -> None:
    """Escribe `<stem>.json` y `<stem>.md` en `--out`, o uno de los dos en stdout."""
    if args.out:
        reports = {}
        if args.format in ("json", "both"):
            reports[f"{stem}.json"] = text_json
        if args.format in ("md", "both"):
            reports[f"{stem}.md"] = text_md
        _write_reports(args.out, reports)
        print(f"informe escrito en {args.out}")
    else:
        sys.stdout.write(text_md if args.format == "md" else text_json)


def _lost_causes(result: dict[str, Any]) -> set[tuple[str, str]]:
    """(muestra, causa) de cada detección perdida: la causa es la misma en todas sus etiquetas."""
    return {(e["path"], e["cause"]) for row in result["labels"] for e in row["lost"]}


def _cmd_compare(args: argparse.Namespace) -> int:
    result = compare_reports(load_report(args.before), load_report(args.after))
    for w in result["warnings"]:
        print(f"aviso: no comparables ({w['code']}): {w['message']}", file=sys.stderr)
    _emit(args, "compare", to_json(result), comparison_markdown(result))
    lost = len(result["samples"]["detection_lost"])
    if args.fail_on_lost and lost:
        causes = Counter(
            cause for p, cause in _lost_causes(result) if p in result["samples"]["detection_lost"]
        )
        detail = ", ".join(f"{name}: {n}" for name, n in sorted(causes.items()))
        note = "" if result["comparable"] else "; los informes no son comparables"
        print(
            f"fallo: {lost} muestras dejan de detectarse (causa: {detail}){note}", file=sys.stderr
        )
        return EXIT_LOST
    return 0


def _cmd_navigator(args: argparse.Namespace) -> int:
    layer = to_json(navigator_layer(load_report(args.report), args.attack_version))
    if args.out:
        _write_reports(args.out, {"navigator.json": layer})
        print(f"capa escrita en {args.out}")
    else:
        sys.stdout.write(layer)
    return 0


COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "run": _cmd_run,
    "labels": _cmd_labels,
    "compare": _cmd_compare,
    "navigator": _cmd_navigator,
}


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    # Salida estable en UTF-8 y LF también en consolas de Windows con otra página de códigos.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    try:
        return COMMANDS[args.command](args)
    except MissingDependency as exc:
        print(f"error: falta {exc.module} (instala las dependencias: uv sync)", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {_describe_error(exc)}", file=sys.stderr)
        return 2
