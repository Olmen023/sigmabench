"""Banco de rendimiento de sigmabench con datos sintéticos (decisión 41, apartado c).

Solo biblioteca estándar más el propio paquete. Genera en un directorio temporal reglas y eventos
sintéticos, mide con `time.perf_counter` (mejor de 3 repeticiones) y comprueba que el tiempo crece
más o menos de forma lineal con el tamaño. No usa EVTX (no hay escritor) ni datos reales y no
forma parte de la CI.

    uv run --frozen --no-sync python benchmarks/bench.py [--quick]
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import math
import os
import platform
import random
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from sigmabench.cli import main as cli_main
from sigmabench.interfaces import RuleEngine
from sigmabench.models import Sample
from sigmabench.runner import run
from sigmabench.toy import JsonEventReader, ToyRuleEngine

REPEATS = 3
SEED = 20261220
SIGMA_RULES = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "sigma" / "rules"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
LONG_CMDLINE = 10 * 1024  # 10 KB por CommandLine


@dataclass
class Row:
    series: str
    rules: int
    events: int
    seconds: float
    work: int  # tamaño que se espera que escale linealmente (la variable de la serie)

    @property
    def events_per_second(self) -> float:
        return self.events / self.seconds if self.seconds > 0 else math.inf


def best_of(fn: Callable[[], object], repeats: int = REPEATS) -> float:
    best = math.inf
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t0)
    return best


# --- generadores -------------------------------------------------------------------------


def write_toy_rules(directory: Path, count: int) -> None:
    """`count` reglas de juguete (un fichero cada una) que casi nunca disparan."""
    directory.mkdir(parents=True, exist_ok=True)
    for i in range(count):
        rule = {
            "id": f"bench-{i}",
            "title": f"Regla sintetica {i}",
            "tags": ["attack.execution", "attack.t1059"],
            "detection": {
                "EventID": 1,
                "Image|endswith": f"\\herramienta{i}.exe",
                "CommandLine|contains": f"argumento-{i}-raro",
            },
        }
        (directory / f"r{i}.json").write_text(json.dumps(rule), encoding="utf-8")


def make_events(rng: random.Random, count: int, cmdline_len: int = 80) -> list[dict[str, Any]]:
    filler = "abcdefghij klmnopqrst uvwxyz-0123456789 "
    events: list[dict[str, Any]] = []
    for i in range(count):
        base = "".join(rng.choices(filler, k=cmdline_len))
        events.append(
            {
                "EventID": 1 if i % 4 else 4688,
                "Channel": SYSMON,
                "Image": f"C:\\Windows\\System32\\prog{i % 50}.exe",
                "ParentImage": "C:\\Windows\\explorer.exe",
                "CommandLine": base,
            }
        )
    return events


def sysmon_events(rng: random.Random, count: int) -> list[dict[str, Any]]:
    """Eventos de creación de proceso para las reglas Sigma de `tests/fixtures/sigma/rules`."""
    events: list[dict[str, Any]] = []
    for i in range(count):
        image = (
            r"C:\Windows\System32\whoami.exe"
            if rng.random() < 0.05
            else f"C:\\Windows\\System32\\prog{i % 50}.exe"
        )
        events.append(
            {
                "EventID": 1,
                "Channel": SYSMON,
                "Image": image,
                "ParentImage": r"C:\Windows\explorer.exe",
                "CommandLine": f"{image} /c eco {i}",
            }
        )
    return events


def write_samples(directory: Path, events: Sequence[dict[str, Any]], files: int) -> list[Sample]:
    """Reparte los eventos en `files` ficheros JSON Lines."""
    directory.mkdir(parents=True, exist_ok=True)
    samples: list[Sample] = []
    chunk = max(1, math.ceil(len(events) / files))
    for n, start in enumerate(range(0, len(events), chunk)):
        path = directory / f"muestra{n}.jsonl"
        with path.open("w", encoding="utf-8", newline="\n") as fh:
            for ev in events[start : start + chunk]:
                fh.write(json.dumps(ev) + "\n")
        samples.append(Sample(path.name, path, frozenset(), frozenset()))
    return samples


# --- medidas -----------------------------------------------------------------------------


def time_run(engine: RuleEngine, rules_dir: Path, samples: list[Sample]) -> float:
    rules = engine.load_rules(rules_dir)
    reader = JsonEventReader()
    return best_of(lambda: run(engine, reader, rules, samples))


def time_cli(rules_dir: Path, samples_dir: Path, out: Path) -> float:
    argv = ["run", "--rules", str(rules_dir), "--samples", str(samples_dir), "--out", str(out)]

    def once() -> None:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = cli_main(argv)
        if code != 0:
            raise RuntimeError(f"la CLI salió con código {code}")

    return best_of(once)


def check_linear(rows: list[Row]) -> list[str]:
    """Razón entre escalones consecutivos y exponente medio t ~ n^k."""
    lines: list[str] = []
    exps: list[float] = []
    for a, b in zip(rows, rows[1:], strict=False):
        if a.work <= 0 or b.work <= a.work or a.seconds <= 0 or b.seconds <= 0:
            continue
        size_ratio, time_ratio = b.work / a.work, b.seconds / a.seconds
        k = math.log(time_ratio) / math.log(size_ratio)
        exps.append(k)
        lines.append(
            f"    {a.work} -> {b.work}: tamaño x{size_ratio:.1f}, tiempo x{time_ratio:.1f}, "
            f"exponente {k:.2f}"
        )
    if exps:
        mean = sum(exps) / len(exps)
        verdict = "aprox. lineal" if mean <= 1.3 else "SUPERLINEAL"
        lines.append(f"    exponente medio {mean:.2f}: {verdict}")
    return lines


def print_series(title: str, rows: list[Row], work_label: str) -> None:
    print(f"\n{title}")
    print(f"  {'reglas':>8} {'eventos':>9} {'tiempo (s)':>11} {'eventos/s':>12}   {work_label}")
    for r in rows:
        print(f"  {r.rules:>8} {r.events:>9} {r.seconds:>11.4f} {r.events_per_second:>12.0f}")
    for line in check_linear(rows):
        print(line)
    sys.stdout.flush()


# --- series ------------------------------------------------------------------------------


def series_rules(tmp: Path, sizes: Sequence[int], events: int) -> list[Row]:
    rng = random.Random(SEED)
    samples = write_samples(tmp / "ev_r", make_events(rng, events), 4)
    rows: list[Row] = []
    for n in sizes:
        rules_dir = tmp / f"rules_{n}"
        write_toy_rules(rules_dir, n)
        rows.append(Row("reglas", n, events, time_run(ToyRuleEngine(), rules_dir, samples), n))
    return rows


def series_events(tmp: Path, sizes: Sequence[int], rules: int) -> list[Row]:
    rng = random.Random(SEED)
    rules_dir = tmp / "rules_e"
    write_toy_rules(rules_dir, rules)
    rows: list[Row] = []
    for n in sizes:
        samples = write_samples(tmp / f"ev_{n}", make_events(rng, n), 4)
        rows.append(Row("eventos", rules, n, time_run(ToyRuleEngine(), rules_dir, samples), n))
    return rows


def series_cli(tmp: Path, sizes: Sequence[int], rules: int) -> list[Row]:
    rng = random.Random(SEED)
    rules_dir = tmp / "rules_c"
    write_toy_rules(rules_dir, rules)
    rows: list[Row] = []
    for n in sizes:
        samples_dir = tmp / f"cli_{n}"
        write_samples(samples_dir, make_events(rng, n), 4)
        rows.append(Row("cli", rules, n, time_cli(rules_dir, samples_dir, tmp / f"out_{n}"), n))
    return rows


def series_long(tmp: Path, sizes: Sequence[int], rules: int) -> list[Row]:
    rng = random.Random(SEED)
    rules_dir = tmp / "rules_l"
    write_toy_rules(rules_dir, rules)
    rows: list[Row] = []
    for n in sizes:
        events = make_events(rng, n, cmdline_len=LONG_CMDLINE)
        samples = write_samples(tmp / f"long_{n}", events, 4)
        rows.append(Row("largos", rules, n, time_run(ToyRuleEngine(), rules_dir, samples), n))
    return rows


def series_pysigma(tmp: Path, sizes: Sequence[int]) -> list[Row]:
    try:
        from sigmabench.pysigma_engine import PySigmaEngine
    except ImportError as exc:
        print(f"\nSerie pysigma-ast omitida: falta {exc.name}")
        return []
    rng = random.Random(SEED)
    engine = PySigmaEngine()
    infos = engine.load_rules(SIGMA_RULES)
    rows: list[Row] = []
    for n in sizes:
        samples = write_samples(tmp / f"sig_{n}", sysmon_events(rng, n), 4)
        reader = JsonEventReader()
        seconds = best_of(partial(run, engine, reader, infos, samples))
        rows.append(Row("pysigma", len(infos), n, seconds, n))
    return rows


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--quick", action="store_true", help="escalones pequeños (< 30 s)")
    args = p.parse_args(argv)
    quick: bool = args.quick

    print(f"Python {platform.python_version()} en {platform.system()}, {os.cpu_count()} núcleos")
    print(f"Modo: {'rápido' if quick else 'completo'}; mejor de {REPEATS} repeticiones")
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="sigmabench-bench-") as d:
        tmp = Path(d)
        if quick:
            r_sizes, r_events = [1, 10, 100, 300], 100
            e_sizes, e_rules = [1000, 3000, 10_000], 10
            c_sizes, c_rules = [1000, 5000], 10
            l_sizes, l_rules = [100, 300, 1000], 10
            s_sizes = [1000, 3000, 10_000]
        else:
            r_sizes, r_events = [1, 10, 100, 1000, 10_000], 200
            e_sizes, e_rules = [1000, 10_000, 100_000], 20
            c_sizes, c_rules = [1000, 10_000, 100_000], 10
            l_sizes, l_rules = [100, 300, 1000, 3000], 20
            s_sizes = [1000, 10_000, 100_000]
        print_series(
            f"A. Motor de juguete: reglas crecientes, {r_events} eventos (runner)",
            series_rules(tmp, r_sizes, r_events),
            "(tamaño = reglas)",
        )
        print_series(
            f"B. Motor de juguete: eventos crecientes, {e_rules} reglas (runner)",
            series_events(tmp, e_sizes, e_rules),
            "(tamaño = eventos)",
        )
        print_series(
            f"C. CLI completa (`sigmabench run`, informe incluido): eventos crecientes, "
            f"{c_rules} reglas",
            series_cli(tmp, c_sizes, c_rules),
            "(tamaño = eventos)",
        )
        print_series(
            f"D. Campos largos (CommandLine de {LONG_CMDLINE // 1024} KB): eventos crecientes, "
            f"{l_rules} reglas",
            series_long(tmp, l_sizes, l_rules),
            "(tamaño = eventos)",
        )
        print_series(
            "E. pysigma-ast sobre tests/fixtures/sigma/rules: eventos JSON crecientes",
            series_pysigma(tmp, s_sizes),
            "(tamaño = eventos)",
        )
    print(f"\nTiempo total del banco: {time.perf_counter() - t0:.1f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
