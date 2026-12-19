import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sigma_bench.labeling import discover_samples
from sigma_bench.metrics import Metrics, compute
from sigma_bench.runner import RunResult, run
from sigma_bench.toy import JsonEventReader, ToyRuleEngine

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def run_result() -> RunResult:
    engine = ToyRuleEngine()
    reader = JsonEventReader()
    rules = engine.load_rules(FIXTURES / "rules")
    samples = discover_samples(FIXTURES / "samples", reader.extensions)
    return run(engine, reader, rules, samples)


@pytest.fixture
def metrics(run_result: RunResult) -> Metrics:
    return compute(run_result)


COMMIT = "4ceed2f4706daf601c212a8f91c113dd85349a2c"


@pytest.fixture
def make_sidecar(tmp_path: Path) -> Callable[..., Path]:
    """Escribe un `<nombre>.labels.json` válido; los argumentos permiten estropearlo."""

    def _make(labels: dict[str, list[str]], /, name: str = "t.labels.json", **over: Any) -> Path:
        doc: dict[str, Any] = {
            "format": "sigma-bench-labels/1",
            "dataset": {"name": "toy", "commit": COMMIT},
            "status": "draft",
            "labels": labels,
        }
        doc.update(over)
        path = tmp_path / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    return _make
