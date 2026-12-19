"""Informe en JSON (esquema versionado) y Markdown. Salida determinista: sin marcas de tiempo."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from sigma_bench import __version__
from sigma_bench.labeling import Sidecar
from sigma_bench.metrics import Metrics
from sigma_bench.runner import RunResult

SCHEMA_VERSION = "2.0"

LIMITATIONS: tuple[str, ...] = (
    "Un disparo fuera de la etiqueta esperada (off_target) NO es un falso positivo "
    "demostrado: las muestras son ataques, no tráfico benigno, y un mismo ataque puede "
    "ejercitar varias técnicas. off_target_rate = off_target / off_target_opportunities es "
    "solo una señal de ruido o de solapamiento, no una tasa de falsos positivos.",
    "No hay corpus benigno (inputs.benign_corpus es null): no se mide la tasa real de falsos "
    "positivos ni la precisión.",
    "Un informe con labels_status 'draft' no es un resultado oficial: las etiquetas aún no "
    "están congeladas ni firmadas por el mantenedor.",
    "'detectada' significa que una regla con la etiqueta correcta dispara en alguna muestra "
    "etiquetada así; no prueba que la regla detecte la técnica en general.",
    "Si una técnica no está detectada, puede faltar la regla (rules_available = 0), fallar el "
    "motor/lector o estar mal la etiqueta de la muestra: el informe no lo distingue más allá "
    "de rules_available.",
    "Las etiquetas de las muestras vienen de la ruta o de un fichero lateral y se toman como "
    "verdad; no se verifican.",
    "Las tácticas y las técnicas se puntúan por separado; una muestra con técnicas solo se "
    "compara por técnica.",
    "Los resultados dependen del motor y del lector usados (campo 'engine' y 'reader').",
)


def digest_files(root: Path, suffixes: Iterable[str]) -> str:
    """SHA-256 sobre (ruta relativa, contenido) de los ficheros con esos sufijos, ordenados."""
    sufs = {s.lower() for s in suffixes}
    h = hashlib.sha256()
    base = root.resolve()
    # Orden por la ruta en texto POSIX, igual en Windows y Linux (WindowsPath ignora mayúsculas).
    for p in sorted(base.rglob("*"), key=lambda q: q.relative_to(base).as_posix()):
        if p.is_file() and p.suffix.lower() in sufs:
            h.update(p.relative_to(base).as_posix().encode("utf-8") + b"\0")
            h.update(p.read_bytes() + b"\0")
    return h.hexdigest()


def digest_names(names: Iterable[str]) -> str:
    h = hashlib.sha256()
    for n in sorted(names):
        h.update(n.encode("utf-8") + b"\0")
    return h.hexdigest()


def _rate(done: int, total: int) -> float | None:
    return round(done / total, 4) if total else None


def build_report(
    run: RunResult,
    metrics: Metrics,
    *,
    engine: str,
    reader: str,
    rules_digest: str,
    samples_digest: str,
    sidecar: Sidecar | None,
) -> dict[str, Any]:
    info = {r.rule_id: r for r in run.rules}
    td, tt = metrics.technique_coverage
    cd, ct = metrics.tactic_coverage
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "sigma-bench", "version": __version__},
        "engine": engine,
        "reader": reader,
        "inputs": {
            "rules_count": len(run.rules),
            "rules_digest_sha256": rules_digest,
            "samples_count": metrics.samples_total,
            "samples_digest_sha256": samples_digest,
            "labels_file_used": sidecar is not None,
            "labels_digest_sha256": sidecar.digest_sha256 if sidecar else None,
            "labels_status": sidecar.status if sidecar else None,
            "labels_dataset_commit": sidecar.dataset_commit if sidecar else None,
            "samples_missing_from_labels": (
                sum(1 for r in run.samples if r.sample.rel_path not in sidecar.labels)
                if sidecar
                else None
            ),
            "benign_corpus": None,  # no se mide la tasa de falsos positivos
        },
        "summary": {
            "samples_labelled": metrics.samples_labelled,
            "samples_unlabelled": metrics.samples_unlabelled,
            "samples_errored": metrics.samples_errored,
            "techniques_total": tt,
            "techniques_detected": td,
            "technique_detection_rate": _rate(td, tt),
            "tactics_total": ct,
            "tactics_detected": cd,
            "tactic_detection_rate": _rate(cd, ct),
        },
        "labels": [
            {
                "label": m.label,
                "kind": m.kind,
                "samples": m.samples,
                "samples_errored": m.samples_errored,
                "samples_detected": m.samples_detected,
                "detected": m.detected,
                "rules_available": m.rules_available,
                "detecting_rules": list(m.detecting_rules),
            }
            for m in metrics.labels
        ],
        "rules": [
            {
                "rule_id": m.rule_id,
                "title": m.title,
                "status": info[m.rule_id].status,
                "level": info[m.rule_id].level,
                "hits": m.hits,
                "off_target": m.off_target,
                "unscored": m.unscored,
                "fired_samples": m.fired_samples,
                "off_target_opportunities": m.off_target_opportunities,
                "off_target_rate": _rate(m.off_target, m.off_target_opportunities),
            }
            for m in metrics.rules
        ],
        "samples": [
            {
                "path": r.sample.rel_path,
                "techniques": sorted(r.sample.techniques),
                "tactics": sorted(r.sample.tactics),
                "events": r.event_count,
                "fired_rules": dict(sorted(r.fired.items())),
                "error": r.error,
            }
            for r in run.samples
        ],
        "limitations": list(LIMITATIONS),
    }


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def _pct(v: float | None) -> str:
    return "n/d" if v is None else f"{v * 100:.1f} %"


def _labels_line(inp: dict[str, Any]) -> str:
    if not inp["labels_file_used"]:
        return "solo por ruta (sin fichero de etiquetas)"
    return (
        f"fichero `{inp['labels_status']}` (sha256 `{inp['labels_digest_sha256'][:12]}`, "
        f"conjunto `{inp['labels_dataset_commit'][:12]}`); "
        f"{inp['samples_missing_from_labels']} muestras sin entrada en el fichero"
    )


def to_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    inp = report["inputs"]
    toy = ["> Motor de juguete: no evalúa Sigma real; solo ejercita la tubería.", ""]
    lines = [
        "# Informe sigma-bench",
        "",
        *(toy if report["engine"] == "toy" else []),
        f"- Esquema: {report['schema_version']} · herramienta {report['tool']['version']}",
        f"- Motor: `{report['engine']}` · lector: `{report['reader']}`",
        f"- Reglas: {inp['rules_count']} (sha256 `{inp['rules_digest_sha256'][:12]}`)",
        f"- Muestras: {inp['samples_count']} (sha256 `{inp['samples_digest_sha256'][:12]}`); "
        f"etiquetadas {s['samples_labelled']}, sin etiquetar {s['samples_unlabelled']}, "
        f"con error {s['samples_errored']}",
        f"- Etiquetas: {_labels_line(inp)}",
        "",
        "## Resumen",
        "",
        f"- Técnicas detectadas: {s['techniques_detected']}/{s['techniques_total']} "
        f"({_pct(s['technique_detection_rate'])})",
        f"- Tácticas detectadas: {s['tactics_detected']}/{s['tactics_total']} "
        f"({_pct(s['tactic_detection_rate'])})",
        "",
        "## Por etiqueta",
        "",
        "| Etiqueta | Tipo | Muestras | Con error | Detectadas | Reglas disponibles "
        "| Reglas que detectan |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for m in report["labels"]:
        rules = ", ".join(f"`{r}`" for r in m["detecting_rules"]) or "-"
        mark = "sí" if m["detected"] else "NO"
        lines.append(
            f"| {m['label']} | {m['kind']} | {m['samples']} | {m['samples_errored']} "
            f"| {m['samples_detected']} ({mark}) "
            f"| {m['rules_available']} | {rules} |"
        )
    lines += [
        "",
        "## Por regla",
        "",
        "| Regla | Aciertos | Fuera de etiqueta | Sin puntuar | Oportunidades fuera de etiqueta "
        "| Tasa fuera |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for r in report["rules"]:
        lines.append(
            f"| `{r['rule_id']}` | {r['hits']} | {r['off_target']} | {r['unscored']} "
            f"| {r['off_target_opportunities']} | {_pct(r['off_target_rate'])} |"
        )
    errored = [x for x in report["samples"] if x["error"]]
    if errored:
        lines += ["", "## Muestras con error", ""]
        lines += [f"- `{x['path']}`: {x['error']}" for x in errored]
    lines += ["", "## Límites de estas métricas", ""]
    lines += [f"- {t}" for t in report["limitations"]]
    return "\n".join(lines) + "\n"
