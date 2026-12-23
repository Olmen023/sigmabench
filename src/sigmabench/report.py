"""Informe en JSON (esquema versionado) y Markdown. Salida determinista: sin marcas de tiempo."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from sigmabench import __version__
from sigmabench.files import walk_files
from sigmabench.labeling import TACTIC_EQUIVALENCES, Sidecar
from sigmabench.metrics import BREAKDOWN_FIELDS, Metrics, compute_benign
from sigmabench.models import ExcludedRule, RuleInfo, Sample, VariantFailure
from sigmabench.runner import RunResult

SCHEMA_VERSION = "2.2"
# Con `--benign`: claves nuevas, así que sube la versión menor. Sin la opción no cambia nada.
BENIGN_SCHEMA_VERSION = "2.3"
TOY_ENGINE = "toy"

NO_BENIGN_LIMITATION = (
    "No hay corpus benigno (inputs.benign_corpus es null): no se mide la tasa real de falsos "
    "positivos ni la precisión."
)
# Sustituyen a la anterior cuando se usa `--benign`.
BENIGN_LIMITATIONS: tuple[str, ...] = (
    "Los registros benignos (benign, inputs.benign_corpus) los aporta el usuario y no se "
    "verifica que sean benignos: un disparo en ellos puede ser un positivo real.",
    "El conjunto de registros benignos no es representativo de ningún entorno: no hay tasa de "
    "falsos positivos ni precisión.",
    "Cero disparos en los registros benignos no prueba que la regla sea silenciosa: puede no "
    "haber en ellos eventos de su logsource.",
    "Un disparo fuera de la etiqueta en las muestras (off_target sigue sin ser un falso "
    "positivo) no cambia por aportar registros benignos.",
    "La parte de los registros benignos nunca es un resultado oficial.",
)

LIMITATIONS: tuple[str, ...] = (
    "Un disparo fuera de la etiqueta esperada (off_target) NO es un falso positivo "
    "demostrado: las muestras son ataques, no tráfico benigno, y un mismo ataque puede "
    "ejercitar varias técnicas. off_target_rate = off_target / off_target_opportunities es "
    "solo una señal de ruido o de solapamiento, no una tasa de falsos positivos.",
    NO_BENIGN_LIMITATION,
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
    "Cada táctica casa con las que le asigna inputs.tactic_equivalences (la equivalencia no es "
    "transitiva); la etiqueta mostrada es la de la muestra y su cobertura no es comparable con "
    "informes sin esa tabla.",
    "Los resultados dependen del motor y del lector usados (campo 'engine' y 'reader'; "
    "versiones en inputs.versions).",
)

# Límites propios del motor real (decisiones 18 y 20).
ENGINE_LIMITATIONS: tuple[str, ...] = (
    "Solo se evalúan las reglas de logsource product 'windows' que el evaluador entiende; el "
    "resto se excluye con motivo (inputs.rules_excluded) y no cuenta en rules_available ni en "
    "ningún denominador.",
    "Cada regla se evalúa con hasta dos variantes de pipeline: A (Sysmon y canales nativos de "
    "Windows: sysmon_pipeline + windows_logsource_pipeline) y B (auditoría de Windows, eventos "
    "4688/4657: windows_audit_pipeline + windows_logsource_pipeline; solo para las reglas cuyo "
    "logsource transforma ese pipeline). El evento 4688 no trae ParentCommandLine, Hashes, "
    "OriginalFileName ni IntegrityLevel, así que en B los filtros 'not' sobre esos campos no "
    "filtran y B sobredispara, como en un SIEM real (disparos por variante en rules[].variants).",
)

SIGMAHQ_URL = "https://github.com/SigmaHQ/sigma"


def _feed(h: hashlib._Hash, rel: str, path: Path) -> None:
    """Añade (ruta, contenido). Por bloques: un registro puede no caber en memoria."""
    h.update(rel.encode("utf-8") + b"\0")
    with path.open("rb") as fh:
        while block := fh.read(1 << 20):
            h.update(block)
    h.update(b"\0")


def digest_files(root: Path, suffixes: Iterable[str]) -> str:
    """SHA-256 sobre (ruta relativa, contenido) de los ficheros con esos sufijos, ordenados."""
    sufs = {s.lower() for s in suffixes}
    h = hashlib.sha256()
    base = root.resolve()
    # Orden por la ruta en texto POSIX, igual en Windows y Linux (WindowsPath ignora mayúsculas).
    for p in sorted(walk_files(base), key=lambda q: q.relative_to(base).as_posix()):
        if p.suffix.lower() in sufs:
            _feed(h, p.relative_to(base).as_posix(), p)
    return h.hexdigest()


def digest_samples(samples: Iterable[Sample]) -> str:
    """Como `digest_files`, de una lista ya hecha. Un fichero ilegible entra con una marca."""
    h = hashlib.sha256()
    for s in samples:
        try:
            _feed(h, s.rel_path, s.path)
        except OSError:
            h.update(b"\1")
    return h.hexdigest()


def digest_names(names: Iterable[str]) -> str:
    h = hashlib.sha256()
    for n in sorted(names):
        h.update(n.encode("utf-8") + b"\0")
    return h.hexdigest()


def _rate(done: int, total: int) -> float | None:
    return round(done / total, 4) if total else None


def rule_url(source: str | None, commit: str | None) -> str | None:
    """Enlace a la regla en el repositorio de SigmaHQ, fijado por commit (decisión 31).

    `source` es la ruta relativa al directorio `--rules`, que se supone la raíz de la release
    (la que contiene `rules/`, `rules-emerging-threats/`...). Sin commit no hay enlace.
    """
    if not commit or not source:
        return None
    return f"{SIGMAHQ_URL}/blob/{commit}/{quote(source, safe='/')}"


def _is_release_top(name: str) -> bool:
    return name == "rules" or name.startswith("rules-")


def check_rules_root(
    sources: Iterable[str], engine: str, declared_meta: Mapping[str, str] | None
) -> None:
    """Con `rules_commit` declarado, `--rules` debe ser la raíz de la release (decisión 35).

    Si no lo es, los enlaces apuntarían a rutas inexistentes en SigmaHQ: mejor fallar (salida 2).
    """
    if _rules_commit(engine, declared_meta) is None:
        return
    for source in sorted(set(sources)):
        parts = source.split("/")
        # `rules/rules/...`: `--rules` está un nivel por encima de la raíz de la release.
        if not _is_release_top(parts[0]) or (len(parts) > 2 and _is_release_top(parts[1])):
            raise ValueError(
                "con rules_commit, --rules debe ser la raíz de la release (la que contiene "
                f"rules/ y rules-*/); la regla {source!r} no está bajo ninguna (un clon "
                "completo de SigmaHQ no vale: incluye deprecated/, unsupported/...)"
            )


def _rules_commit(engine: str, declared_meta: Mapping[str, str] | None) -> str | None:
    """`rules_commit` declarado; el motor de juguete no evalúa reglas de SigmaHQ, así que no."""
    if engine == TOY_ENGINE or not declared_meta:
        return None
    return declared_meta.get("rules_commit")


def attribution(declared_meta: Mapping[str, str] | None) -> list[str]:
    """Atribución de las reglas (DRL 1.1) y del conjunto (GPL-3.0) para un motor real."""
    meta = declared_meta or {}
    release = meta.get("rules_release")
    if release:
        rules = (
            f"Reglas: SigmaHQ ({SIGMAHQ_URL}), release {release} "
            f"({SIGMAHQ_URL}/releases/tag/{release}), con licencia Detection Rule License "
            "(DRL) 1.1."
        )
    else:
        rules = (
            f"Reglas: SigmaHQ ({SIGMAHQ_URL}, releases en {SIGMAHQ_URL}/releases; release no "
            "declarada), con licencia Detection Rule License (DRL) 1.1."
        )
    rules_commit = meta.get("rules_commit")
    if rules_commit:
        links = (
            f" Cada regla citada lleva un enlace a su fichero en el commit {rules_commit} de "
            f"{SIGMAHQ_URL} (rules_commit declarado)."
        )
    else:
        links = " Sin rules_commit declarado, las reglas citadas no llevan enlace, solo su ruta."
    commit = meta.get("dataset_commit")
    dataset = "Conjunto de muestras: EVTX-ATTACK-SAMPLES" + (
        f" (commit {commit})" if commit else ""
    )
    return [
        rules + " Toda regla citada conserva su autor (campo author sin las direcciones de "
        "correo, que se quitan; null si la regla no lo trae o no queda texto), como exige la "
        "DRL." + links + " Las reglas no se redistribuyen: "
        "de cada regla evaluada el informe solo cita su id, título, ruta relativa, autor, "
        "enlace, carpeta de origen, status y level (el Markdown, solo de las que disparan, más "
        "el id de las evaluadas solo con la variante B), y además, solo en el JSON, sus "
        "técnicas y tácticas ATT&CK; de cada regla evaluada con una sola "
        "variante porque la otra falló, su id, ruta relativa, autor, enlace, tipo de error y "
        "motivo (solo el JSON); y de cada excluida, su id, ruta relativa, autor, enlace y "
        "motivo (solo el JSON).",
        dataset + ", con licencia GPL-3.0. No se redistribuye: el informe solo contiene rutas "
        "relativas y recuentos, nunca contenido de eventos.",
    ]


def _excluded(excluded: Sequence[ExcludedRule] | None, commit: str | None) -> dict[str, Any] | None:
    if excluded is None:
        return None
    items = sorted(excluded, key=lambda x: (x.source, x.rule_id, x.reason))
    return {
        "count": len(items),
        "by_reason": dict(sorted(Counter(x.reason for x in items).items())),
        "rules": [
            {
                "rule_id": x.rule_id,
                "source": x.source,
                "reason": x.reason,
                "author": x.author,
                "author_email_omitted": x.author_email_omitted,
                "url": rule_url(x.source, commit),
            }
            for x in items
        ],
    }


def _variant_failed(
    failures: Sequence[VariantFailure] | None,
    info: Mapping[str, RuleInfo],
    commit: str | None,
) -> dict[str, Any] | None:
    """{"count", "by_reason", "rule_ids", "rules": [{rule_id, error_type, reason, ...}]}.

    `rule_ids` se conserva de la decisión 28; `rules` añade el tipo de error y el motivo de cada
    id (decisión 29) y la ruta, el autor y el enlace de la regla evaluada (decisión 31). El
    detalle del error no va al informe.
    """
    if failures is None:
        return None
    items = sorted(failures, key=lambda x: (x.rule_id, x.reason, x.error_type))
    rules = []
    for x in items:
        rule = info.get(x.rule_id)
        source = rule.source if rule else None
        rules.append(
            {
                "rule_id": x.rule_id,
                "error_type": x.error_type,
                "reason": x.reason,
                "source": source,
                "author": rule.author if rule else None,
                "author_email_omitted": rule.author_email_omitted if rule else False,
                "url": rule_url(source, commit),
            }
        )
    return {
        "count": len(items),
        "by_reason": dict(sorted(Counter(x.reason for x in items).items())),
        "rule_ids": [x.rule_id for x in items],
        "rules": rules,
    }


@dataclass(frozen=True)
class BenignCorpus:
    """Ejecución sobre los registros que el usuario declara benignos y sus huellas."""

    run: RunResult
    files_digest: str
    content_digest: str


def _benign_inputs(benign: BenignCorpus) -> dict[str, Any]:
    return {
        "files_count": len(benign.run.samples),
        "events": sum(r.event_count for r in benign.run.samples if r.error is None),
        "files_digest_sha256": benign.files_digest,
        "content_digest_sha256": benign.content_digest,
    }


def _benign(benign: BenignCorpus) -> dict[str, Any]:
    results = benign.run.samples
    rules = compute_benign(benign.run)
    return {
        "summary": {
            "files": len(results),
            "files_errored": sum(r.error is not None for r in results),
            "events": sum(r.event_count for r in results if r.error is None),
            "records_skipped": sum(r.records_skipped for r in results),
            "rules_fired": len(rules),
        },
        "files": [
            {
                "path": r.sample.rel_path,
                "events": r.event_count,
                "records_skipped": r.records_skipped,
                "error": r.error,
            }
            for r in sorted(results, key=lambda r: r.sample.rel_path)
        ],
        "rules": [
            {"rule_id": m.rule_id, "files": m.files, "events": m.events, "variants": m.variants}
            for m in rules
        ],
    }


def build_report(
    run: RunResult,
    metrics: Metrics,
    *,
    engine: str,
    reader: str,
    rules_digest: str,
    samples_digest: str,
    sidecar: Sidecar | None,
    versions: Mapping[str, str] | None = None,
    excluded: Sequence[ExcludedRule] | None = None,
    declared_meta: Mapping[str, str] | None = None,
    variant_a_failed: Sequence[VariantFailure] | None = None,
    variant_b_failed: Sequence[VariantFailure] | None = None,
    benign: BenignCorpus | None = None,
) -> dict[str, Any]:
    info = {r.rule_id: r for r in run.rules}
    commit = _rules_commit(engine, declared_meta)
    td, tt = metrics.technique_coverage
    cd, ct = metrics.tactic_coverage
    limitations = list(LIMITATIONS)
    if benign is not None:
        i = limitations.index(NO_BENIGN_LIMITATION)
        limitations[i : i + 1] = BENIGN_LIMITATIONS
    if engine != TOY_ENGINE:
        limitations += [*ENGINE_LIMITATIONS, *attribution(declared_meta)]
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION if benign is None else BENIGN_SCHEMA_VERSION,
        "tool": {"name": "sigmabench", "version": __version__},
        "engine": engine,
        "reader": reader,
        "inputs": {
            "rules_count": len(run.rules),
            "rules_digest_sha256": rules_digest,
            "rules_excluded": _excluded(excluded, commit),
            # Reglas evaluadas solo con B porque falló A, y viceversa (decisiones 28 y 29).
            "rules_variant_a_failed": _variant_failed(variant_a_failed, info, commit),
            "rules_variant_b_failed": _variant_failed(variant_b_failed, info, commit),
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
            # Solo con --benign; nunca hay tasa de falsos positivos.
            "benign_corpus": None if benign is None else _benign_inputs(benign),
            # Tabla de equivalencias de tácticas aplicada al comparar regla y muestra (decisión 26).
            "tactic_equivalences": {k: sorted(v) for k, v in sorted(TACTIC_EQUIVALENCES.items())},
            "versions": dict(sorted((versions or {}).items())),
            # Valores declarados por quien ejecuta (--inputs-meta), no verificados.
            "declared_meta": dict(sorted(declared_meta.items())) if declared_meta else None,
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
            "records_skipped": metrics.records_skipped,
            "samples_partial": list(metrics.samples_partial),
            "rules_breakdown": metrics.rules_breakdown,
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
                # Atribución DRL (decisiones 31 y 34): autor sin correos y enlace fijado por commit.
                "source": info[m.rule_id].source,
                "author": info[m.rule_id].author,
                "author_email_omitted": info[m.rule_id].author_email_omitted,
                "url": rule_url(info[m.rule_id].source, commit),
                "origin": info[m.rule_id].origin,
                "status": info[m.rule_id].status,
                "level": info[m.rule_id].level,
                # Etiquetas declaradas por la regla: con ellas se recalculan las métricas (2.2).
                "techniques": sorted(info[m.rule_id].techniques),
                "tactics": sorted(info[m.rule_id].tactics),
                "hits": m.hits,
                "off_target": m.off_target,
                "unscored": m.unscored,
                "fired_samples": m.fired_samples,
                "off_target_opportunities": m.off_target_opportunities,
                "off_target_rate": _rate(m.off_target, m.off_target_opportunities),
                "variants": m.variants,
            }
            for m in metrics.rules
        ],
        "samples": [
            {
                "path": r.sample.rel_path,
                "techniques": sorted(r.sample.techniques),
                "tactics": sorted(r.sample.tactics),
                "events": r.event_count,
                "records_skipped": r.records_skipped,
                "fired_rules": dict(sorted(r.fired.items())),
                "error": r.error,
            }
            for r in run.samples
        ],
        "limitations": limitations,
    }
    if benign is not None:
        report["benign"] = _benign(benign)
    return report


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def _pct(done: int, total: int) -> str:
    """Porcentaje desde los recuentos: la tasa del JSON ya va redondeada a 4 decimales."""
    return f"{done / total * 100:.1f} %" if total else "n/d"


def _flat(text: Any) -> str:
    """Saltos de línea como espacio."""
    return str(text).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def _cell(text: Any) -> str:
    """Una línea segura en Markdown: sin HTML, imágenes ni enlaces con texto propio."""
    out = _flat(text).replace("\\", "\\\\")
    for char in "|<*`[":
        out = out.replace(char, "\\" + char)
    return out


def _code(text: str) -> str:
    """Tramo de código en línea que aguanta acentos graves y saltos de línea (CommonMark)."""
    flat = _flat(text)
    fence = "`"
    runs = set(re.findall("`+", flat))
    while fence in runs:
        fence += "`"
    pad = " " if flat.startswith("`") or flat.endswith("`") else ""
    return f"{fence}{pad}{flat}{pad}{fence}"


def _id(rule_id: str) -> str:
    """ID de regla como código, también dentro de una tabla (el de juguete es texto libre)."""
    return _code(rule_id).replace("|", "\\|")


def _source_cell(source: str | None, url: str | None) -> str:
    """Ruta relativa de la regla, enlazada a SigmaHQ si hay `rules_commit` (decisión 31)."""
    if not source:
        return "-"
    text = _cell(source).replace("]", "\\]")  # `_cell` ya escapa «[»
    return f"[{text}]({url})" if url else text


def _labels_line(inp: dict[str, Any]) -> str:
    if not inp["labels_file_used"]:
        return "solo por ruta (sin fichero de etiquetas)"
    return (
        f"fichero `{inp['labels_status']}` (sha256 `{inp['labels_digest_sha256'][:12]}`, "
        f"conjunto `{inp['labels_dataset_commit'][:12]}`); "
        f"{inp['samples_missing_from_labels']} muestras sin entrada en el fichero"
    )


def is_provisional(report: dict[str, Any]) -> bool:
    """Un motor real sin fichero de etiquetas `frozen` no da un resultado oficial."""
    return bool(report["engine"] != TOY_ENGINE and report["inputs"]["labels_status"] != "frozen")


def _provisional_header(report: dict[str, Any]) -> list[str]:
    inp, s = report["inputs"], report["summary"]
    if not inp["labels_file_used"]:
        why = (
            "Sin fichero lateral (sidecar) de técnicas: las etiquetas salen solo de la ruta de "
            "cada muestra, así que el resultado es solo por táctica"
        )
        if s["techniques_total"]:
            why += (
                f" (las {s['techniques_total']} técnicas del resumen vienen de los ID que "
                "llevan algunas rutas; no son un etiquetado de técnicas)"
            )
        why += "."
    else:
        why = (
            f"Las etiquetas vienen de un fichero lateral `{inp['labels_status']}`, aún no "
            "congelado ni firmado por el mantenedor."
        )
    return [
        "> **PROVISIONAL / NO OFICIAL.** " + why + " No es un resultado del banco; ver los "
        "límites al final.",
        "",
    ]


def _equivalence_lines(table: dict[str, list[str]]) -> list[str]:
    """Una línea por táctica que agrupa a varias (p. ej. defense-evasion = stealth + impairment)."""
    out = []
    for tactic, others in table.items():
        if len(others) < 2:
            continue
        union = ", ".join(f"`{o}`" for o in others[:-1]) + f" y `{others[-1]}`"
        out.append(
            f"- Equivalencias de tácticas: la cobertura de `{tactic}` es la unión de {union} "
            f"(y de las reglas que aún declaran `{tactic}`); no es comparable con informes sin "
            "esta tabla (`inputs.tactic_equivalences`)"
        )
    return out


def _inputs_lines(report: dict[str, Any]) -> list[str]:
    inp, s = report["inputs"], report["summary"]
    lines = [
        f"- Esquema: {report['schema_version']} · herramienta {report['tool']['version']}",
        f"- Motor: `{report['engine']}` · lector: `{report['reader']}`",
    ]
    if inp["versions"]:
        lines.append("- Versiones: " + ", ".join(f"{k} {v}" for k, v in inp["versions"].items()))
    lines.append(
        f"- Reglas evaluadas: {inp['rules_count']} (sha256 `{inp['rules_digest_sha256'][:12]}`)"
    )
    excluded = inp["rules_excluded"]
    if excluded is not None:
        reasons = ", ".join(f"{k} {v}" for k, v in excluded["by_reason"].items()) or "-"
        lines.append(
            f"- Reglas excluidas: {excluded['count']} ({reasons}); lista en "
            "`inputs.rules_excluded` del JSON"
        )
    degraded = inp.get("rules_variant_a_failed")
    if degraded is not None:
        ids = ", ".join(_id(r) for r in degraded["rule_ids"])
        lines.append(
            "- Reglas evaluadas solo con la variante B (falló A): "
            f"{degraded['count']}" + (f" ({ids})" if ids else "")
        )
    degraded_b = inp.get("rules_variant_b_failed")
    if degraded_b is not None:
        reasons = ", ".join(f"{k} {v}" for k, v in degraded_b["by_reason"].items())
        lines.append(
            f"- Reglas evaluadas solo con la variante A (falló B): {degraded_b['count']}"
            + (f" ({reasons})" if reasons else "")
            + "; lista en `inputs.rules_variant_b_failed` del JSON"
        )
    lines += [
        f"- Muestras: {inp['samples_count']} (sha256 de las rutas "
        f"`{inp['samples_digest_sha256'][:12]}`); "
        f"etiquetadas {s['samples_labelled']}, sin etiquetar {s['samples_unlabelled']}, "
        f"con error {s['samples_errored']}, parciales {len(s['samples_partial'])} "
        f"({s['records_skipped']} registros ilegibles saltados)",
        f"- Etiquetas: {_labels_line(inp)}",
    ]
    corpus = inp["benign_corpus"]
    if corpus is not None:
        lines.append(
            f"- Registros benignos (aportados por el usuario): {corpus['files_count']} ficheros, "
            f"{corpus['events']} eventos (sha256 de las rutas "
            f"`{corpus['files_digest_sha256'][:12]}`, del contenido "
            f"`{corpus['content_digest_sha256'][:12]}`)"
        )
    lines += _equivalence_lines(inp.get("tactic_equivalences") or {})
    if inp["declared_meta"]:
        lines.append(
            "- Declarado (no verificado): "
            + ", ".join(f"{k} `{v}`" for k, v in inp["declared_meta"].items())
        )
    return lines


def _breakdown_lines(breakdown: dict[str, dict[str, dict[str, int]]] | None) -> list[str]:
    if not breakdown:
        return []
    lines = ["", "## Reglas evaluadas por origen, status y level", ""]
    lines += ["| Campo | Valor | Reglas | Disparan | Aciertan |", "|---|---|---:|---:|---:|"]
    for name in BREAKDOWN_FIELDS:
        for value, row in breakdown.get(name, {}).items():
            lines.append(
                f"| {name} | {_cell(value)} | {row['rules']} | {row['rules_fired']} "
                f"| {row['rules_with_hits']} |"
            )
    return lines


def _variant_cell(variants: dict[str, dict[str, int] | None] | None, unit: str = "samples") -> str:
    """`A: 1/3 · B: —`; «—» es una variante que la regla no tiene (no una que no dispara)."""
    if variants is None:
        return "-"
    cells = [
        f"{v}: —" if c is None else f"{v}: {c[unit]}/{c['events']}" for v, c in variants.items()
    ]
    return " · ".join(cells) or "-"


# Ids que lista la «Comparación por variante» en cada grupo (los primeros por orden de id).
VARIANT_LIST_LIMIT = 10


def _fires_with(variants: dict[str, dict[str, int] | None], name: str) -> bool:
    counts = variants.get(name)
    return counts is not None and counts["samples"] > 0


def _variant_comparison_lines(fired: list[dict[str, Any]]) -> list[str]:
    """Reglas que disparan solo con A, solo con B o con ambas (decisión 36), de `variants`.

    Solo se llama con un motor real que desglosa por variante. «Ambas» no exige que sea en la
    misma muestra; una regla que dispara sin disparos por variante va a «sin desglose», que solo
    se muestra si no está vacío. No añade claves al JSON.
    """
    groups: dict[str, list[str]] = {"solo A": [], "solo B": [], "ambas": [], "sin desglose": []}
    for r in fired:
        variants = r["variants"]
        if variants is None:
            continue
        a, b = _fires_with(variants, "A"), _fires_with(variants, "B")
        key = "ambas" if a and b else "solo A" if a else "solo B" if b else "sin desglose"
        groups[key].append(r["rule_id"])
    lines = [
        "",
        "## Comparación por variante",
        "",
        f"De las {sum(len(v) for v in groups.values())} reglas que disparan en alguna muestra, "
        "con qué variante de pipeline lo hacen (según `rules[].variants`; «ambas» no exige que "
        f"sea en la misma muestra). Se listan los {VARIANT_LIST_LIMIT} primeros ids de cada "
        "grupo por orden de id.",
        "",
        "| Disparan con | Reglas | Primeras por id |",
        "|---|---:|---|",
    ]
    for name, ids in groups.items():
        if name == "sin desglose" and not ids:
            continue
        ordered = sorted(ids)
        shown = ", ".join(_id(i) for i in ordered[:VARIANT_LIST_LIMIT]) or "-"
        rest = len(ordered) - VARIANT_LIST_LIMIT
        if rest > 0:
            shown += f" (y {rest} más)"
        lines.append(f"| {name} | {len(ordered)} | {shown} |")
    return lines


def _benign_lines(report: dict[str, Any]) -> list[str]:
    """Sección de `--benign`: qué reglas disparan y en cuánto, sin tasas ni veredictos."""
    benign = report["benign"]
    toy = report["engine"] == TOY_ENGINE
    s = benign["summary"]
    lines = [
        "",
        "## Registros benignos aportados por el usuario",
        "",
        "> Que sean benignos lo declara el usuario y no se verifica: un disparo puede ser un "
        "positivo real. No son representativos (no dan tasas ni precisión) y una regla sin "
        "disparos no queda probada como silenciosa. No es un resultado oficial.",
        "",
        f"Ficheros: {s['files']} (con error {s['files_errored']}); eventos: {s['events']}; "
        f"registros ilegibles saltados: {s['records_skipped']}; reglas que disparan: "
        f"{s['rules_fired']}.",
        "",
    ]
    if benign["rules"]:
        info = {r["rule_id"]: r for r in report["rules"]}
        header = "| Regla | Título |"
        rule = "|---|---|"
        if not toy:  # atribución DRL (decisión 31)
            header += " Autor | Fichero |"
            rule += "---|---|"
        lines += [header + " Ficheros | Eventos | Variantes |", rule + "---:|---:|---|"]
        for b in benign["rules"]:
            r = info[b["rule_id"]]
            row = f"| {_id(b['rule_id'])} | {_cell(r['title'])} |"
            if not toy:
                author = "-" if r["author"] is None else _cell(r["author"])
                row += f" {author} | {_source_cell(r['source'], r['url'])} |"
            row += f" {b['files']} | {b['events']} | {_variant_cell(b['variants'], 'files')} |"
            lines.append(row)
    else:
        lines.append("Ninguna regla dispara.")
    errored = [x for x in benign["files"] if x["error"]]
    if errored:
        lines += ["", "Ficheros con error:", ""]
        lines += [f"- {_code(x['path'])}: {_cell(x['error'])}" for x in errored]
    return lines


def to_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    toy = report["engine"] == TOY_ENGINE
    provisional = is_provisional(report)
    title = "# Informe sigmabench" + (" — PROVISIONAL / NO OFICIAL" if provisional else "")
    lines = [title, ""]
    if toy:
        lines += ["> Motor de juguete: no evalúa Sigma real; solo ejercita la tubería.", ""]
    if provisional:
        lines += _provisional_header(report)
    lines += _inputs_lines(report)
    lines += [
        "",
        "## Resumen",
        "",
        f"- Técnicas detectadas: {s['techniques_detected']}/{s['techniques_total']} "
        f"({_pct(s['techniques_detected'], s['techniques_total'])})",
        f"- Tácticas detectadas: {s['tactics_detected']}/{s['tactics_total']} "
        f"({_pct(s['tactics_detected'], s['tactics_total'])})",
        "",
        "## Por etiqueta",
        "",
        "| Etiqueta | Tipo | Muestras | Con error | Detectadas | Reglas disponibles "
        "| Reglas que detectan |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for m in report["labels"]:
        rules = ", ".join(_id(r) for r in m["detecting_rules"]) or "-"
        mark = "sí" if m["detected"] else "NO"
        lines.append(
            f"| {m['label']} | {m['kind']} | {m['samples']} | {m['samples_errored']} "
            f"| {m['samples_detected']} ({mark}) "
            f"| {m['rules_available']} | {rules} |"
        )
    lines += _breakdown_lines(s["rules_breakdown"])
    fired = [r for r in report["rules"] if r["fired_samples"] > 0]
    silent = len(report["rules"]) - len(fired)
    # Un motor sin variantes de pipeline (p. ej. `toy`) no lleva la nota ni la columna.
    with_variants = any(r["variants"] is not None for r in report["rules"])
    intro = (
        f"Reglas que disparan en alguna muestra: {len(fired)}; sin disparos: {silent} (todas "
        "en el JSON)."
    )
    header = "| Regla | Título |"
    rule = "|---|---|"
    if not toy:
        # Atribución DRL (decisión 31): autor y ruta, enlazada si hay rules_commit.
        intro += " Autor: campo author de la regla, sin direcciones de correo."
        header += " Autor | Fichero |"
        rule += "---|---|"
    header += (
        " Origen | Status | Level | Aciertos | Fuera de etiqueta "
        "| Sin puntuar | Oportunidades fuera de etiqueta | Tasa fuera |"
    )
    rule += "---|---|---|---:|---:|---:|---:|---:|"
    if with_variants:
        intro += " Variantes: muestras/eventos por variante de pipeline."
        header += " Variantes |"
        rule += "---|"
    lines += ["", "## Por regla", "", intro, "", header, rule]
    for r in fired:
        row = f"| {_id(r['rule_id'])} | {_cell(r['title'])} |"
        if not toy:
            author = "-" if r["author"] is None else _cell(r["author"])
            row += f" {author} | {_source_cell(r['source'], r['url'])} |"
        row += (
            f" {_cell(r['origin'] or '-')} "
            f"| {_cell(r['status'] or '-')} | {_cell(r['level'] or '-')} "
            f"| {r['hits']} | {r['off_target']} | {r['unscored']} "
            f"| {r['off_target_opportunities']} "
            f"| {_pct(r['off_target'], r['off_target_opportunities'])} |"
        )
        if with_variants:
            row += f" {_variant_cell(r['variants'])} |"
        lines.append(row)
    if with_variants and not toy:
        lines += _variant_comparison_lines(fired)
    if "benign" in report:
        lines += _benign_lines(report)
    errored = [x for x in report["samples"] if x["error"]]
    if errored:
        lines += ["", "## Muestras con error", ""]
        lines += [f"- {_code(x['path'])}: {_cell(x['error'])}" for x in errored]
    partial = {x["path"]: x["records_skipped"] for x in report["samples"]}
    if s["samples_partial"]:
        lines += ["", "## Muestras parciales (registros ilegibles saltados)", ""]
        lines += [f"- {_code(p)}: {partial[p]} registros saltados" for p in s["samples_partial"]]
    credits = [] if toy else attribution(report["inputs"]["declared_meta"])
    if credits:
        lines += ["", "## Atribución", ""]
        lines += [f"- {t}" for t in credits]
    lines += ["", "## Límites de estas métricas", ""]
    # La atribución va en su sección, no repetida en los límites.
    lines += [f"- {t}" for t in report["limitations"] if t not in credits]
    return "\n".join(lines) + "\n"
