"""Lectura de un `report.json` para `sigmabench compare` (decisión 55).

El fichero es entrada no confiable: se valida todo lo que usa la comparación (tamaño, tipos,
formatos y coherencia interna) y cualquier fallo es un `ValueError` que nombra el fichero
(salida 2). Lo que la comparación no usa se ignora, para poder leer esquemas 2.x posteriores.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any

from sigmabench.labeling import no_duplicates
from sigmabench.models import clean_author
from sigmabench.report import SIGMAHQ_URL, TOY_ENGINE

# El informe real ocupa 3 MB. Más allá de este tope, leerlo costaría cerca de un GB de memoria.
MAX_REPORT_BYTES = 64 * 1024 * 1024
# La salida repite la ruta por cada etiqueta de la muestra y el id por cada muestra y etiqueta: un
# informe de 1 MB podía pedir varios GB. Se acota por lo alto, en caracteres.
MAX_DETECTION_CHARS = 100_000_000
_ROW_CHARS = 100  # lo que ocupa cada regla en el JSON, aparte de su id
SCHEMA_MAJOR = "2"
KINDS: tuple[str, ...] = ("technique", "tactic")
# Valores declarados que muestra la comparación; los demás se ignoran.
META_KEYS: tuple[str, ...] = ("rules_release", "rules_commit", "rules_zip_sha256", "dataset_commit")

_SCHEMA = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_LABEL_FORMATS: dict[str, re.Pattern[str]] = {
    # `\d`, como `labeling`: lo que `run` acepta en una ruta tiene que poder leerse aquí.
    "technique": re.compile(r"T\d{4}(?:\.\d{3})?"),
    # No se exige que esté en `TACTICS`: un esquema 2.x posterior puede traer tácticas nuevas.
    "tactic": re.compile(r"[a-z]+(?:-[a-z]+)*"),
}
# Solo el enlace que escribe `report.rule_url`: un informe ajeno no puede colar otro destino.
_RULE_URL = re.compile(re.escape(SIGMAHQ_URL) + r"/blob/[0-9a-f]{40}/[A-Za-z0-9_.~/%-]+")
_MAX_MESSAGE = 300

LabelKey = tuple[str, str]  # (tipo, etiqueta)


@dataclass(frozen=True)
class Rule:
    """Regla evaluada (`reason` es None) o excluida (con su motivo y las cifras a 0)."""

    rule_id: str
    source: str | None
    reason: str | None
    title: str | None
    author: str | None
    author_email_omitted: bool
    url: str | None
    # Técnicas y tácticas que declara; None si el informe no las trae (esquema < 2.2 o excluida).
    labels: tuple[str, ...] | None = None
    hits: int = 0
    off_target: int = 0
    unscored: int = 0
    fired_samples: int = 0
    off_target_opportunities: int = 0


@dataclass(frozen=True)
class SampleRow:
    path: str
    techniques: tuple[str, ...]
    tactics: tuple[str, ...]
    events: int
    records_skipped: int
    fired: frozenset[str]  # vacío si la muestra dio error: no cuenta en ninguna métrica
    error: str | None

    @cached_property
    def keys(self) -> tuple[LabelKey, ...]:
        return tuple(("technique", t) for t in self.techniques) + tuple(
            ("tactic", t) for t in self.tactics
        )


@dataclass(frozen=True)
class LabelRow:
    samples: int
    samples_errored: int
    samples_detected: int
    rules_available: int
    detecting_rules: frozenset[str]


@dataclass(frozen=True)
class ReportData:
    digest_sha256: str  # de los bytes del fichero
    schema_version: str
    tool_version: str
    engine: str
    reader: str
    versions: dict[str, str]
    rules_digest_sha256: str
    samples_digest_sha256: str
    labels_file_used: bool
    labels_status: str | None
    labels_digest_sha256: str | None
    labels_dataset_commit: str | None
    tactic_equivalences: dict[str, tuple[str, ...]] | None
    declared_meta: dict[str, str]
    rules: dict[str, Rule]  # evaluadas, por id
    excluded: tuple[Rule, ...]
    samples: dict[str, SampleRow]  # por ruta
    labels: dict[LabelKey, LabelRow]
    # {ruta: {etiqueta de la muestra: reglas que la detectan ahí}}, solo con alguna regla.
    detected: dict[str, dict[LabelKey, frozenset[str]]]

    @cached_property
    def excluded_ids(self) -> frozenset[str]:
        return frozenset(x.rule_id for x in self.excluded)

    @property
    def provisional(self) -> bool:
        """Mismo criterio que `report.is_provisional`."""
        return self.engine != TOY_ENGINE and self.labels_status != "frozen"


def _short(value: object) -> str:
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


# Lectores de valores: `where` dice dónde está el valor, para el mensaje de error.
def _obj(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{where} debe ser un objeto")
    return value


def _list(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"{where} debe ser una lista")
    return value


def _get(obj: Mapping[str, Any], key: str, where: str) -> Any:
    if key not in obj:
        raise ValueError(f"falta la clave {key!r} en {where}")
    return obj[key]


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{where} debe ser un texto")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{where} tiene un sustituto Unicode suelto") from None
    return value


def _name(value: Any, where: str) -> str:
    """Texto que identifica algo: no puede estar vacío ni ser solo espacios."""
    if not _text(value, where).strip():
        raise ValueError(f"{where} está vacío")
    return str(value)


def _opt_text(value: Any, where: str) -> str | None:
    return None if value is None else _text(value, where)


def _bool(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{where} debe ser true o false")
    return value


def _count(value: Any, where: str) -> int:
    # `bool` es subclase de `int`; 2**53 es el mayor entero que cualquier lector JSON conserva.
    if type(value) is not int or not 0 <= value <= 2**53:
        raise ValueError(f"{where} debe ser un entero no negativo")
    return value


def _matching(value: Any, pattern: re.Pattern[str], where: str) -> str:
    text = _text(value, where)
    if not pattern.fullmatch(text):
        raise ValueError(f"{where} tiene un formato no válido: {_short(text)}")
    return text


def _unique(items: list[str], where: str) -> list[str]:
    repeated = [k for k, n in Counter(items).items() if n > 1]
    if repeated:
        raise ValueError(f"{where} repite {_short(repeated[0])}")
    return items


def _names(value: Any, where: str) -> list[str]:
    return _unique([_text(v, where) for v in _list(value, where)], where)


def _labels_of(value: Any, kind: str, where: str) -> tuple[str, ...]:
    items = [_matching(v, _LABEL_FORMATS[kind], where) for v in _list(value, where)]
    return tuple(sorted(_unique(items, where)))


def _reject_constant(value: str) -> Any:
    raise ValueError(f"constante no válida en JSON: {value}")


def load_report(path: Path) -> ReportData:
    """Lee y valida un informe. Entrada no válida: `ValueError` con el nombre del fichero."""
    name = path.name
    if path.exists() and not path.is_file():  # un directorio, una tubería, un dispositivo
        raise ValueError(f"{name}: no es un fichero normal")
    with path.open("rb") as fh:
        raw = fh.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError(f"{name}: demasiado grande (máximo {MAX_REPORT_BYTES} bytes)")
    try:
        data = json.loads(
            raw.decode("utf-8"), object_pairs_hook=no_duplicates, parse_constant=_reject_constant
        )
        return _parse(data, hashlib.sha256(raw).hexdigest())
    except RecursionError:  # decisión 39: entrada no válida (salida 2), no un fallo interno
        raise ValueError(f"{name}: JSON demasiado anidado") from None
    except ValueError as exc:
        text = str(exc)
        if len(text) > _MAX_MESSAGE:
            text = text[:_MAX_MESSAGE] + "..."
        raise ValueError(f"{name}: {text}") from None


def _parse(data: Any, digest: str) -> ReportData:
    root = _obj(data, "el informe")
    schema = _matching(_get(root, "schema_version", "el informe"), _SCHEMA, "schema_version")
    if schema.split(".")[0] != SCHEMA_MAJOR:
        raise ValueError(f"esquema {schema} no admitido (solo {SCHEMA_MAJOR}.x)")
    tool = _obj(_get(root, "tool", "el informe"), "tool")
    inputs = _obj(_get(root, "inputs", "el informe"), "inputs")

    def read(key: str, parse: Callable[[Any, str], Any]) -> Any:
        return parse(_get(inputs, key, "inputs"), f"inputs.{key}")

    def sha(value: Any, where: str) -> str:
        return _matching(value, _SHA256, where)

    status = read("labels_status", _opt_text)
    if status not in (None, "draft", "frozen"):
        raise ValueError(f"inputs.labels_status desconocido: {_short(status)}")
    labels_used: bool = read("labels_file_used", _bool)
    labels_digest = inputs.get("labels_digest_sha256")
    if labels_used != (status is not None) or labels_used != (labels_digest is not None):
        raise ValueError("inputs.labels_* se contradicen (fichero de etiquetas usado o no)")

    rules = _rules(_get(root, "rules", "el informe"))
    excluded = _excluded(inputs.get("rules_excluded"))
    samples = _samples(_get(root, "samples", "el informe"), rules)
    labels = _label_rows(_get(root, "labels", "el informe"), rules)
    for key, size in (("rules_count", len(rules)), ("samples_count", len(samples))):
        if read(key, _count) != size:
            raise ValueError(f"informe incoherente: inputs.{key} no coincide con la lista")
    detected = _detected(samples, labels)
    _check_coherence(rules, samples, labels, detected)
    return ReportData(
        digest_sha256=digest,
        schema_version=schema,
        tool_version=_name(_get(tool, "version", "tool"), "tool.version"),
        engine=_name(_get(root, "engine", "el informe"), "engine"),
        reader=_name(_get(root, "reader", "el informe"), "reader"),
        versions=_versions(inputs.get("versions")),
        rules_digest_sha256=read("rules_digest_sha256", sha),
        samples_digest_sha256=read("samples_digest_sha256", sha),
        labels_file_used=labels_used,
        labels_status=status,
        labels_digest_sha256=(
            None if labels_digest is None else sha(labels_digest, "inputs.labels_digest_sha256")
        ),
        labels_dataset_commit=_opt_text(
            inputs.get("labels_dataset_commit"), "inputs.labels_dataset_commit"
        ),
        tactic_equivalences=_equivalences(inputs.get("tactic_equivalences")),
        declared_meta=_declared_meta(inputs.get("declared_meta")),
        rules=rules,
        excluded=excluded,
        samples=samples,
        labels=labels,
        detected=detected,
    )


def _versions(value: Any) -> dict[str, str]:
    where = "inputs.versions"
    items = {} if value is None else _obj(value, where)
    return {_name(k, where): _name(v, where) for k, v in sorted(items.items())}


def _declared_meta(value: Any) -> dict[str, str]:
    where = "inputs.declared_meta"
    items = {} if value is None else _obj(value, where)
    return {k: _name(items[k], f"{where}.{k}") for k in META_KEYS if k in items}


def _equivalences(value: Any) -> dict[str, tuple[str, ...]] | None:
    if value is None:  # informes anteriores a la decisión 26
        return None
    where = "inputs.tactic_equivalences"
    return {
        _name(k, where): _labels_of(v, "tactic", where)
        for k, v in sorted(_obj(value, where).items())
    }


def _attribution(row: Mapping[str, Any], where: str) -> tuple[str | None, bool, str | None]:
    """(autor sin correos, si se quitó alguno, enlace). Faltan en los informes 2.0."""
    author, removed = clean_author(_opt_text(row.get("author"), f"{where}.author"))
    omitted = _bool(row.get("author_email_omitted", False), f"{where}.author_email_omitted")
    url = row.get("url")
    if url is not None:
        url = _matching(url, _RULE_URL, f"{where}.url")
    return author, omitted or removed, url


def _source(row: Mapping[str, Any], where: str) -> str | None:
    value = row.get("source")
    return None if value is None else _name(value, f"{where}.source")


def _rules(value: Any) -> dict[str, Rule]:
    out: dict[str, Rule] = {}
    for n, item in enumerate(_list(value, "rules")):
        where = f"rules[{n}]"
        row = _obj(item, where)
        # Vacío incluido: `run` acepta un `id: ""` en una regla de juguete.
        rule_id = _text(_get(row, "rule_id", where), f"{where}.rule_id")
        if rule_id in out:
            raise ValueError(f"rules repite {_short(rule_id)}")
        author, omitted, url = _attribution(row, where)
        labels = None
        if "techniques" in row or "tactics" in row:  # desde el esquema 2.2
            labels = _labels_of(_get(row, "techniques", where), "technique", where) + _labels_of(
                _get(row, "tactics", where), "tactic", where
            )

        def count(key: str, row: Mapping[str, Any] = row, where: str = where) -> int:
            return _count(_get(row, key, where), f"{where}.{key}")

        rule = Rule(
            rule_id=rule_id,
            source=_source(row, where),
            reason=None,
            title=_text(_get(row, "title", where), f"{where}.title"),
            author=author,
            author_email_omitted=omitted,
            url=url,
            labels=labels,
            hits=count("hits"),
            off_target=count("off_target"),
            unscored=count("unscored"),
            fired_samples=count("fired_samples"),
            off_target_opportunities=count("off_target_opportunities"),
        )
        if (
            rule.hits + rule.off_target + rule.unscored != rule.fired_samples
            or rule.off_target > rule.off_target_opportunities
        ):
            raise ValueError(f"informe incoherente: las cifras de {where} no cuadran")
        out[rule_id] = rule
    return out


def _excluded(value: Any) -> tuple[Rule, ...]:
    if value is None:  # motor sin exclusiones
        return ()
    where = "inputs.rules_excluded"
    out = []
    for n, item in enumerate(_list(_get(_obj(value, where), "rules", where), f"{where}.rules")):
        at = f"{where}.rules[{n}]"
        row = _obj(item, at)
        author, omitted, url = _attribution(row, at)
        out.append(
            Rule(
                rule_id=_text(_get(row, "rule_id", at), f"{at}.rule_id"),
                source=_source(row, at),
                reason=_name(_get(row, "reason", at), f"{at}.reason"),
                title=None,
                author=author,
                author_email_omitted=omitted,
                url=url,
            )
        )
    return tuple(out)


def _samples(value: Any, rules: Mapping[str, Rule]) -> dict[str, SampleRow]:
    out: dict[str, SampleRow] = {}
    for n, item in enumerate(_list(value, "samples")):
        where = f"samples[{n}]"
        row = _obj(item, where)
        path = _name(_get(row, "path", where), f"{where}.path")
        if path in out:
            raise ValueError(f"samples repite {_short(path)}")
        fired = _obj(_get(row, "fired_rules", where), f"{where}.fired_rules")
        for rule_id, events in fired.items():
            if rule_id not in rules:
                raise ValueError(f"{where} cita una regla que no está en rules: {_short(rule_id)}")
            if _count(events, f"{where}.fired_rules") == 0:
                raise ValueError(f"{where}.fired_rules tiene una regla con 0 eventos")
        error = _opt_text(_get(row, "error", where), f"{where}.error")
        out[path] = SampleRow(
            path=path,
            techniques=_labels_of(_get(row, "techniques", where), "technique", where),
            tactics=_labels_of(_get(row, "tactics", where), "tactic", where),
            events=_count(_get(row, "events", where), f"{where}.events"),
            records_skipped=_count(row.get("records_skipped", 0), f"{where}.records_skipped"),
            fired=frozenset(fired) if error is None else frozenset(),
            error=error,
        )
    return dict(sorted(out.items()))


def _label_rows(value: Any, rules: Mapping[str, Rule]) -> dict[LabelKey, LabelRow]:
    out: dict[LabelKey, LabelRow] = {}
    for n, item in enumerate(_list(value, "labels")):
        where = f"labels[{n}]"
        row = _obj(item, where)
        kind = _text(_get(row, "kind", where), f"{where}.kind")
        if kind not in KINDS:
            raise ValueError(f"{where}.kind desconocido: {_short(kind)}")
        label = _matching(_get(row, "label", where), _LABEL_FORMATS[kind], f"{where}.label")
        if (kind, label) in out:
            raise ValueError(f"labels repite {_short(label)}")
        detecting = _names(_get(row, "detecting_rules", where), f"{where}.detecting_rules")
        unknown = [r for r in detecting if r not in rules]
        if unknown:
            raise ValueError(f"{where} cita una regla que no está en rules: {_short(unknown[0])}")

        def count(key: str, row: Mapping[str, Any] = row, where: str = where) -> int:
            return _count(_get(row, key, where), f"{where}.{key}")

        out[kind, label] = LabelRow(
            samples=count("samples"),
            samples_errored=count("samples_errored"),
            samples_detected=count("samples_detected"),
            rules_available=count("rules_available"),
            detecting_rules=frozenset(detecting),
        )
    return out


def _detected(
    samples: Mapping[str, SampleRow], labels: Mapping[LabelKey, LabelRow]
) -> dict[str, dict[LabelKey, frozenset[str]]]:
    """Qué reglas detectan cada etiqueta en cada muestra, sin necesitar las etiquetas de la regla.

    Una regla da crédito a la etiqueta L en una muestra si dispara, declara L y es comparable con
    la muestra (`metrics._label_metrics`). `detecting_rules` de L son reglas que declaran L; si la
    muestra tiene técnicas, manda la técnica, así que para una táctica se exige además que la
    regla detecte alguna de las técnicas de esa muestra. Vale para todo el esquema 2.x.
    """
    out: dict[str, dict[LabelKey, frozenset[str]]] = {}
    chars = 0
    for path, s in samples.items():
        longest = max((len(r) for r in s.fired), default=0)
        for k in s.keys:
            if k in labels and (n := min(len(s.fired), len(labels[k].detecting_rules))):
                chars += len(path) + n * (_ROW_CHARS + longest)
        if chars > MAX_DETECTION_CHARS:
            raise ValueError(
                "demasiadas detecciones: muestras x etiquetas x reglas pasa de "
                f"{MAX_DETECTION_CHARS} caracteres"
            )
        hits = {k: s.fired & labels[k].detecting_rules for k in s.keys if k in labels}
        if s.techniques:
            by_technique = frozenset[str]().union(
                *(ids for (kind, _), ids in hits.items() if kind == "technique")
            )
            hits = {k: ids & by_technique for k, ids in hits.items()}
        hits = {k: ids for k, ids in hits.items() if ids}
        if hits:
            out[path] = hits
    return out


def _check_coherence(
    rules: Mapping[str, Rule],
    samples: Mapping[str, SampleRow],
    labels: Mapping[LabelKey, LabelRow],
    detected: Mapping[str, Mapping[LabelKey, frozenset[str]]],
) -> None:
    """Las cifras publicadas deben salir de las listas: si no, la comparación mentiría."""
    total: Counter[LabelKey] = Counter()
    errored: Counter[LabelKey] = Counter()
    found: Counter[LabelKey] = Counter()
    credited: dict[LabelKey, set[str]] = {}
    fired: Counter[str] = Counter()
    hits: Counter[str] = Counter()
    for path, s in samples.items():
        total.update(s.keys)
        fired.update(s.fired)
        if s.error is not None:
            errored.update(s.keys)
        by_label = detected.get(path, {})
        found.update(by_label.keys())
        for key, ids in by_label.items():
            credited.setdefault(key, set()).update(ids)
        hits.update(frozenset[str]().union(*by_label.values()))
    if set(total) != set(labels):
        raise ValueError("informe incoherente: labels no coincide con las etiquetas de samples")
    for key, row in labels.items():
        if (row.samples, row.samples_errored, row.samples_detected) != (
            total[key],
            errored[key],
            found[key],
        ) or row.detecting_rules != credited.get(key, set()):
            raise ValueError(f"informe incoherente: la etiqueta {key[1]} no cuadra con samples")
    for rule in rules.values():
        if rule.fired_samples != fired[rule.rule_id] or rule.hits != hits[rule.rule_id]:
            raise ValueError(
                f"informe incoherente: la regla {_short(rule.rule_id)} no cuadra con samples"
            )
