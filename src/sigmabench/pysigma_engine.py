"""Motor de reglas sobre el AST de pySigma (decisiones 3, 18, 19, 20, 24, 28 y 29).

Carga cada regla Sigma con pySigma, la transforma con dos variantes de pipeline y compila cada
variante a funciones propias (`sigma_eval`):

- A = `sysmon_pipeline()` + `windows_logsource_pipeline()` (Sysmon y canales nativos de
  Windows por servicio: security, system...);
- B = `windows_audit_pipeline()` + `windows_logsource_pipeline()` (auditoría de Windows: 4688,
  4657). B solo existe si el pipeline de auditoría cambió el logsource de la regla; si no lo
  cambió, B se descarta sin más (no es un fallo).

Fallos por variante, simétricos (decisiones 28 y 29): si una variante falla al aplicar su
pipeline o al compilarse (`SigmaError`, `Unsupported` o una excepción inesperada) y la otra es
válida, la regla se evalúa solo con la otra y queda en `variant_a_failed` o `variant_b_failed`,
con el tipo de error y el motivo. Si no queda ninguna variante evaluable, la regla se excluye con
el motivo de A, si A falló; si no, con `error_pipeline`.

Una regla dispara en un evento si casa alguna variante (sin contar doble). El prefiltro de la
decisión 24 saca de cada variante las condiciones `Channel`/`EventID` que añadió el pipeline,
agrupa las variantes por esa condición y la evalúa una vez por evento y grupo.

Lo que no se puede evaluar con fidelidad (keywords, modificadores desconocidos, correlaciones...)
no aborta: la regla queda en `excluded` con un motivo.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionFieldEqualsValueExpression,
    ConditionIdentifier,
    ConditionOR,
)
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaError
from sigma.pipelines.sysmon.sysmon import sysmon_pipeline
from sigma.pipelines.windows.windows import (
    windows_audit_pipeline,
    windows_logsource_pipeline,
)
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule, SigmaStatus

from sigmabench.files import walk_files
from sigmabench.labeling import labels_from_sigma_tags
from sigmabench.models import Event, ExcludedRule, RuleInfo, VariantFailure, clean_author
from sigmabench.sigma_eval import (
    NO_SOPORTADO,
    Predicate,
    Unsupported,
    all_of,
    compile_condition,
    flatten_and,
    node_key,
)

# Motivos de exclusión (códigos estables; el detalle va aparte).
PRODUCTO_NO_WINDOWS: Final = "producto_no_windows"
ERROR_PARSEO: Final = "error_parseo"
CORRELACION_AGREGACION: Final = "correlacion_agregacion"
STATUS_DEPRECATED: Final = "status_deprecated"
STATUS_UNSUPPORTED: Final = "status_unsupported"
SIN_ID: Final = "sin_id"
ID_DUPLICADO: Final = "id_duplicado"
LOGSOURCE_SIN_MAPEO: Final = "logsource_sin_mapeo"
ERROR_PIPELINE: Final = "error_pipeline"
FILTRO: Final = "filtro"  # documento de filtro de Sigma (`filter:`), no es una regla
# Además, los de `sigma_eval.Unsupported`: no_soportado, keywords, placeholder, regex_invalido.

VARIANT_A: Final = "A"
VARIANT_B: Final = "B"
_SUFFIXES: Final = frozenset({".yml", ".yaml"})
_GUARD_FIELDS: Final = frozenset({"Channel", "EventID"})
_PATH_LIKE: Final = re.compile(r"[A-Za-z]:\\[^\s'\"]*")
_UNKNOWN_MODIFIER: Final = re.compile(r"Unknown modifier '?([^']*)'?")
# Canales que pySigma nombra mal -> los que registra Windows (`wevtutil el`; decisión 50). Se
# sustituye por el nombre erróneo: si pySigma lo corrige, la entrada deja de actuar.
_HYPER_V: Final = "Microsoft-Windows-Hyper-V-Worker"
_CHANNEL_FIXES: Final[Mapping[str, tuple[str, ...]]] = {
    "Microsoft-Windows-DNS Client Events/Operational": (
        "Microsoft-Windows-DNS-Client/Operational",
    ),
    "Microsoft-Windows-Security-Mitigations/Kernel Mode": (
        "Microsoft-Windows-Security-Mitigations/KernelMode",
    ),
    "Microsoft-Windows-Security-Mitigations/User Mode": (
        "Microsoft-Windows-Security-Mitigations/UserMode",
    ),
    "Microsoft-Windows-VHDMP/Operational": ("Microsoft-Windows-VHDMP-Operational",),
    _HYPER_V: tuple(
        f"{_HYPER_V}-{n}" for n in ("Admin", "Analytic", "Operational", "VDev-Analytic")
    ),
    "Microsoft-Windows-Kernel-EventTracing": (
        "Microsoft-Windows-Kernel-EventTracing/Admin",
        "Microsoft-Windows-Kernel-EventTracing/Analytic",
    ),
}


__all__ = ["ExcludedRule", "PySigmaEngine"]


@dataclass
class _Variant:
    name: str
    guard_key: str
    guard: Predicate
    body: Predicate


@dataclass(frozen=True)
class _Failure:
    error_type: str
    reason: str
    detail: str


@dataclass
class _Group:
    guard: Predicate
    entries: list[tuple[str, str, Predicate]] = field(
        default_factory=list
    )  # (id, variante, cuerpo)


def _brief(exc: BaseException) -> str:
    first = (str(exc).strip().splitlines() or [""])[0]
    return f"{type(exc).__name__}: {_PATH_LIKE.sub('<ruta>', first)[:160]}"


def _author(item: Any) -> tuple[str | None, bool]:
    """Campo `author` sin correos (decisiones 31 y 34) y si se quitó alguno."""
    value = getattr(item, "author", None)
    if isinstance(value, (list, tuple)):  # algún YAML trae `author` como lista
        value = ", ".join(str(v) for v in value)
    return clean_author(None if value is None else str(value))


def _classify(exc: BaseException) -> tuple[str, str]:
    """Código y detalle de una excepción de pySigma al cargar o parsear una regla."""
    message = str(exc)
    if "pipe syntax" in message:
        return CORRELACION_AGREGACION, "condición con agregación (sintaxis |)"
    m = _UNKNOWN_MODIFIER.search(message)
    if m:
        return NO_SOPORTADO, f"modificador desconocido {m.group(1)!r}"
    return ERROR_PARSEO, _brief(exc)


def _logsource_pipeline() -> ProcessingPipeline:
    """`windows_logsource_pipeline()` con los canales de `_CHANNEL_FIXES` (solo en esta copia)."""
    pipeline = windows_logsource_pipeline()
    for item in pipeline.items:
        conditions: dict[str, Any] = getattr(item.transformation, "conditions", {})
        if "Channel" in conditions:
            value = conditions["Channel"]
            names = value if isinstance(value, list) else [value]
            conditions["Channel"] = [c for n in names for c in _CHANNEL_FIXES.get(n, (n,))]
    return pipeline


def _pipelines() -> dict[str, list[ProcessingPipeline]]:
    return {
        VARIANT_A: [sysmon_pipeline(), _logsource_pipeline()],
        VARIANT_B: [windows_audit_pipeline(), _logsource_pipeline()],
    }


def _uses_channel(node: Any) -> bool:
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return bool(node.field == "Channel")
    return any(_uses_channel(arg) for arg in getattr(node, "args", ()))


def _compile_own(node: Any) -> Predicate:
    """Condición propia de la regla: su `Channel` es `EventData.Channel` si el evento lo trae.

    Es el registro borrado del evento System 104, que choca con el `Channel` de System.
    """
    predicate = compile_condition(node)
    if not _uses_channel(node):
        return predicate

    def on_logged_channel(event: Event) -> bool:
        if "EventData.Channel" in event:
            event = {**event, "Channel": event["EventData.Channel"]}
        return predicate(event)

    return on_logged_channel


def _guard_fields(node: Any) -> set[str] | None:
    """Campos de una hoja o de un OR de hojas; None si el nodo es otra cosa."""
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return {node.field}
    if isinstance(node, ConditionOR):
        fields: set[str] = set()
        for arg in node.args:
            sub = _guard_fields(arg)
            if sub is None:
                return None
            fields |= sub
        return fields
    return None


def _added_by_pipeline(node: Any, added: set[str]) -> bool:
    """¿El nodo viene de una detección que añadió un pipeline (`_cond_...`)?"""
    for ancestor in (node, *node.parent_chain()):
        if isinstance(ancestor, ConditionIdentifier):
            return ancestor.identifier in added
    return False


def _build_variant(name: str, rule: SigmaRule, added: set[str]) -> _Variant:
    keys: list[str] = []
    guard_preds: list[Predicate] = []
    bodies: list[Predicate] = []
    for condition in rule.detection.parsed_condition:
        tree = condition.parse()
        if tree is None:
            raise Unsupported(NO_SOPORTADO, "detección vacía")
        guard_nodes: list[Any] = []
        body_nodes: list[Any] = []
        for node in flatten_and(tree):
            fields = _guard_fields(node)
            if fields and fields <= _GUARD_FIELDS and _added_by_pipeline(node, added):
                guard_nodes.append(node)
            else:
                body_nodes.append(node)
        keys.append(repr(sorted(node_key(n) for n in guard_nodes)))
        guard_preds.append(all_of([compile_condition(n) for n in guard_nodes]))
        bodies.append(all_of([_compile_own(n) for n in body_nodes]))
    if len(set(keys)) != 1:
        raise Unsupported(NO_SOPORTADO, "condiciones con distinto logsource")
    body = bodies[0]
    if len(bodies) > 1:
        ps = tuple(bodies)
        body = lambda event: any(p(event) for p in ps)  # noqa: E731
    return _Variant(name, keys[0], guard_preds[0], body)


class PySigmaEngine:
    """Implementa `RuleEngine` con el evaluador propio sobre el AST de pySigma."""

    name: str = "pysigma-ast"

    def __init__(self) -> None:
        self.excluded: list[ExcludedRule] = []
        self.rules_with_variant_b: int = 0
        # Reglas evaluadas solo con B porque falló A, y viceversa (decisiones 28 y 29).
        self.variant_a_failed: list[VariantFailure] = []
        self.variant_b_failed: list[VariantFailure] = []
        # {variante: {rule_id: eventos}} del último `match`.
        self.last_variant_hits: dict[str, dict[str, int]] = {}
        # Cuerpos de regla evaluados en el último `match` (mide el ahorro del prefiltro).
        self.last_body_evaluations: int = 0
        self._groups: dict[str, _Group] = {}
        self._full: list[tuple[str, str, Predicate]] = []

    # --- carga -------------------------------------------------------------------------

    def load_rules(self, rules_dir: Path) -> Sequence[RuleInfo]:
        root = rules_dir.resolve()
        self.excluded = []
        self.rules_with_variant_b = 0
        self.variant_a_failed = []
        self.variant_b_failed = []
        self._groups = {}
        self._full = []
        infos: list[RuleInfo] = []
        seen: dict[str, str] = {}  # id -> fuente de la regla evaluada
        pipelines = _pipelines()
        paths = sorted(
            (p for p in walk_files(root) if p.suffix.lower() in _SUFFIXES),
            key=lambda p: p.relative_to(root).as_posix(),
        )
        for path in paths:
            rel = path.relative_to(root).as_posix()
            try:
                collection = SigmaCollection.from_yaml(
                    path.read_text(encoding="utf-8"),
                    collect_errors=True,
                    collect_filters=True,
                    resolve_references=False,
                )
            except Exception as exc:  # una regla ilegible no aborta la carga (decisión 18)
                self._exclude(rel, rel, ERROR_PARSEO, _brief(exc))
                continue
            rules = list(collection.rules)
            nested = sum(len(r.errors) for r in (*rules, *collection.filters))
            if len(collection.errors) > nested or not (rules or collection.filters):
                detail = _brief(collection.errors[0]) if collection.errors else "sin reglas"
                self._exclude(rel, rel, ERROR_PARSEO, detail)
            for f in collection.filters:
                label = str(f.id) if f.id is not None else rel
                self._exclude(
                    label, rel, FILTRO, "documento de filtro, no es una regla", _author(f)
                )
            for rule in rules:
                self._load_rule(rule, rel, pipelines, seen, infos)
        for group in self._groups.values():
            group.entries.sort(key=lambda e: (e[0], e[1]))
        self.variant_a_failed.sort(key=lambda f: f.rule_id)
        self.variant_b_failed.sort(key=lambda f: f.rule_id)
        return infos

    def _exclude(
        self,
        rule_id: str,
        source: str,
        reason: str,
        detail: str = "",
        author: tuple[str | None, bool] = (None, False),
    ) -> None:
        self.excluded.append(ExcludedRule(rule_id, source, reason, detail, *author))

    def _load_rule(
        self,
        rule: SigmaRule | SigmaCorrelationRule,
        rel: str,
        pipelines: dict[str, list[ProcessingPipeline]],
        seen: dict[str, str],
        infos: list[RuleInfo],
    ) -> None:
        rid = str(rule.id) if rule.id is not None else None
        label = rid or rel
        author = _author(rule)
        if isinstance(rule, SigmaCorrelationRule):
            self._exclude(label, rel, CORRELACION_AGREGACION, "regla de correlación", author)
            return
        product = (rule.logsource.product or "").lower()
        if product and product != "windows":
            self._exclude(label, rel, PRODUCTO_NO_WINDOWS, f"producto {product}", author)
            return
        # Un `status` fuera de la lista deja el valor en bruto (str, int...) y el error en
        # `rule.errors`: sin esta guarda, `.name` abortaba la carga de todo el directorio.
        status = rule.status.name.lower() if isinstance(rule.status, SigmaStatus) else None
        if status in ("deprecated", "unsupported"):
            self._exclude(label, rel, f"status_{status}", "", author)
            return
        if rule.errors:
            reason, detail = _classify(rule.errors[0])
            self._exclude(label, rel, reason, detail, author)
            return
        if not product:
            self._exclude(label, rel, PRODUCTO_NO_WINDOWS, "producto ausente", author)
            return
        if rid is None:
            self._exclude(label, rel, SIN_ID, "la regla no tiene id", author)
            return
        variants, failures = self._variants(rule, pipelines)
        if not variants:
            # Decisión 29: sin variante evaluable, el motivo de A si A falló; si solo falló B,
            # error_pipeline; si no falló ninguna, ningún pipeline mapeó el logsource.
            a = failures.get(VARIANT_A)
            if a is not None and a.reason != ERROR_PIPELINE:
                self._exclude(rid, rel, a.reason, a.detail, author)
            elif failures:
                detail = "; ".join(f"{n}: {f.detail}" for n, f in failures.items())
                self._exclude(rid, rel, ERROR_PIPELINE, detail, author)
            else:
                self._exclude(
                    rid, rel, LOGSOURCE_SIN_MAPEO, "ningún pipeline añade Channel/EventID", author
                )
            return
        if rid in seen:
            self._exclude(rid, rel, ID_DUPLICADO, f"ya usado por {seen[rid]}", author)
            return
        seen[rid] = rel
        # Decisiones 28 y 29: evaluada con la otra variante, en modo degradado y visible.
        for name, target in (
            (VARIANT_A, self.variant_a_failed),
            (VARIANT_B, self.variant_b_failed),
        ):
            if name in failures:
                f = failures[name]
                target.append(VariantFailure(rid, f.error_type, f.reason, f.detail))
        techniques, tactics = labels_from_sigma_tags(str(t) for t in rule.tags)
        infos.append(
            RuleInfo(
                rule_id=rid,
                title=rule.title,
                techniques=techniques,
                tactics=tactics,
                source=rel,
                status=status,
                level=rule.level.name.lower() if rule.level is not None else None,
                origin=rel.split("/", 1)[0] if "/" in rel else ".",
                variants=tuple(v.name for v in variants),
                author=author[0],
                author_email_omitted=author[1],
            )
        )
        if any(v.name == VARIANT_B for v in variants):
            self.rules_with_variant_b += 1
        for v in variants:
            group = self._groups.setdefault(v.guard_key, _Group(v.guard))
            group.entries.append((rid, v.name, v.body))
            self._full.append((rid, v.name, _conjunction(v.guard, v.body)))

    def _variants(
        self, rule: SigmaRule, pipelines: dict[str, list[ProcessingPipeline]]
    ) -> tuple[list[_Variant], dict[str, _Failure]]:
        """Variantes con mapeo de logsource y las que fallaron ({variante: fallo})."""
        original = set(rule.detection.detections)
        built: list[_Variant] = []
        failures: dict[str, _Failure] = {}
        for name, chain in pipelines.items():
            # Ninguna excepción del pipeline aborta la carga (decisión 18): cuenta como fallo de
            # esta variante (decisiones 28 y 29).
            try:
                work = copy.deepcopy(rule)
                for pipeline in chain:
                    pipeline.apply(work)
            except Exception as exc:
                failures[name] = _Failure(type(exc).__name__, ERROR_PIPELINE, _brief(exc))
                continue
            if name == VARIANT_B and not any(
                i.endswith("_logsource") for i in chain[0].applied_ids
            ):
                continue  # el pipeline de auditoría no transformó la regla: se descarta B
            try:
                variant = _build_variant(name, work, set(work.detection.detections) - original)
            except Unsupported as exc:  # no soportado en esta variante: fallo de la variante
                failures[name] = _Failure(type(exc).__name__, exc.reason, exc.detail)
                continue
            except SigmaError as exc:
                reason, detail = _classify(exc)
                failures[name] = _Failure(type(exc).__name__, reason, detail)
                continue
            except Exception as exc:  # fallo inesperado al compilar
                failures[name] = _Failure(type(exc).__name__, ERROR_PIPELINE, _brief(exc))
                continue
            if variant.guard_key != repr([]):
                built.append(variant)
        return built, failures

    # --- evaluación --------------------------------------------------------------------

    def match(self, events: Iterable[Event], *, prefilter: bool = True) -> Mapping[str, int]:
        """{rule_id: nº de eventos que disparan}; `prefilter=False` evalúa cada variante entera."""
        counts: dict[str, int] = {}
        hits: dict[str, dict[str, int]] = {VARIANT_A: {}, VARIANT_B: {}}
        evaluated = 0
        if prefilter:
            groups = [(g.guard, g.entries) for g in self._groups.values()]
            for event in events:
                fired: set[str] | None = None
                for guard, entries in groups:
                    if not guard(event):
                        continue
                    evaluated += len(entries)
                    for rid, variant, body in entries:
                        if body(event):
                            by_rule = hits[variant]
                            by_rule[rid] = by_rule.get(rid, 0) + 1
                            if fired is None:
                                fired = set()
                            fired.add(rid)
                if fired:
                    for rid in fired:
                        counts[rid] = counts.get(rid, 0) + 1
        else:
            full = self._full
            for event in events:
                fired = None
                for rid, variant, pred in full:
                    evaluated += 1
                    if pred(event):
                        by_rule = hits[variant]
                        by_rule[rid] = by_rule.get(rid, 0) + 1
                        if fired is None:
                            fired = set()
                        fired.add(rid)
                if fired:
                    for rid in fired:
                        counts[rid] = counts.get(rid, 0) + 1
        self.last_body_evaluations = evaluated
        self.last_variant_hits = {v: dict(sorted(h.items())) for v, h in hits.items()}
        return dict(sorted(counts.items()))


def _conjunction(guard: Predicate, body: Predicate) -> Predicate:
    return all_of([guard, body])
