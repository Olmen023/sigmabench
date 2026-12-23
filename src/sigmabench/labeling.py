"""Etiquetado de muestras a partir de la ruta (y, opcionalmente, un fichero lateral).

Qué se deduce de la ruta:
- Tácticas, si un directorio se llama como una táctica de ATT&CK Enterprise
  (`Defense Evasion` -> `defense-evasion`).
- IDs de técnica ATT&CK (`T1059`, `T1059.001`) presentes en los directorios. Los del nombre del
  fichero solo si ningún directorio da una táctica.

EVTX-ATTACK-SAMPLES organiza por táctica y casi nunca lleva IDs de técnica en las rutas (3 de
sus 278 ficheros `.evtx`, en el nombre y bajo carpeta de táctica, así que no se usan), de modo que
con ese conjunto la ruta sola da etiquetas de táctica. Las de técnica se aportan con un fichero
lateral JSON (`--labels`, nombrado `<algo>.labels.json`), que sustituye a las etiquetas por ruta.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from sigmabench.files import walk_files
from sigmabench.models import RuleInfo, Sample

TACTICS: frozenset[str] = frozenset(
    {
        "reconnaissance",
        "resource-development",
        "initial-access",
        "execution",
        "persistence",
        "privilege-escalation",
        "defense-evasion",
        # División de Defense Evasion en ATT&CK, usada por SigmaHQ r2026-07-01 (decisión 26).
        "stealth",
        "defense-impairment",
        "credential-access",
        "discovery",
        "lateral-movement",
        "collection",
        "command-and-control",
        "exfiltration",
        "impact",
    }
)

# Único sitio donde se declaran tácticas equivalentes (decisión 26). Cada par vale en los dos
# sentidos; la equivalencia NO es transitiva: `stealth` y `defense-impairment` no casan entre sí.
_TACTIC_EQUIVALENT_PAIRS: tuple[tuple[str, str], ...] = (
    ("defense-evasion", "stealth"),
    ("defense-evasion", "defense-impairment"),
)


def _symmetric(pairs: Iterable[tuple[str, str]]) -> dict[str, frozenset[str]]:
    out: dict[str, set[str]] = {}
    for a, b in pairs:
        out.setdefault(a, set()).add(b)
        out.setdefault(b, set()).add(a)
    return {k: frozenset(v) for k, v in sorted(out.items())}


TACTIC_EQUIVALENCES: dict[str, frozenset[str]] = _symmetric(_TACTIC_EQUIVALENT_PAIRS)


def tactics_match(a: str, b: str) -> bool:
    """Igual, o equivalentes según `TACTIC_EQUIVALENCES`. Toda comparación de tácticas pasa aquí."""
    return a == b or b in TACTIC_EQUIVALENCES.get(a, frozenset())


# Ni pegado a letras o dígitos, ni el padre de un sufijo más largo (`.0011`, `.001abc`).
_TECH_IN_PATH = re.compile(
    r"(?<![A-Za-z0-9])[Tt](\d{4})(?:\.(\d{3}))?(?![A-Za-z0-9]|\.\d{3}[A-Za-z0-9])"
)
_TECH_EXACT = re.compile(r"^[Tt](\d{4})(?:\.(\d{3}))?$")


def normalize_technique(value: str) -> str | None:
    """'t1059.001' -> 'T1059.001'; None si no es un ID de técnica válido."""
    m = _TECH_EXACT.match(value.strip())
    if not m:
        return None
    return f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else "")


def normalize_tactic(value: str) -> str | None:
    """'Defense Evasion' / 'defense-evasion' -> 'defense-evasion'; None si no es táctica."""
    slug = re.sub(r"[\s_]+", "-", value.strip().lower())
    return slug if slug in TACTICS else None


def labels_from_path(rel_path: str) -> tuple[frozenset[str], frozenset[str]]:
    """Devuelve (técnicas, tácticas) deducidas de una ruta relativa con separador '/'."""
    parts = PurePosixPath(rel_path).parts
    tactics = frozenset(t for part in parts if (t := normalize_tactic(part)))
    # Con táctica en algún directorio, un ID en el nombre del fichero no etiqueta la muestra.
    if any(normalize_tactic(part) for part in parts[:-1]):
        parts = parts[:-1]
    techniques = frozenset(
        f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else "")
        for part in parts
        for m in _TECH_IN_PATH.finditer(part)
    )
    return techniques, tactics


SIDECAR_FORMAT = "sigmabench-labels/1"
SIDECAR_STATUSES: frozenset[str] = frozenset({"draft", "frozen"})
_COMMIT = re.compile(r"[0-9a-fA-F]{40}")


@dataclass(frozen=True)
class Sidecar:
    """Fichero lateral de etiquetas ya validado.

    `labels` usa rutas relativas con '/'. `digest_sha256` se calcula sobre los bytes crudos del
    fichero, así que cualquier cambio (incluso de espacios) cambia la huella.
    """

    labels: dict[str, frozenset[str]]
    status: str  # "draft" | "frozen"
    dataset_name: str
    dataset_commit: str
    digest_sha256: str


def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """`object_pairs_hook` que rechaza claves repetidas (por defecto gana la última)."""
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"clave duplicada {key!r}")
        out[key] = value
    return out


def load_sidecar(path: Path) -> Sidecar:
    """Lee un fichero lateral `<algo>.labels.json`.

    Formato:
    `{"format": "sigmabench-labels/1", "dataset": {"name": "...", "commit": "<40 hex>"},
    "status": "draft"|"frozen", "labels": {"ruta/relativa": ["T1059.001", "execution"]}}`.

    Formato o estado desconocidos, claves repetidas (también tras normalizar `\\` a `/`), commit
    que no sea de 40 hex o una etiqueta desconocida lanzan ValueError
    (mejor fallar que ignorar un error de escritura).
    """
    raw_bytes = path.read_bytes()
    name = path.name
    try:
        data = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=no_duplicates)
    except RecursionError:  # decisión 39: entrada no válida (salida 2), no un fallo interno
        raise ValueError(f"{name}: JSON demasiado anidado") from None
    except ValueError as exc:  # UTF-8 o JSON no válidos: el mensaje debe decir qué fichero
        raise ValueError(f"{name}: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError(f"{name}: se esperaba un objeto JSON")
    if data.get("format") != SIDECAR_FORMAT:
        raise ValueError(f"{name}: formato desconocido {data.get('format')!r}")
    status = data.get("status")
    if not isinstance(status, str) or status not in SIDECAR_STATUSES:
        raise ValueError(f"{name}: estado desconocido {status!r} (draft o frozen)")
    dataset = data.get("dataset")
    if not isinstance(dataset, dict) or not isinstance(dataset.get("name"), str):
        raise ValueError(f"{name}: 'dataset' debe ser un objeto con 'name' y 'commit'")
    commit = dataset.get("commit")
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        raise ValueError(f"{name}: 'dataset.commit' debe ser un SHA de 40 caracteres hexadecimales")
    raw = data.get("labels")
    if not isinstance(raw, dict):
        raise ValueError(f"{name}: se esperaba un objeto en la clave 'labels'")
    out: dict[str, frozenset[str]] = {}
    for rel, values in raw.items():
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError(f"{name}: etiquetas de {rel!r} deben ser una lista de textos")
        for v in values:
            if normalize_technique(v) is None and normalize_tactic(v) is None:
                raise ValueError(f"{name}: etiqueta desconocida {v!r} en {rel!r}")
        key = rel.replace("\\", "/")
        if key in out:
            raise ValueError(f"{name}: clave duplicada tras normalizar separadores: {key!r}")
        out[key] = frozenset(values)
    return Sidecar(
        labels=out,
        status=status,
        dataset_name=dataset["name"],
        dataset_commit=commit.lower(),
        digest_sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )


def discover_samples(
    samples_dir: Path,
    extensions: Iterable[str],
    sidecar: Sidecar | None = None,
) -> list[Sample]:
    """Lista los ficheros con alguna de `extensions`, ordenados por ruta, con sus etiquetas.

    Sin `sidecar` las etiquetas salen de la ruta. Con `sidecar` lo SUSTITUYE por completo: una
    muestra ausente queda sin etiquetar y una lista vacía es «sin etiquetar a propósito». Una
    clave del sidecar que no case con ninguna muestra descubierta lanza ValueError.
    """
    exts = {e.lower() for e in extensions}
    root = samples_dir.resolve()
    # Orden por la ruta en texto: WindowsPath compara sin mayúsculas y daría otro orden que POSIX.
    paths = sorted(walk_files(root), key=lambda p: p.relative_to(root).as_posix())
    samples: list[Sample] = []
    for p in paths:
        if p.suffix.lower() not in exts:
            continue
        rel = p.relative_to(root).as_posix()
        if sidecar is None:
            techniques, tactics = labels_from_path(rel)
        else:
            extra = sidecar.labels.get(rel, frozenset())
            techniques = frozenset(t for v in extra if (t := normalize_technique(v)))
            tactics = frozenset(c for v in extra if (c := normalize_tactic(v)))
        samples.append(Sample(rel, p, techniques, tactics))
    if sidecar is not None:
        known = {s.rel_path for s in samples}
        orphans = sorted(k for k in sidecar.labels if k not in known)
        if orphans:
            shown = ", ".join(repr(k) for k in orphans[:10])
            more = f" (y {len(orphans) - 10} más)" if len(orphans) > 10 else ""
            raise ValueError(
                f"{len(orphans)} claves del fichero de etiquetas no casan con ninguna muestra: "
                f"{shown}{more}"
            )
    return samples


def missing_from_sidecar(samples: Iterable[Sample], sidecar: Sidecar) -> list[str]:
    """Rutas de muestras que no figuran en el sidecar (quedan sin etiquetar)."""
    return sorted(s.rel_path for s in samples if s.rel_path not in sidecar.labels)


def labels_from_sigma_tags(tags: Iterable[str]) -> tuple[frozenset[str], frozenset[str]]:
    """Etiquetas `attack.t1059.001` / `attack.execution` de una regla -> (técnicas, tácticas).

    Ignora el resto (`attack.g0001`, `attack.s0001`, `cve.*`...).
    """
    techniques: set[str] = set()
    tactics: set[str] = set()
    for tag in tags:
        low = tag.strip().lower()
        if not low.startswith("attack."):
            continue
        body = low[len("attack.") :]
        tech = normalize_technique(body)
        if tech:
            techniques.add(tech)
            continue
        tactic = normalize_tactic(body)
        if tactic:
            tactics.add(tactic)
    return frozenset(techniques), frozenset(tactics)


def techniques_match(a: str, b: str) -> bool:
    """Igual, o una es la técnica padre de la otra. Dos subtécnicas distintas no casan."""
    return a == b or a.startswith(b + ".") or b.startswith(a + ".")


def rule_matches_sample(rule: RuleInfo, sample: Sample) -> bool | None:
    """¿La etiqueta de la regla corresponde a la de la muestra?

    True/False si son comparables; None si la regla no tiene etiquetas al nivel que tiene la
    muestra (no se puede puntuar). Si la muestra tiene técnicas se compara solo por técnica;
    si solo tiene tácticas, por táctica (con la tabla de equivalencias, `tactics_match`).
    """
    if sample.techniques:
        if not rule.techniques:
            return None
        return any(techniques_match(r, s) for r in rule.techniques for s in sample.techniques)
    if sample.tactics:
        if not rule.tactics:
            return None
        return any(tactics_match(r, s) for r in rule.tactics for s in sample.tactics)
    return None
