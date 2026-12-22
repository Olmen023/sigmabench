"""Informes `report.json` sintéticos y coherentes para las pruebas que los leen."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

Json = dict[str, Any]
COMMIT = "a" * 40
OTHER_RULES: Json = {"rules_digest_sha256": "2" * 64}


def _match(rule: str, label: str) -> bool:
    return rule == label or rule.startswith(label + ".") or label.startswith(rule + ".")


def _verdict(rule: Json, sample: Json) -> bool | None:
    for kind in ("techniques", "tactics"):
        if sample[kind]:
            if not rule[kind]:
                return None
            return any(_match(r, s) for r in rule[kind] for s in sample[kind])
    return None


def report(rules: Json, samples: Json, excluded: Json | None = None, **over: Any) -> Json:
    """Informe 2.2 coherente a partir de lo mínimo.

    `rules`: {id: [etiquetas]}; `samples`: {ruta: ([etiquetas], [ids que disparan])}, o
    ([etiquetas], None) si dio error; `excluded`: {id: motivo}. `over` cambia claves de la raíz o
    de `inputs`.
    """

    def split(labels: list[str]) -> Json:
        return {
            "techniques": sorted(x for x in labels if x[0] == "T"),
            "tactics": sorted(x for x in labels if x[0] != "T"),
        }

    rows = [
        {
            "path": path,
            **split(labels),
            "events": 0 if fired is None else 5,
            "records_skipped": 0,
            "fired_rules": dict.fromkeys(fired or [], 1),
            "error": "ValueError: roto" if fired is None else None,
        }
        for path, (labels, fired) in sorted(samples.items())
    ]
    rule_rows = []
    for rule_id, labels in sorted(rules.items()):
        r: Json = {
            "rule_id": rule_id,
            "title": f"Título {rule_id}",
            "source": f"rules/{rule_id}.yml",
            "author": f"Autor {rule_id}",
            "author_email_omitted": False,
            "url": f"https://github.com/SigmaHQ/sigma/blob/{COMMIT}/rules/{quote(rule_id)}.yml",
            **split(labels),
        }
        ok = [s for s in rows if s["error"] is None]
        got = [_verdict(r, s) for s in ok if rule_id in s["fired_rules"]]
        r |= {
            "hits": got.count(True),
            "off_target": got.count(False),
            "unscored": got.count(None),
            "fired_samples": len(got),
            "off_target_opportunities": sum(_verdict(r, s) is False for s in ok),
        }
        rule_rows.append(r)
    labels_rows = []
    for kind, field in (("technique", "techniques"), ("tactic", "tactics")):
        for label in sorted({x for s in rows for x in s[field]}):
            group = [s for s in rows if label in s[field]]
            declaring = [r for r in rule_rows if any(_match(x, label) for x in r[field])]
            hits = [
                {
                    r["rule_id"]
                    for r in declaring
                    if r["rule_id"] in s["fired_rules"] and _verdict(r, s)
                }
                for s in group
            ]
            labels_rows.append(
                {
                    "label": label,
                    "kind": kind,
                    "samples": len(group),
                    "samples_errored": sum(s["error"] is not None for s in group),
                    "samples_detected": sum(bool(h) for h in hits),
                    "detected": any(hits),
                    "rules_available": len(declaring),
                    "detecting_rules": sorted(set[str]().union(*hits)),
                }
            )
    out: Json = {
        "schema_version": "2.2",
        "tool": {"name": "sigmabench", "version": "0.1.0"},
        "engine": "pysigma-ast",
        "reader": "evtx",
        "inputs": {
            "rules_count": len(rule_rows),
            "rules_digest_sha256": "0" * 64,
            "rules_excluded": {
                "rules": [
                    {"rule_id": i, "source": f"rules/{i}.yml", "reason": reason, "author": None}
                    for i, reason in sorted((excluded or {}).items())
                ]
            },
            "samples_count": len(rows),
            "samples_digest_sha256": "1" * 64,
            "labels_file_used": False,
            "labels_status": None,
            "labels_digest_sha256": None,
            "labels_dataset_commit": None,
            "tactic_equivalences": {"defense-evasion": ["stealth"]},
            "versions": {"evtx": "0.15.0", "python": "3.13.5"},
            "declared_meta": None,
        },
        "labels": labels_rows,
        "rules": rule_rows,
        "samples": rows,
    }
    for key, value in over.items():
        (out if key in out else out["inputs"])[key] = value
    return out
