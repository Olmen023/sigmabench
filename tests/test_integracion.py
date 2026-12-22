"""Integración del motor `pysigma-ast` y el lector `evtx` en la CLI y el informe (decisiones 17-28).

Reglas y eventos escritos a mano (MIT): nada de SigmaHQ ni de EVTX-ATTACK-SAMPLES.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sigmabench import cli
from sigmabench.cli import (
    ENGINES,
    READERS,
    _missing_optional,
    _parser,
    load_inputs_meta,
    main,
    package_versions,
)
from sigmabench.evtx_reader import EvtxEventReader
from sigmabench.metrics import compute
from sigmabench.models import EMAIL_RE, ExcludedRule, RuleInfo, Sample, VariantFailure, clean_author
from sigmabench.report import build_report, to_json, to_markdown
from sigmabench.runner import RunResult, SampleResult, run
from sigmabench.toy import ToyRuleEngine

SIGMA_RULES = Path(__file__).parent / "fixtures" / "sigma"
WHOAMI_RULE = SIGMA_RULES / "rules" / "windows" / "proc_whoami.yml"
TOY_RULES = Path(__file__).parent / "fixtures" / "rules"
WHOAMI = "00000000-0000-4000-8000-000000000001"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
COMMIT = "4ceed2f4706daf601c212a8f91c113dd85349a2c"
RULES_COMMIT = "552f3fee420ef232a8e5790c4fae591847e32347"
ZIP_SHA = "ab" * 32
MakeSidecar = Callable[..., Path]

# Regla de otro producto con la misma táctica: excluida, no debe contar en rules_available.
LINUX_DISCOVERY = """\
title: Fixture - linux whoami
id: 00000000-0000-4000-8000-000000000020
status: test
level: low
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith: '/whoami'
  condition: selection
tags:
  - attack.discovery
"""


def _write_events(path: Path, events: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(events), encoding="utf-8")


@pytest.fixture
def dirs(tmp_path: Path) -> tuple[Path, Path]:
    """(reglas, muestras): whoami + una regla linux excluida; dos muestras JSON."""
    rules, samples = tmp_path / "reglas", tmp_path / "muestras"
    (rules / "rules" / "windows").mkdir(parents=True)
    (rules / "rules" / "linux").mkdir(parents=True)
    shutil.copy(WHOAMI_RULE, rules / "rules" / "windows" / "proc_whoami.yml")
    (rules / "rules" / "linux" / "linux_whoami.yml").write_text(LINUX_DISCOVERY, encoding="utf-8")
    exe = r"C:\Windows\System32\whoami.exe"
    _write_events(
        samples / "Discovery" / "whoami.json",
        [
            {"EventID": 1, "Channel": SYSMON, "Image": exe, "ParentImage": r"C:\x\cmd.exe"},
            {"EventID": 4688, "Channel": "Security", "NewProcessName": exe},
            {"EventID": 4688, "Channel": "Security", "NewProcessName": exe},
        ],
    )
    _write_events(
        samples / "Execution" / "otro.json",
        [{"EventID": 1, "Channel": SYSMON, "Image": r"C:\x\calc.exe"}],
    )
    return rules, samples


def _run_real(dirs: tuple[Path, Path], out: Path, *extra: str) -> int:
    rules, samples = dirs
    return main(
        [
            "run",
            "--engine",
            "pysigma-ast",
            "--rules",
            str(rules),
            "--samples",
            str(samples),
            "--out",
            str(out),
            *extra,
        ]
    )


def _json(out: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((out / "report.json").read_text(encoding="utf-8"))
    return data


def _meta(tmp_path: Path, doc: Any, name: str = "meta.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


# --- registro de motores y lectores ----------------------------------------------------------


def test_motores_y_lectores_registrados_con_defectos_de_juguete() -> None:
    assert set(ENGINES) == {"toy", "pysigma-ast"}
    assert set(READERS) == {"json", "evtx"}
    args = _parser().parse_args(["run", "--rules", "r", "--samples", "s"])
    assert (args.engine, args.reader, args.inputs_meta) == ("toy", "json", None)
    assert ENGINES["pysigma-ast"]().name == "pysigma-ast"
    assert READERS["evtx"]().name == "evtx"


# --- versiones ------------------------------------------------------------------------------


def test_versiones_solo_las_aplicables() -> None:
    assert set(package_versions("toy", "json")) == {"python"}
    real = package_versions("pysigma-ast", "evtx")
    assert set(real) == {
        "python",
        "pysigma",
        "pysigma-pipeline-sysmon",
        "pysigma-pipeline-windows",
        "evtx",
    }
    assert all(v and v != "desconocida" for v in real.values())
    assert set(package_versions("toy", "evtx")) == {"python", "evtx"}


# --- --inputs-meta (decisión 23) ------------------------------------------------------------


def test_inputs_meta_valido_y_normalizado(tmp_path: Path) -> None:
    path = _meta(
        tmp_path,
        {
            "rules_release": "r2026-07-01",
            "rules_zip_sha256": ZIP_SHA.upper(),
            "dataset_commit": COMMIT,
        },
    )
    assert load_inputs_meta(path) == {
        "dataset_commit": COMMIT,
        "rules_release": "r2026-07-01",
        "rules_zip_sha256": ZIP_SHA,
    }
    assert load_inputs_meta(_meta(tmp_path, {}, "vacio.json")) == {}
    # rules_commit (decisión 31): 40 hex, en minúsculas.
    assert load_inputs_meta(_meta(tmp_path, {"rules_commit": RULES_COMMIT.upper()}, "c.json")) == {
        "rules_commit": RULES_COMMIT
    }


@pytest.mark.parametrize(
    "doc",
    [
        {"rules_release": "r1", "autor": "x"},  # clave fuera de la lista blanca
        {"rules_zip_sha256": "ab" * 31},  # 62 hex
        {"rules_zip_sha256": "zz" * 32},  # no hex
        {"dataset_commit": COMMIT + "0"},  # 41 hex
        {"dataset_commit": 123},  # no es texto
        {"rules_commit": "552f3fee"},  # commit abreviado: se exigen 40 hex
        {"rules_commit": "g" * 40},  # no hex
        {"rules_release": "C:\\Users\\x"},  # ruta, no un nombre de release
        {"rules_release": ""},
        ["rules_release"],  # no es un objeto
    ],
)
def test_inputs_meta_invalido_sale_con_2(
    dirs: tuple[Path, Path], tmp_path: Path, doc: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    code = _run_real(dirs, tmp_path / "out", "--inputs-meta", str(_meta(tmp_path, doc)))
    assert code == 2
    err = capsys.readouterr().err
    assert "meta.json" in err and str(tmp_path) not in err
    assert not (tmp_path / "out").exists()


def test_inputs_meta_release_conserva_mayusculas_y_tope(tmp_path: Path) -> None:
    # Ronda 4 (C05-C07): rules_release se guarda tal cual (no es hexadecimal), con 1 a 64
    # caracteres y empezando por letra o dígito.
    release = "R2026-07-01_Beta.1"
    assert load_inputs_meta(_meta(tmp_path, {"rules_release": release})) == {
        "rules_release": release
    }
    longest = "r" + "x" * 63
    assert load_inputs_meta(_meta(tmp_path, {"rules_release": longest})) == {
        "rules_release": longest
    }
    for bad in ("r" + "x" * 64, ".r1", "-r1", "_r1"):
        with pytest.raises(ValueError, match="formato inválido"):
            load_inputs_meta(_meta(tmp_path, {"rules_release": bad}))


def test_inputs_meta_ordenado_por_clave(tmp_path: Path) -> None:
    # Ronda 4 (C08): la salida va ordenada por clave, aunque el JSON venga en otro orden.
    doc = {"rules_zip_sha256": ZIP_SHA, "dataset_commit": COMMIT, "rules_release": "r1"}
    assert list(load_inputs_meta(_meta(tmp_path, doc))) == [
        "dataset_commit",
        "rules_release",
        "rules_zip_sha256",
    ]


def test_inputs_meta_sin_dataset_commit_no_se_coteja(
    dirs: tuple[Path, Path], tmp_path: Path, make_sidecar: MakeSidecar
) -> None:
    # Ronda 4 (C10): con sidecar y un --inputs-meta sin dataset_commit no hay nada que cotejar.
    side = make_sidecar({"Discovery/whoami.json": ["discovery"]})
    meta = _meta(tmp_path, {"rules_release": "r1"})
    code = _run_real(dirs, tmp_path / "out", "--labels", str(side), "--inputs-meta", str(meta))
    assert code == 0
    assert _json(tmp_path / "out")["inputs"]["declared_meta"] == {"rules_release": "r1"}


def test_keyerror_sale_con_2(
    dirs: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Ronda 4 (C13): un KeyError de la ejecución es un error de entrada (salida 2), sin traceback.
    def broken(*args: Any, **kwargs: Any) -> Any:
        raise KeyError("clave rota")

    monkeypatch.setattr(cli, "discover_samples", broken)
    rules, samples = dirs
    assert main(["run", "--rules", str(rules), "--samples", str(samples)]) == 2
    assert capsys.readouterr().err.endswith("\nerror: KeyError: 'clave rota'\n")


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("sigma", "sigma"),
        ("sigma.collection", "sigma.collection"),
        ("evtx", "evtx"),
        ("evtx.x", "evtx.x"),
        ("sigmabench.pysigma_engine", None),
        ("sigmax", None),
        (None, None),
    ],
)
def test_missing_optional_raiz_exacta(name: str | None, expected: str | None) -> None:
    # Ronda 4 (C14-C16): raíz exacta `sigma`/`evtx` (también un submódulo) y nada sin nombre.
    got = _missing_optional(ImportError("x", name=name))
    assert (got.module if got else None) == expected


def test_require_dir_exige_directorio_y_no_filtra_rutas(
    dirs: tuple[Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Ronda 4 (C17, C18, C23): un fichero no vale como directorio; el error solo da el nombre.
    rules, samples = dirs
    a_file = samples / "Discovery" / "whoami.json"
    assert main(["run", "--rules", str(rules), "--samples", str(a_file)]) == 2
    assert capsys.readouterr().err == "error: OSError: no es un directorio: whoami.json\n"
    missing = tmp_path / "carpeta" / "no_existe"
    assert main(["run", "--rules", str(missing), "--samples", str(samples)]) == 2
    assert capsys.readouterr().err == "error: OSError: no es un directorio: no_existe\n"
    assert main(["labels", "--samples", str(missing)]) == 2
    cap = capsys.readouterr()
    assert cap.err == "error: OSError: no es un directorio: no_existe\n" and cap.out == ""


def test_inputs_meta_json_roto_sale_con_2(dirs: tuple[Path, Path], tmp_path: Path) -> None:
    path = tmp_path / "meta.json"
    path.write_text("{no json", encoding="utf-8")
    assert _run_real(dirs, tmp_path / "out", "--inputs-meta", str(path)) == 2


def test_inputs_meta_commit_distinto_del_sidecar_sale_con_2(
    dirs: tuple[Path, Path],
    tmp_path: Path,
    make_sidecar: MakeSidecar,
    capsys: pytest.CaptureFixture[str],
) -> None:
    side = make_sidecar({"Discovery/whoami.json": ["discovery"]})
    meta = _meta(tmp_path, {"dataset_commit": "0" * 40})
    code = _run_real(dirs, tmp_path / "out", "--labels", str(side), "--inputs-meta", str(meta))
    assert code == 2
    assert "no coincide" in capsys.readouterr().err
    # Con el mismo commit (en mayúsculas) es coherente.
    meta_ok = _meta(tmp_path, {"dataset_commit": COMMIT.upper()}, "ok.json")
    code = _run_real(dirs, tmp_path / "out", "--labels", str(side), "--inputs-meta", str(meta_ok))
    assert code == 0
    assert _json(tmp_path / "out")["inputs"]["declared_meta"] == {"dataset_commit": COMMIT}


# --- ejecución real con el motor pysigma-ast --------------------------------------------------


def test_run_real_claves_nuevas_del_informe(
    dirs: tuple[Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    meta = _meta(tmp_path, {"rules_release": "r2026-07-01", "dataset_commit": COMMIT})
    assert _run_real(dirs, tmp_path / "out", "--inputs-meta", str(meta)) == 0
    data = _json(tmp_path / "out")
    inp, summary = data["inputs"], data["summary"]
    assert data["schema_version"] == "2.2" and data["engine"] == "pysigma-ast"
    assert set(inp["versions"]) == {
        "python",
        "pysigma",
        "pysigma-pipeline-sysmon",
        "pysigma-pipeline-windows",
    }
    assert inp["declared_meta"] == {"dataset_commit": COMMIT, "rules_release": "r2026-07-01"}
    # Solo la regla evaluada cuenta (decisión 18); la excluida se lista con su motivo.
    assert inp["rules_count"] == 1
    assert inp["rules_excluded"] == {
        "count": 1,
        "by_reason": {"producto_no_windows": 1},
        "rules": [
            {
                "rule_id": "00000000-0000-4000-8000-000000000020",
                "source": "rules/linux/linux_whoami.yml",
                "reason": "producto_no_windows",
                "author": None,  # la regla no trae author
                "author_email_omitted": False,
                "url": None,  # sin rules_commit no hay enlace
            }
        ],
    }
    discovery = next(x for x in data["labels"] if x["label"] == "discovery")
    assert discovery["rules_available"] == 1 and discovery["detecting_rules"] == [WHOAMI]
    (rule,) = data["rules"]
    assert (rule["origin"], rule["status"], rule["level"]) == ("rules", "test", "medium")
    # A: el evento de Sysmon; B: los dos 4688. Muestras y eventos por variante.
    assert rule["variants"] == {
        "A": {"samples": 1, "events": 1},
        "B": {"samples": 1, "events": 2},
    }
    assert data["samples"][0]["fired_rules"] == {WHOAMI: 3}
    assert summary["records_skipped"] == 0 and summary["samples_partial"] == []
    assert all(s["records_skipped"] == 0 for s in data["samples"])
    assert summary["rules_breakdown"] == {
        "level": {"medium": {"rules": 1, "rules_fired": 1, "rules_with_hits": 1}},
        "origin": {"rules": {"rules": 1, "rules_fired": 1, "rules_with_hits": 1}},
        "status": {"test": {"rules": 1, "rules_fired": 1, "rules_with_hits": 1}},
    }
    # Progreso por stderr, no en stdout.
    cap = capsys.readouterr()
    assert "[1/2] Discovery/whoami.json" in cap.err and "[2/2] Execution/otro.json" in cap.err
    assert "reglas evaluadas: 1; excluidas: 1" in cap.err
    assert "[1/2]" not in cap.out


def test_run_real_atribucion_y_cabecera_provisional(
    dirs: tuple[Path, Path], tmp_path: Path
) -> None:
    meta = _meta(tmp_path, {"rules_release": "r2026-07-01", "dataset_commit": COMMIT})
    assert _run_real(dirs, tmp_path / "out", "--inputs-meta", str(meta)) == 0
    data = _json(tmp_path / "out")
    md = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    release_url = "https://github.com/SigmaHQ/sigma/releases/tag/r2026-07-01"
    assert any("DRL) 1.1" in t and release_url in t for t in data["limitations"])
    assert any("GPL-3.0" in t and COMMIT in t for t in data["limitations"])
    assert md.startswith("# Informe sigmabench — PROVISIONAL / NO OFICIAL\n\n> **PROVISIONAL")
    assert "solo por táctica" in md
    assert "## Atribución" in md and release_url in md and "GPL-3.0" in md
    # La atribución sale una sola vez en el Markdown: en «Atribución», no en «Límites».
    assert md.count("DRL) 1.1") == 1 and md.count("GPL-3.0") == 1
    limits = md.split("## Límites de estas métricas", 1)[1]
    assert "DRL" not in limits and "GPL" not in limits and "NO es un falso positivo" in limits
    assert "título, ruta relativa, autor, enlace, carpeta de origen, status y level" in md
    assert "Motor de juguete" not in md
    assert "producto_no_windows 1" in md
    empty = {"count": 0, "by_reason": {}, "rule_ids": [], "rules": []}
    assert data["inputs"]["rules_variant_a_failed"] == empty
    assert data["inputs"]["rules_variant_b_failed"] == empty
    assert "- Reglas evaluadas solo con la variante B (falló A): 0\n" in md
    assert (
        "- Reglas evaluadas solo con la variante A (falló B): 0; lista en "
        "`inputs.rules_variant_b_failed` del JSON\n" in md
    )


def test_regla_sin_variante_b_no_muestra_cero(dirs: tuple[Path, Path], tmp_path: Path) -> None:
    rules, samples = dirs
    shutil.copy(SIGMA_RULES / "rules" / "windows" / "security_logon.yml", rules / "logon.yml")
    _write_events(
        samples / "Lateral Movement" / "rdp.json",
        [{"EventID": 4624, "Channel": "Security", "LogonType": 10}],
    )
    assert _run_real(dirs, tmp_path / "out") == 0
    data = _json(tmp_path / "out")
    by_id = {r["rule_id"]: r for r in data["rules"]}
    # Sin variante B: null, no {"samples": 0, "events": 0}.
    assert by_id["00000000-0000-4000-8000-000000000002"]["variants"] == {
        "A": {"samples": 1, "events": 1},
        "B": None,
    }
    # whoami tiene B y dispara en ella; una B que existe y no dispara sería 0/0.
    assert by_id[WHOAMI]["variants"]["B"] == {"samples": 1, "events": 2}
    md = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "| A: 1/1 · B: — |" in md and "| A: 1/1 · B: 1/2 |" in md


# Ids que no están entre las reglas evaluadas del resultado: sin ruta, autor ni enlace.
_NO_RULE: dict[str, Any] = {
    "source": None,
    "author": None,
    "author_email_omitted": False,
    "url": None,
}


def test_reglas_con_una_variante_fallida_en_el_informe() -> None:
    # Decisiones 28 y 29: mismo formato para A y B, con tipo de error y motivo por id.
    result = run(ToyRuleEngine(), READERS["json"](), [], [])
    report = build_report(
        result,
        compute(result),
        engine="pysigma-ast",
        reader="json",
        rules_digest="a" * 64,
        samples_digest="b" * 64,
        sidecar=None,
        variant_a_failed=[
            VariantFailure("id-b", "TypeError", "error_pipeline", "TypeError: x"),
            VariantFailure("id-a", "Unsupported", "no_soportado", "detalle"),
        ],
        variant_b_failed=[
            VariantFailure("id-d", "SigmaTransformationError", "error_pipeline", "campo X"),
            VariantFailure("id-c", "Unsupported", "no_soportado", "detalle"),
            VariantFailure("id-e", "Unsupported", "no_soportado", "detalle"),
        ],
    )
    assert report["inputs"]["rules_variant_a_failed"] == {
        "count": 2,
        "by_reason": {"error_pipeline": 1, "no_soportado": 1},
        "rule_ids": ["id-a", "id-b"],
        "rules": [
            {"rule_id": "id-a", "error_type": "Unsupported", "reason": "no_soportado", **_NO_RULE},
            {"rule_id": "id-b", "error_type": "TypeError", "reason": "error_pipeline", **_NO_RULE},
        ],
    }
    assert report["inputs"]["rules_variant_b_failed"] == {
        "count": 3,
        "by_reason": {"error_pipeline": 1, "no_soportado": 2},
        "rule_ids": ["id-c", "id-d", "id-e"],
        "rules": [
            {"rule_id": "id-c", "error_type": "Unsupported", "reason": "no_soportado", **_NO_RULE},
            {
                "rule_id": "id-d",
                "error_type": "SigmaTransformationError",
                "reason": "error_pipeline",
                **_NO_RULE,
            },
            {"rule_id": "id-e", "error_type": "Unsupported", "reason": "no_soportado", **_NO_RULE},
        ],
    }
    # El detalle (puede citar campos de la regla) no va al informe.
    assert "campo X" not in to_json(report)
    md = to_markdown(report)
    assert "- Reglas evaluadas solo con la variante B (falló A): 2 (`id-a`, `id-b`)\n" in md
    assert (
        "- Reglas evaluadas solo con la variante A (falló B): 3 (error_pipeline 1, "
        "no_soportado 2); lista en `inputs.rules_variant_b_failed` del JSON\n" in md
    )
    # Los ids de B no salen en el Markdown; la atribución dice exactamente qué se cita.
    assert "id-c" not in md
    assert "más el id de las evaluadas solo con la variante B" in md
    assert (
        "porque la otra falló, su id, ruta relativa, autor, enlace, tipo de error y motivo "
        "(solo el JSON)" in md
    )
    # A se describe como Sysmon y canales nativos; B como auditoría de Windows.
    text = " ".join(report["limitations"])
    assert "A (Sysmon y canales nativos de Windows" in text
    assert "B (auditoría de Windows" in text and "windows_audit_pipeline" in text


def test_run_real_sin_meta_atribucion_generica(dirs: tuple[Path, Path], tmp_path: Path) -> None:
    assert _run_real(dirs, tmp_path / "out") == 0
    data = _json(tmp_path / "out")
    assert data["inputs"]["declared_meta"] is None
    text = " ".join(data["limitations"])
    assert "release no declarada" in text and "DRL) 1.1" in text and "GPL-3.0" in text


def test_sidecar_frozen_quita_la_cabecera_provisional(
    dirs: tuple[Path, Path], tmp_path: Path, make_sidecar: MakeSidecar
) -> None:
    frozen = make_sidecar({"Discovery/whoami.json": ["T1033"]}, status="frozen")
    assert _run_real(dirs, tmp_path / "f", "--labels", str(frozen)) == 0
    md = (tmp_path / "f" / "report.md").read_text(encoding="utf-8")
    assert md.startswith("# Informe sigmabench\n") and "PROVISIONAL" not in md
    draft = make_sidecar({"Discovery/whoami.json": ["T1033"]}, name="d.labels.json")
    assert _run_real(dirs, tmp_path / "d", "--labels", str(draft)) == 0
    md = (tmp_path / "d" / "report.md").read_text(encoding="utf-8")
    assert "PROVISIONAL / NO OFICIAL" in md and "`draft`" in md


def test_run_real_byte_a_byte_y_sin_rutas(dirs: tuple[Path, Path], tmp_path: Path) -> None:
    assert _run_real(dirs, tmp_path / "uno") == 0
    assert _run_real(dirs, tmp_path / "dos") == 0
    for name in ("report.json", "report.md"):
        first = (tmp_path / "uno" / name).read_bytes()
        assert first == (tmp_path / "dos" / name).read_bytes()
        text = first.decode("utf-8")
        assert str(tmp_path) not in text and tmp_path.as_posix() not in text
        assert "whoami.exe" not in text  # nada de contenido de eventos


# --- atribución DRL: autor y enlace por regla (decisión 31) --------------------------------------

AUTHORED = "00000000-0000-4000-8000-000000000040"
# Con `|`; sin nombres de personas. pySigma limpia los caracteres de control de los metadatos
# (sanitize_metadata_value), así que un salto de línea no llega desde el YAML: el escape del
# salto en el Markdown se prueba en `test_markdown_escapa_autor_con_barra_y_salto`.
AUTHOR_RAW = "Equipo A | Equipo B"
AUTHORED_SOURCE = "rules/windows/carpeta con espacios/proc whoami #2.yml"
LINUX_AUTHORED_SOURCE = "rules/linux/otra linux.yml"
BLOB = f"https://github.com/SigmaHQ/sigma/blob/{RULES_COMMIT}/"


def _with_authors(dirs: tuple[Path, Path]) -> None:
    """Añade una copia de whoami con autor (en una ruta con espacios) y una excluida con autor."""
    rules, _ = dirs
    text = WHOAMI_RULE.read_text(encoding="utf-8").replace("000000000001", "000000000040")
    text = text.replace("status: test", "status: test\nauthor: 'Equipo A | Equipo B'")
    target = rules / AUTHORED_SOURCE
    target.parent.mkdir(parents=True)
    target.write_text(text, encoding="utf-8")
    linux = LINUX_DISCOVERY.replace("000000000020", "000000000041")
    (rules / LINUX_AUTHORED_SOURCE).write_text(
        linux.replace("status: test", "status: test\nauthor: Equipo D"), encoding="utf-8"
    )


def test_autor_y_enlace_codificado_con_rules_commit(
    dirs: tuple[Path, Path], tmp_path: Path
) -> None:
    _with_authors(dirs)
    meta = _meta(tmp_path, {"rules_commit": RULES_COMMIT})
    assert _run_real(dirs, tmp_path / "out", "--inputs-meta", str(meta)) == 0
    data = _json(tmp_path / "out")
    by_id = {r["rule_id"]: r for r in data["rules"]}
    # Regla sin author: null; con commit, enlace a su ruta.
    assert by_id[WHOAMI]["author"] is None
    assert by_id[WHOAMI]["url"] == BLOB + "rules/windows/proc_whoami.yml"
    # Autor tal cual (con `|`) y ruta con espacios y `#` codificada.
    rule = by_id[AUTHORED]
    assert (rule["author"], rule["source"]) == (AUTHOR_RAW, AUTHORED_SOURCE)
    assert rule["url"] == BLOB + "rules/windows/carpeta%20con%20espacios/proc%20whoami%20%232.yml"
    # Las excluidas también llevan autor (o null) y enlace.
    excluded = {x["source"]: x for x in data["inputs"]["rules_excluded"]["rules"]}
    assert excluded[LINUX_AUTHORED_SOURCE]["author"] == "Equipo D"
    assert excluded[LINUX_AUTHORED_SOURCE]["url"] == BLOB + "rules/linux/otra%20linux.yml"
    assert excluded["rules/linux/linux_whoami.yml"]["author"] is None
    assert any(RULES_COMMIT in t for t in data["limitations"])
    # Markdown: `|` escapado; ruta enlazada.
    md = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    link = f"[{AUTHORED_SOURCE}]({rule['url']})"
    assert f"| `{AUTHORED}` | Fixture - whoami | Equipo A \\| Equipo B | {link} |" in md
    assert f"| `{WHOAMI}` | Fixture - whoami | - | [rules/windows/proc_whoami.yml](" in md
    assert "| Regla | Título | Autor | Fichero | Origen |" in md


def test_sin_rules_commit_no_hay_ningun_enlace(dirs: tuple[Path, Path], tmp_path: Path) -> None:
    _with_authors(dirs)
    meta = _meta(tmp_path, {"rules_release": "r2026-07-01"})
    assert _run_real(dirs, tmp_path / "out", "--inputs-meta", str(meta)) == 0
    text = (tmp_path / "out" / "report.json").read_text(encoding="utf-8")
    md = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "/blob/" not in text and "/blob/" not in md
    data = json.loads(text)
    urls = [r["url"] for r in data["rules"]]
    urls += [x["url"] for x in data["inputs"]["rules_excluded"]["rules"]]
    assert len(urls) == 4 and all(u is None for u in urls)
    # El autor no depende del commit; sin enlace queda la ruta relativa.
    assert {r["rule_id"]: r["author"] for r in data["rules"]}[AUTHORED] == AUTHOR_RAW
    assert "| - | rules/windows/proc_whoami.yml | rules |" in md


def test_variante_fallida_lleva_ruta_autor_y_enlace() -> None:
    info = RuleInfo(
        "id-x", "t", frozenset(), frozenset(), "rules/a b.yml", author="Equipo E", variants=("A",)
    )
    result = run(ToyRuleEngine(), READERS["json"](), [info], [])
    kwargs: dict[str, Any] = {
        "reader": "json",
        "rules_digest": "a" * 64,
        "samples_digest": "b" * 64,
        "sidecar": None,
        "variant_b_failed": [VariantFailure("id-x", "Unsupported", "no_soportado")],
        "declared_meta": {"rules_commit": RULES_COMMIT},
    }
    report = build_report(result, compute(result), engine="pysigma-ast", **kwargs)
    (failed,) = report["inputs"]["rules_variant_b_failed"]["rules"]
    assert (failed["source"], failed["author"]) == ("rules/a b.yml", "Equipo E")
    assert failed["url"] == BLOB + "rules/a%20b.yml"
    assert report["rules"][0]["url"] == failed["url"]
    # El motor de juguete no evalúa reglas de SigmaHQ: sin enlace aunque se declare el commit.
    toy = build_report(result, compute(result), engine="toy", **kwargs)
    assert toy["rules"][0]["url"] is None and toy["rules"][0]["author"] == "Equipo E"


def test_markdown_escapa_autor_con_barra_y_salto() -> None:
    # Otro motor sí puede entregar saltos de línea: en la celda quedan como espacio.
    info = RuleInfo(
        "id-y", "t", frozenset(), frozenset(), "r.yml", author="Equipo A | B\r\nEquipo C\nD"
    )
    sample = Sample("x.json", Path("x.json"), frozenset(), frozenset())
    result = RunResult([info], [SampleResult(sample, 1, {"id-y": 1})], variants_reported=True)
    report = build_report(
        result,
        compute(result),
        engine="pysigma-ast",
        reader="json",
        rules_digest="a" * 64,
        samples_digest="b" * 64,
        sidecar=None,
    )
    assert report["rules"][0]["author"] == "Equipo A | B\r\nEquipo C\nD"  # el JSON, tal cual
    md = to_markdown(report)
    assert "| `id-y` | t | Equipo A \\| B Equipo C D | r.yml |" in md
    assert "\r" not in md


def test_markdown_escapa_barra_invertida_antes_de_la_barra_vertical() -> None:
    info = RuleInfo("id-z", "t", frozenset(), frozenset(), "r.yml", author="a\\|b")
    sample = Sample("x.json", Path("x.json"), frozenset(), frozenset())
    result = RunResult([info], [SampleResult(sample, 1, {"id-z": 1})], variants_reported=True)
    report = build_report(
        result,
        compute(result),
        engine="pysigma-ast",
        reader="json",
        rules_digest="a" * 64,
        samples_digest="b" * 64,
        sidecar=None,
    )
    assert "| `id-z` | t | a\\\\\\|b | r.yml |" in to_markdown(report)


def test_rules_commit_exige_la_raiz_de_la_release(
    dirs: tuple[Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rules, samples = dirs
    meta = _meta(tmp_path, {"rules_commit": RULES_COMMIT})
    # `--rules` apunta a `rules/`, no a la raíz: los enlaces darían 404, así que salida 2.
    code = _run_real((rules / "rules", samples), tmp_path / "out", "--inputs-meta", str(meta))
    assert code == 2 and "raíz de la release" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()
    # Sin rules_commit no hay enlaces y la misma carpeta se acepta.
    assert _run_real((rules / "rules", samples), tmp_path / "sin") == 0
    # Un nivel por encima de la raíz (`<x>/rules/rules/...`) tampoco vale.
    outer = tmp_path / "fuera"
    shutil.copytree(rules, outer / "rules")
    code = _run_real((outer, samples), tmp_path / "out2", "--inputs-meta", str(meta))
    assert code == 2 and "raíz de la release" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, (None, False)),
        ("Equipo A, Equipo B (Empresa)", ("Equipo A, Equipo B (Empresa)", False)),
        ("@alias", ("@alias", False)),
        ("nombre.apellido@empresa.io (@alias)", ("@alias", True)),
        ("Equipo A, persona@ejemplo.org, Equipo B", ("Equipo A, Equipo B", True)),
        ("Equipo A <persona@ejemplo.org>", ("Equipo A", True)),
        ("mailto:persona@ejemplo.org", (None, True)),
        ("persona@ejemplo.org", (None, True)),
        ("Equipo A (Empresa, persona@ejemplo.org)", ("Equipo A (Empresa)", True)),
        ("Equipo A (persona@ejemplo.org, @alias)", ("Equipo A (@alias)", True)),
        ("Equipo A; persona@ejemplo.org; Equipo B", ("Equipo A; Equipo B", True)),
        ("Equipo A <mailto:persona@ejemplo.org>", ("Equipo A", True)),
        ("Equipo A (persona@ejemplo.org).", ("Equipo A", True)),
        ("@x.y", ("@x.y", False)),
        # Quitar un correo no puede juntar dos mitades en otro nuevo (fallaba antes de e102f88).
        ("Equipo A x@<persona@ejemplo.org>ejemplo.org Equipo B", ("Equipo A Equipo B", True)),
        ("x@(persona@ejemplo.org)ejemplo.org", (None, True)),
        ("x@mailto:persona@ejemplo.org.org", ("x@", True)),
        ("Equipo A ( ( ( persona@ejemplo.org ) ) ) Equipo B", ("Equipo A Equipo B", True)),
        ("Equipo A ((((persona@ejemplo.org)))), Equipo B", ("Equipo A, Equipo B", True)),
        # Ronda 4 (A04): quitar el correo deja «(Empresa, ())»; hacen falta varias pasadas.
        ("Equipo A (Empresa, (persona@ejemplo.org))", ("Equipo A (Empresa)", True)),
        ("Equipo A ([persona@ejemplo.org])", ("Equipo A", True)),
    ],
)
def test_clean_author_quita_correos(raw: str | None, expected: tuple[str | None, bool]) -> None:
    assert clean_author(raw) == expected
    # Idempotente: limpiar lo ya limpio no cambia nada ni marca omisión.
    assert clean_author(expected[0]) == (expected[0], False)


def test_clean_author_acotado_con_corchetes_anidados_patologicos() -> None:
    # Entrada no confiable: miles de paréntesis anidados no deben disparar un coste cuadrático.
    # Pasado el tope de pasadas pueden quedar corchetes vacíos, pero nunca el correo.
    raw = "Equipo A " + "(" * 5000 + "persona@ejemplo.org" + ")" * 5000
    start = time.perf_counter()
    author, omitted = clean_author(raw)
    assert time.perf_counter() - start < 2.0
    assert omitted and author is not None and "@" not in author
    assert author.startswith("Equipo A")


def test_correo_del_autor_no_llega_al_informe(dirs: tuple[Path, Path], tmp_path: Path) -> None:
    rules, _ = dirs
    text = WHOAMI_RULE.read_text(encoding="utf-8").replace("000000000001", "000000000042")
    text = text.replace("status: test", "status: test\nauthor: persona@ejemplo.org (@alias)")
    (rules / "rules" / "windows" / "con_correo.yml").write_text(text, encoding="utf-8")
    meta = _meta(tmp_path, {"rules_commit": RULES_COMMIT})
    assert _run_real(dirs, tmp_path / "out", "--inputs-meta", str(meta)) == 0
    for name in ("report.json", "report.md"):
        assert "ejemplo.org" not in (tmp_path / "out" / name).read_text(encoding="utf-8")
    rule = {r["rule_id"]: r for r in _json(tmp_path / "out")["rules"]}[
        "00000000-0000-4000-8000-000000000042"
    ]
    assert (rule["author"], rule["author_email_omitted"]) == ("@alias", True)
    assert rule["url"] == BLOB + "rules/windows/con_correo.yml"


def test_correo_del_autor_tampoco_en_excluidas_ni_en_el_juguete(
    dirs: tuple[Path, Path], tmp_path: Path
) -> None:
    rules, samples = dirs
    linux = LINUX_DISCOVERY.replace("000000000020", "000000000043")
    linux = linux.replace("status: test", "status: test\nauthor: Equipo L <persona@ejemplo.org>")
    (rules / "rules" / "linux" / "con_correo.yml").write_text(linux, encoding="utf-8")
    meta = _meta(tmp_path, {"rules_commit": RULES_COMMIT})
    assert _run_real(dirs, tmp_path / "out", "--inputs-meta", str(meta)) == 0
    assert "ejemplo.org" not in (tmp_path / "out" / "report.json").read_text(encoding="utf-8")
    excluded = {
        x["source"]: x for x in _json(tmp_path / "out")["inputs"]["rules_excluded"]["rules"]
    }
    got = excluded["rules/linux/con_correo.yml"]
    assert (got["author"], got["author_email_omitted"]) == ("Equipo L", True)
    # Motor de juguete: el mismo saneado.
    toy_rules = tmp_path / "toy"
    toy_rules.mkdir()
    doc = json.loads((TOY_RULES / "whoami.json").read_text(encoding="utf-8"))
    doc["author"] = "persona@ejemplo.org, Equipo T"
    (toy_rules / "whoami.json").write_text(json.dumps(doc), encoding="utf-8")
    (info,) = ToyRuleEngine().load_rules(toy_rules)
    assert (info.author, info.author_email_omitted) == ("Equipo T", True)


def _emails(text: str) -> list[str]:
    # Los nombres de fichero del conjunto (p. ej. `..._@alias.evtx`) no son correos.
    return [m for m in EMAIL_RE.findall(text) if not m.lower().endswith(".evtx")]


def test_informes_publicados_sin_correos() -> None:
    docs = Path(__file__).resolve().parent.parent / "docs"
    files = sorted(docs.glob("informe-ejemplo.*")) + sorted((docs / "resultados").glob("*"))
    assert files
    for path in files:
        assert _emails(path.read_text(encoding="utf-8")) == [], path.name


def test_atribucion_determinista_byte_a_byte(dirs: tuple[Path, Path], tmp_path: Path) -> None:
    _with_authors(dirs)
    meta = _meta(tmp_path, {"rules_commit": RULES_COMMIT, "dataset_commit": COMMIT})
    for name in ("uno", "dos"):
        assert _run_real(dirs, tmp_path / name, "--inputs-meta", str(meta)) == 0
    for name in ("report.json", "report.md"):
        first = (tmp_path / "uno" / name).read_bytes()
        assert first == (tmp_path / "dos" / name).read_bytes()
        assert str(tmp_path).encode() not in first and tmp_path.as_posix().encode() not in first


def test_motor_de_juguete_sin_atribucion(fixtures_dir: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    assert (
        main(
            [
                "run",
                "--rules",
                str(fixtures_dir / "rules"),
                "--samples",
                str(fixtures_dir / "samples"),
                "--out",
                str(out),
            ]
        )
        == 0
    )
    data = _json(out)
    assert set(data["inputs"]["versions"]) == {"python"}
    assert data["inputs"]["rules_excluded"] is None
    assert data["inputs"]["rules_variant_a_failed"] is None
    assert data["inputs"]["rules_variant_b_failed"] is None
    assert all(r["variants"] is None for r in data["rules"])
    assert not any("DRL" in t for t in data["limitations"])
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "Atribución" not in md and "PROVISIONAL" not in md
    # Sin variantes de pipeline: ni la nota ni la columna «Variantes».
    assert "Variantes" not in md and "variante" not in md
    assert "| Tasa fuera |\n|---|---|---|---|---|---:|---:|---:|---:|---:|\n" in md
    assert data["summary"]["rules_breakdown"]["origin"] == {
        "(sin valor)": {"rules": 4, "rules_fired": 3, "rules_with_hits": 3}
    }


# Bloquea `sigma` y `evtx` (como si no estuvieran instalados) y ejecuta la CLI con toy/json.
_SIN_DEPENDENCIAS = """\
import sys

class _Block:
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in ("sigma", "evtx"):
            raise ImportError("bloqueado: " + name)
        return None

sys.meta_path.insert(0, _Block())
sys.path.insert(0, sys.argv[1])
from sigmabench.cli import main

code = main(["run", "--rules", sys.argv[2], "--samples", sys.argv[3], "--out", sys.argv[4]])
loaded = sorted(m for m in sys.modules if m.split(".")[0] in ("sigma", "evtx"))
if loaded or "sigmabench.pysigma_engine" in sys.modules or "sigmabench.evtx_reader" in sys.modules:
    print("cargados:", loaded, file=sys.stderr)
    sys.exit(3)
sys.exit(code)
"""


def test_toy_json_sin_sigma_ni_evtx_instalados(fixtures_dir: Path, tmp_path: Path) -> None:
    # La importación de `sigma` y `evtx` es diferida: toy/json no los necesitan.
    src = Path(__file__).resolve().parents[1] / "src"
    out = tmp_path / "out"
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            _SIN_DEPENDENCIAS,
            str(src),
            str(fixtures_dir / "rules"),
            str(fixtures_dir / "samples"),
            str(out),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert _json(out)["engine"] == "toy"


# Bloquea `sigma` como si no estuviera instalado (ModuleNotFoundError con `name`, igual que
# Python) y pide el motor que lo necesita.
_SIN_SIGMA = """\
import sys

class _Block:
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] == "sigma":
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        return None

sys.meta_path.insert(0, _Block())
sys.path.insert(0, sys.argv[1])
from sigmabench.cli import main

sys.exit(main(["run", "--engine", "pysigma-ast", "--rules", sys.argv[2], "--samples",
               sys.argv[3], "--out", sys.argv[4]]))
"""


def test_falta_sigma_mensaje_claro_y_codigo_2(fixtures_dir: Path, tmp_path: Path) -> None:
    # Decisión 30: sin `sigma`, `--engine pysigma-ast` sale con 2 y un mensaje, sin traceback.
    src = Path(__file__).resolve().parents[1] / "src"
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            _SIN_SIGMA,
            str(src),
            str(fixtures_dir / "rules"),
            str(fixtures_dir / "samples"),
            str(tmp_path / "out"),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert proc.returncode == 2, proc.stderr
    assert proc.stderr == "error: falta sigma (instala las dependencias: uv sync)\n"
    assert proc.stdout == "" and not (tmp_path / "out").exists()


def test_falta_evtx_mensaje_claro(
    dirs: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rules, samples = dirs
    monkeypatch.delitem(sys.modules, "sigmabench.evtx_reader")
    monkeypatch.setitem(sys.modules, "evtx", None)  # importar evtx -> ModuleNotFoundError
    code = main(["run", "--reader", "evtx", "--rules", str(rules), "--samples", str(samples)])
    assert code == 2
    assert capsys.readouterr().err == "error: falta evtx (instala las dependencias: uv sync)\n"


@pytest.mark.parametrize("module", ["sigmabench.pysigma_engine", "sigmabench.sigma_eval", "copy"])
def test_otro_import_error_se_propaga(
    dirs: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, module: str
) -> None:
    # Un ImportError de otro módulo (propio o ajeno, aunque empiece por «sigma») no se tapa.
    rules, samples = dirs
    monkeypatch.delitem(sys.modules, "sigmabench.pysigma_engine")
    monkeypatch.setitem(sys.modules, module, None)
    with pytest.raises(ImportError) as info:
        main(["run", "--engine", "pysigma-ast", "--rules", str(rules), "--samples", str(samples)])
    assert info.value.name == module


# --- lector evtx y registros saltados (decisión 17) ------------------------------------------


def test_cli_lector_evtx_con_fichero_corrupto(tmp_path: Path) -> None:
    samples = tmp_path / "muestras" / "Discovery"
    samples.mkdir(parents=True)
    (samples / "roto.evtx").write_bytes(b"esto no es un EVTX" * 10)
    out = tmp_path / "out"
    code = main(
        [
            "run",
            "--engine",
            "pysigma-ast",
            "--reader",
            "evtx",
            "--rules",
            str(SIGMA_RULES / "rules" / "windows"),
            "--samples",
            str(tmp_path / "muestras"),
            "--out",
            str(out),
        ]
    )
    assert code == 0
    data = _json(out)
    (sample,) = data["samples"]
    assert sample["path"] == "Discovery/roto.evtx" and sample["error"]
    assert data["summary"]["samples_errored"] == 1
    assert "evtx" in data["inputs"]["versions"]
    assert str(tmp_path) not in (out / "report.json").read_text(encoding="utf-8")


class _FakeRecords:
    """Registros falsos: los `Exception` se lanzan al pedir el siguiente, como hace `evtx`."""

    def __init__(self, items: list[Any]) -> None:
        self._items = iter(items)

    def __iter__(self) -> _FakeRecords:
        return self

    def __next__(self) -> Any:
        item = next(self._items)
        if isinstance(item, Exception):
            raise item
        return item


def _record(event_id: int) -> dict[str, str]:
    return {"data": json.dumps({"Event": {"System": {"EventID": event_id}}})}


def test_registros_saltados_en_resumen_y_muestras_parciales(tmp_path: Path) -> None:
    sources: dict[str, list[Any]] = {
        "a.evtx": [_record(1), RuntimeError("x"), RuntimeError("y")],
        "b.evtx": [_record(1)],
        "c.evtx": [RuntimeError("z")],  # todos fallan: error, no parcial
    }
    reader = EvtxEventReader(lambda p: iter(_FakeRecords(list(sources[p.name]))))
    samples = [
        Sample(n, tmp_path / n, frozenset(), frozenset({"discovery"})) for n in sorted(sources)
    ]
    result = run(ToyRuleEngine(), reader, [], samples)
    metrics = compute(result)
    # 2 saltados en a (parcial) + 1 en c (con error): la suma incluye los de las erróneas.
    assert (metrics.records_skipped, metrics.samples_partial) == (3, ("a.evtx",))
    report = build_report(
        result,
        metrics,
        engine="toy",
        reader="evtx",
        rules_digest="a" * 64,
        samples_digest="b" * 64,
        sidecar=None,
    )
    assert report["summary"]["records_skipped"] == 3
    assert report["summary"]["samples_partial"] == ["a.evtx"]
    assert [s["records_skipped"] for s in report["samples"]] == [2, 0, 1]
    md = to_markdown(report)
    assert "## Muestras parciales" in md and "- `a.evtx`: 2 registros saltados" in md
    assert "parciales 1 (3 registros ilegibles saltados)" in md


def test_lista_de_excluidas_ordenada_y_sin_detalle() -> None:
    excluded = [
        ExcludedRule("id-b", "z/b.yml", "keywords", "detalle b"),
        ExcludedRule("id-a", "a/a.yml", "producto_no_windows", "producto linux"),
        ExcludedRule("a/c.yml", "a/c.yml", "sin_id", ""),
    ]
    result = run(ToyRuleEngine(), READERS["json"](), [], [])
    report = build_report(
        result,
        compute(result),
        engine="pysigma-ast",
        reader="json",
        rules_digest="a" * 64,
        samples_digest="b" * 64,
        sidecar=None,
        excluded=excluded,
    )
    got = report["inputs"]["rules_excluded"]
    assert got["count"] == 3
    assert got["by_reason"] == {"keywords": 1, "producto_no_windows": 1, "sin_id": 1}
    assert [x["source"] for x in got["rules"]] == ["a/a.yml", "a/c.yml", "z/b.yml"]
    assert all(
        set(x) == {"rule_id", "source", "reason", "author", "author_email_omitted", "url"}
        for x in got["rules"]
    )
