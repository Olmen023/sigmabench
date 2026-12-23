"""`sigmabench run --benign`: registros que el usuario declara benignos. Datos sintéticos."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sigmabench import cli
from sigmabench.cli import main
from sigmabench.compare_input import load_report
from sigmabench.labeling import discover_samples
from sigmabench.metrics import compute
from sigmabench.report import (
    BenignCorpus,
    build_report,
    digest_files,
    digest_names,
    digest_samples,
    to_json,
    to_markdown,
)
from sigmabench.runner import run
from sigmabench.toy import JsonEventReader, ToyRuleEngine

Json = dict[str, Any]
FIXTURES = Path(__file__).parent / "fixtures"
SIGMA_RULES = FIXTURES / "sigma" / "rules" / "windows"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
WHOAMI_EXE = r"C:\Windows\System32\whoami.exe"
PROC_WHOAMI = "00000000-0000-4000-8000-000000000001"
SECURITY_LOGON = "00000000-0000-4000-8000-000000000002"

SYSMON_WHOAMI = {"Channel": SYSMON, "EventID": 1, "Image": WHOAMI_EXE}
AUDIT_WHOAMI = {"Channel": "Security", "EventID": 4688, "NewProcessName": WHOAMI_EXE}
LOGON = {"Channel": "Security", "EventID": 4624, "LogonType": 10}


def _link_dir(link: Path, target: Path) -> None:
    """Enlace a un directorio: en Windows, una unión NTFS, que no pide privilegios."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def _write(root: Path, files: dict[str, object]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content)
        path.write_text(text, encoding="utf-8")
    return root


@pytest.fixture
def benign(tmp_path: Path) -> Path:
    hit = {"EventID": 1, "Image": WHOAMI_EXE}
    return _write(
        tmp_path / "benignos",
        {
            "b.json": [hit, hit, {"EventID": 2}],
            # La ruta lleva táctica y técnica: en el corpus benigno no etiquetan nada.
            "Discovery/T1033/a.json": [hit],
            "roto.json": "{",
            "notas.txt": "no es del lector",
        },
    )


def _cli(out: Path, *extra: str, rules: Path | None = None, samples: Path | None = None) -> int:
    return main(
        [
            "run",
            "--rules",
            str(rules or FIXTURES / "rules"),
            "--samples",
            str(samples or FIXTURES / "samples"),
            "--out",
            str(out),
            *extra,
        ]
    )


def _json(out: Path) -> Json:
    data: Json = json.loads((out / "report.json").read_text(encoding="utf-8"))
    return data


def _md(out: Path) -> str:
    return (out / "report.md").read_text(encoding="utf-8")


def _section(md: str) -> str:
    start = md.index("## Registros benignos aportados por el usuario")
    return md[start : md.index("\n## ", start + 3)]


def test_sin_opcion_no_cambia_nada(tmp_path: Path) -> None:
    out = tmp_path / "out"
    assert _cli(out) == 0
    data = _json(out)
    assert data["schema_version"] == "2.2" and "benign" not in data
    assert data["inputs"]["benign_corpus"] is None
    assert any("No hay corpus benigno" in t for t in data["limitations"])
    assert "Registros benignos" not in _md(out)
    docs = FIXTURES.parent.parent / "docs"
    recorded = json.loads((docs / "informe-ejemplo.json").read_bytes())["inputs"]["versions"]
    current = data["inputs"]["versions"]["python"]
    for name in ("report.json", "report.md"):
        got = (out / name).read_bytes().decode("utf-8")
        old = recorded["python"]
        got = got.replace(f'"python": "{current}"', f'"python": "{old}"')
        got = got.replace(f"python {current}", f"python {old}")
        assert (
            got.encode("utf-8") == (docs / name.replace("report", "informe-ejemplo")).read_bytes()
        )


def test_recuentos_errores_y_entradas(
    benign: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    assert _cli(out, "--benign", str(benign)) == 0
    data = _json(out)
    assert data["schema_version"] == "2.3"
    corpus = data["inputs"]["benign_corpus"]
    assert set(corpus) == {
        "files_count",
        "events",
        "files_digest_sha256",
        "content_digest_sha256",
    }
    assert (corpus["files_count"], corpus["events"]) == (3, 4)
    rels = ["Discovery/T1033/a.json", "b.json", "roto.json"]
    assert corpus["files_digest_sha256"] == digest_names(rels)
    assert data["benign"]["summary"] == {
        "files": 3,
        "files_errored": 1,
        "events": 4,
        "records_skipped": 0,
        "rules_fired": 1,
    }
    files = data["benign"]["files"]
    assert [f["path"] for f in files] == rels
    assert [f["events"] for f in files] == [1, 3, 0]
    assert all(set(f) == {"path", "events", "records_skipped", "error"} for f in files)
    assert files[0]["error"] is None and files[2]["error"].startswith("JSONDecodeError")
    assert data["benign"]["rules"] == [
        {"rule_id": "toy-whoami", "files": 2, "events": 3, "variants": None}
    ]
    err = capsys.readouterr().err
    assert "[benigno 1/3] Discovery/T1033/a.json" in err and "[benigno 3/3] roto.json" in err
    assert err.index("[6/6]") < err.index("[benigno 1/3]")
    text = (out / "report.json").read_text(encoding="utf-8") + _md(out)
    assert str(tmp_path) not in text and tmp_path.as_posix() not in text


def test_labels_rules_samples_y_summary_no_cambian(benign: Path, tmp_path: Path) -> None:
    assert _cli(tmp_path / "sin") == 0
    assert _cli(tmp_path / "con", "--benign", str(benign)) == 0
    a, b = _json(tmp_path / "sin"), _json(tmp_path / "con")
    assert set(b) == {*a, "benign"}
    for key in ("labels", "rules", "samples", "summary", "tool", "engine", "reader"):
        assert a[key] == b[key]
    assert {**a["inputs"], "benign_corpus": None} == {**b["inputs"], "benign_corpus": None}


def test_limitaciones_sustituyen_solo_la_del_corpus(benign: Path, tmp_path: Path) -> None:
    assert _cli(tmp_path / "sin") == 0
    assert _cli(tmp_path / "con", "--benign", str(benign)) == 0
    a = _json(tmp_path / "sin")["limitations"]
    b = _json(tmp_path / "con")["limitations"]
    i = next(n for n, t in enumerate(a) if t.startswith("No hay corpus benigno"))
    new = b[i : len(b) - (len(a) - i - 1)]
    assert b == [*a[:i], *new, *a[i + 1 :]]
    text = " ".join(new)
    for fragment in (
        "no se verifica",
        "positivo real",
        "no es representativo",
        "ni precisión",
        "no prueba que la regla sea silenciosa",
        "logsource",
        "off_target sigue sin ser un falso positivo",
        "nunca es un resultado oficial",
    ):
        assert fragment in text


def test_markdown(benign: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    assert _cli(out, "--benign", str(benign)) == 0
    md, corpus = _md(out), _json(out)["inputs"]["benign_corpus"]
    line = next(x for x in md.splitlines() if x.startswith("- Registros benignos"))
    assert "3 ficheros" in line and "4 eventos" in line
    assert f"`{corpus['files_digest_sha256'][:12]}`" in line
    assert f"`{corpus['content_digest_sha256'][:12]}`" in line
    section = _section(md)
    assert "| Regla | Título | Ficheros | Eventos | Variantes |" in section
    assert "| `toy-whoami` | whoami | 2 | 3 | - |" in section
    assert "- `roto.json`: JSONDecodeError" in section
    assert md.index("## Por regla") < md.index("## Registros benignos")


def test_sin_disparos(tmp_path: Path) -> None:
    benign = _write(tmp_path / "b", {"vacio.json": [], "otro.jsonl": '{"EventID": 9}\n'})
    out = tmp_path / "out"
    assert _cli(out, "--benign", str(benign)) == 0
    assert _json(out)["benign"]["rules"] == []
    assert "Ninguna regla dispara." in _section(_md(out))


def test_determinista(benign: Path, tmp_path: Path) -> None:
    assert _cli(tmp_path / "uno", "--benign", str(benign)) == 0
    assert _cli(tmp_path / "dos", "--benign", str(benign)) == 0
    for name in ("report.json", "report.md"):
        assert (tmp_path / "uno" / name).read_bytes() == (tmp_path / "dos" / name).read_bytes()


def test_la_huella_de_contenido_cambia(benign: Path, tmp_path: Path) -> None:
    assert _cli(tmp_path / "uno", "--benign", str(benign)) == 0
    (benign / "b.json").write_text("[]", encoding="utf-8")
    (benign / "notas.txt").write_text("cambia, pero no cuenta", encoding="utf-8")
    assert _cli(tmp_path / "dos", "--benign", str(benign)) == 0
    a = _json(tmp_path / "uno")["inputs"]["benign_corpus"]
    b = _json(tmp_path / "dos")["inputs"]["benign_corpus"]
    assert a["files_digest_sha256"] == b["files_digest_sha256"]
    assert a["content_digest_sha256"] != b["content_digest_sha256"]


def test_fichero_que_no_se_puede_abrir(
    benign: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Como root, chmod no impide leer: se simula el fallo de E/S.
    def denied(original: Callable[..., Any]) -> Callable[..., Any]:
        def read(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == "b.json":
                raise PermissionError(13, "Permission denied", str(self))
            return original(self, *args, **kwargs)

        return read

    monkeypatch.setattr(Path, "read_text", denied(Path.read_text))
    monkeypatch.setattr(Path, "read_bytes", denied(Path.read_bytes))
    out = tmp_path / "out"
    assert _cli(out, "--benign", str(benign)) == 0
    files = {f["path"]: f for f in _json(out)["benign"]["files"]}
    assert files["b.json"]["error"] == "PermissionError: Permission denied"
    assert str(tmp_path) not in (out / "report.json").read_text(encoding="utf-8")


def _fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], benign: Path, samples: Path | None = None
) -> str:
    out = tmp_path / "salida"
    assert _cli(out, "--benign", str(benign), samples=samples) == 2
    err = capsys.readouterr().err
    assert "cargando reglas" not in err and not out.exists()
    assert str(tmp_path) not in err and str(FIXTURES) not in err
    return err


@pytest.mark.parametrize("files", [{}, {"notas.txt": "x"}])
def test_sin_ficheros_del_lector(
    files: dict[str, object], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    err = _fails(tmp_path, capsys, _write(tmp_path / "b", files))
    assert "--benign" in err and ".jsonl" in err


def test_directorio_inexistente(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert "no_existe" in _fails(tmp_path, capsys, tmp_path / "no_existe")


@pytest.mark.parametrize(
    ("samples", "benign"),
    [("m", "m"), ("m", "m/dentro"), ("m/dentro", "m")],
)
def test_solape(
    samples: str, benign: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path / "m", {"a.json": [], "dentro/b.json": []})
    err = _fails(tmp_path, capsys, tmp_path / benign, tmp_path / samples)
    assert "se solapan" in err


@pytest.mark.parametrize("link_to", ["m", "m/dentro", "m/dentro/b.json"])
def test_solape_por_enlace(
    link_to: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path / "m", {"a.json": [], "dentro/b.json": []})
    target = tmp_path / link_to
    if target.is_dir():
        link = tmp_path / "enlace"
        _link_dir(link, target)
    else:
        link = _write(tmp_path / "con_enlace", {})
        try:
            (link / "b.json").symlink_to(target)
        except OSError:
            pytest.skip("el sistema no deja crear enlaces")
    assert "se solapan" in _fails(tmp_path, capsys, link, tmp_path / "m")


def test_markdown_con_rutas_y_titulos_hostiles(tmp_path: Path) -> None:
    title = "a|b <img src=x> [y](http://z)\n## Falso"
    rules = _write(
        tmp_path / "reglas",
        {"r.json": {"id": "r|`1", "title": title, "detection": {"EventID": 1}}},
    )
    samples = _write(tmp_path / "muestras", {"a.json": []})
    # En disco, solo nombres que también admite Windows (no deja usar «|», «<» ni «>»).
    benign = _write(tmp_path / "b", {"x`[c](u).json": [{"EventID": 1}], "y`[i](u).json": "{"})
    out = tmp_path / "out"
    assert _cli(out, "--benign", str(benign), rules=rules, samples=samples) == 0
    section = _section(_md(out) + "\n## fin")
    row = next(x for x in section.splitlines() if "r\\|" in x)
    assert "a\\|b \\<img src=x> \\[y](http://z) ## Falso" in row
    assert "<img" not in section.replace("\\<img", "")
    assert "\n## Falso" not in section
    assert "- ``y`[i](u).json``: JSONDecodeError" in section
    # El resto de nombres, válidos en Linux, van directos al Markdown: se prueban en todas partes.
    data = _json(out)
    paths = ["x|<b>`[c].json", "y`<i>.json", "z\n## Falso.json"]
    row_file = next(f for f in data["benign"]["files"] if f["error"])
    data["benign"]["files"] = [{**row_file, "path": path} for path in paths]
    section = _section(to_markdown(data) + "\n## fin")
    assert "- ``x|<b>`[c].json``: JSONDecodeError" in section
    assert "- ``y`<i>.json``: JSONDecodeError" in section
    assert "- `z ## Falso.json`: JSONDecodeError" in section
    assert "\n## Falso" not in section


# --- motor pysigma-ast ------------------------------------------------------------------------


def test_variantes(tmp_path: Path) -> None:
    samples = _write(tmp_path / "m", {"Discovery/a.json": [SYSMON_WHOAMI]})
    benign = _write(
        tmp_path / "b",
        {"uno.json": [AUDIT_WHOAMI, AUDIT_WHOAMI, LOGON], "dos.json": [AUDIT_WHOAMI]},
    )
    out = tmp_path / "out"
    code = _cli(
        out,
        "--benign",
        str(benign),
        "--engine",
        "pysigma-ast",
        rules=SIGMA_RULES,
        samples=samples,
    )
    assert code == 0
    data = _json(out)
    rows = {r["rule_id"]: r for r in data["benign"]["rules"]}
    assert list(rows) == sorted(rows)
    # A existe y no dispara (ceros); B dispara. La regla del canal Security no tiene B.
    assert rows[PROC_WHOAMI] == {
        "rule_id": PROC_WHOAMI,
        "files": 2,
        "events": 3,
        "variants": {"A": {"files": 0, "events": 0}, "B": {"files": 2, "events": 3}},
    }
    assert rows[SECURITY_LOGON]["variants"] == {"A": {"files": 1, "events": 1}, "B": None}
    # Lo que dispara en los benignos no toca rules[].
    rules = {r["rule_id"]: r for r in data["rules"]}
    assert rules[PROC_WHOAMI]["variants"]["B"] == {"samples": 0, "events": 0}
    assert rules[SECURITY_LOGON]["fired_samples"] == 0
    section = _section(_md(out))
    assert "| Regla | Título | Autor | Fichero | Ficheros | Eventos | Variantes |" in section
    assert "A: 0/0 · B: 2/3" in section and "A: 1/1 · B: —" in section
    assert "security_logon.yml" in section
    assert _md(out).index("## Comparación por variante") < _md(out).index("## Registros benignos")


def test_compare_lee_un_informe_2_3(benign: Path, tmp_path: Path) -> None:
    assert _cli(tmp_path / "sin") == 0
    assert _cli(tmp_path / "con", "--benign", str(benign)) == 0
    assert load_report(tmp_path / "con" / "report.json").schema_version == "2.3"
    paths = [str(tmp_path / d / "report.json") for d in ("sin", "con")]
    assert main(["compare", *paths]) == 0


def test_build_report_no_calcula_tasas(benign: Path) -> None:
    engine, reader = ToyRuleEngine(), JsonEventReader()
    rules = engine.load_rules(FIXTURES / "rules")
    main_run = run(engine, reader, rules, discover_samples(FIXTURES / "samples", [".json"]))
    corpus = BenignCorpus(
        run(engine, reader, rules, discover_samples(benign, reader.extensions)), "a" * 64, "b" * 64
    )
    report = build_report(
        main_run,
        compute(main_run),
        engine="toy",
        reader="json",
        rules_digest="c" * 64,
        samples_digest="d" * 64,
        sidecar=None,
        benign=corpus,
    )
    assert "rate" not in to_json({"benign": report["benign"]})
    assert "falsos positivos" not in _section(to_markdown(report) + "\n## fin").replace(
        "no hay tasa de falsos positivos", ""
    )


# --- Hallazgos de la revisión independiente ----------------------------------------------------


@pytest.mark.parametrize("hard", [False, True])
def test_solape_por_un_mismo_fichero_de_fuera(
    hard: bool, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = _write(tmp_path / "fuera", {"x.json": [{"EventID": 1}]}) / "x.json"
    attacks, logs = _write(tmp_path / "m", {}), _write(tmp_path / "b", {})
    try:
        if hard:
            (attacks / "a.json").write_text("[]", encoding="utf-8")
            os.link(attacks / "a.json", logs / "z.json")
        else:
            (attacks / "a.json").symlink_to(target)
            (logs / "z.json").symlink_to(target)
    except OSError:
        pytest.skip("el sistema no deja crear enlaces")
    assert "se solapan" in _fails(tmp_path, capsys, logs, attacks)


def test_subdirectorio_enlazado_se_avisa(
    benign: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    other = _write(tmp_path / "otro", {"c.json": [{"EventID": 1}]})
    assert _cli(tmp_path / "s1", "--benign", str(benign)) == 0
    assert "son enlaces" not in capsys.readouterr().err
    _link_dir(benign / "enlace", other)
    _link_dir(benign / "ciclo", benign)
    assert _cli(tmp_path / "s2", "--benign", str(benign)) == 0
    assert "aviso: --benign: 2 subdirectorios son enlaces" in capsys.readouterr().err
    assert _json(tmp_path / "s1") == _json(tmp_path / "s2")


@pytest.mark.parametrize(
    ("engine", "source", "link"),
    [("toy", FIXTURES / "rules", "ciclo.json"), ("pysigma-ast", SIGMA_RULES, "ciclo.yml")],
)
def test_enlaces_en_muestras_y_reglas_no_se_recorren(
    engine: str, source: Path, link: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rules = Path(shutil.copytree(source, tmp_path / "r"))
    samples = _write(tmp_path / "m", {"Discovery/a.json": [{"EventID": 1}]})
    assert _cli(tmp_path / "s1", "--engine", engine, rules=rules, samples=samples) == 0
    assert "aviso" not in capsys.readouterr().err
    # Con extensión de regla o de muestra: tampoco se toman por ficheros.
    _link_dir(rules / link, rules)
    _link_dir(samples / "ciclo.json", samples)
    assert _cli(tmp_path / "s2", "--engine", engine, rules=rules, samples=samples) == 0
    err = capsys.readouterr().err
    assert "aviso: --rules: 1 subdirectorios son enlaces" in err
    assert "aviso: --samples: 1 subdirectorios son enlaces" in err
    assert _json(tmp_path / "s1") == _json(tmp_path / "s2")
    assert main(["labels", "--samples", str(samples)]) == 0
    captured = capsys.readouterr()
    assert "aviso: --samples: 1 subdirectorios son enlaces" in captured.err
    assert "a.json" in captured.out and "ciclo" not in captured.out


def test_subdirectorio_ilegible_se_avisa(
    benign: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Se simula la denegación: quitar permisos no afecta a root ni funciona igual en Windows.
    real = os.scandir

    def scandir(path: Any) -> Any:
        if Path(path).name == "Discovery":
            raise PermissionError(13, "denegado", str(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    out = tmp_path / "out"
    assert _cli(out, "--benign", str(benign)) == 0
    err = capsys.readouterr().err
    assert "aviso: --benign: 1 subdirectorios no se pueden leer y se omiten: Discovery" in err
    assert str(tmp_path) not in err
    assert [f["path"] for f in _json(out)["benign"]["files"]] == ["b.json", "roto.json"]


def test_nombre_no_utf8_se_dice_antes_de_evaluar(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    logs = _write(tmp_path / "b", {})
    try:
        (logs / os.fsdecode(b"caf\xe9.json")).write_text("[]", encoding="utf-8")
    except (OSError, UnicodeError):
        pytest.skip("el sistema no admite ese nombre")
    err = _fails(tmp_path, capsys, logs, FIXTURES / "samples")
    assert "no es UTF-8: 'caf\\udce9.json'" in err
    assert "cargando reglas" not in err


def test_huella_del_contenido(tmp_path: Path) -> None:
    """Por bloques da lo mismo que de una vez; un fichero ilegible entra con una marca."""
    big = b"x" * (2 * 1024 * 1024 + 3)
    (tmp_path / "a.json").write_bytes(big)
    (tmp_path / "b.json").write_bytes(b"")
    samples = discover_samples(tmp_path, [".json"])
    expected = hashlib.sha256(b"a.json\0" + big + b"\0b.json\0\0").hexdigest()
    assert digest_samples(samples) == digest_files(tmp_path, [".json"]) == expected
    (tmp_path / "b.json").unlink()
    marked = hashlib.sha256(b"a.json\0" + big + b"\0b.json\0\1").hexdigest()
    assert digest_samples(samples) == marked


def test_la_huella_es_la_de_antes_de_evaluar(
    benign: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = digest_samples(discover_samples(benign, JsonEventReader().extensions))
    real = run

    def tampering(*args: Any, **kwargs: Any) -> Any:
        result = real(*args, **kwargs)
        (benign / "nuevo.json").write_text("[]", encoding="utf-8")
        return result

    monkeypatch.setattr(cli, "run", tampering)
    assert _cli(tmp_path / "s", "--benign", str(benign)) == 0
    corpus = _json(tmp_path / "s")["inputs"]["benign_corpus"]
    assert corpus["content_digest_sha256"] == expected


def test_solo_un_subdirectorio_enlazado_dice_por_que_no_hay_ficheros(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    other = _write(tmp_path / "otro", {"c.json": [{"EventID": 1}]})
    logs = _write(tmp_path / "b", {})
    _link_dir(logs / "enlace", other)
    err = _fails(tmp_path, capsys, logs)
    assert "1 subdirectorios son enlaces" in err and "no hay ningún fichero" in err
