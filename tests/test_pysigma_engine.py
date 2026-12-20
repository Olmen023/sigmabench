"""Motor sobre el AST de pySigma: carga, exclusiones, variantes A/B y prefiltro (decisiones 18-28).

Las reglas de `tests/fixtures/sigma/` están escritas a mano (MIT); no se copia nada de SigmaHQ.
"""

from __future__ import annotations

import dataclasses
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.pipelines.sysmon.sysmon import sysmon_pipeline
from sigma.pipelines.windows.windows import windows_audit_pipeline, windows_logsource_pipeline
from sigma.rule import SigmaRule

from sigmabench import pysigma_engine
from sigmabench.interfaces import ReportsVariantFailures, RuleEngine
from sigmabench.models import RuleInfo, VariantFailure
from sigmabench.pysigma_engine import (
    CORRELACION_AGREGACION,
    ERROR_PARSEO,
    ERROR_PIPELINE,
    FILTRO,
    ID_DUPLICADO,
    LOGSOURCE_SIN_MAPEO,
    PRODUCTO_NO_WINDOWS,
    SIN_ID,
    STATUS_DEPRECATED,
    STATUS_UNSUPPORTED,
    VARIANT_A,
    VARIANT_B,
    ExcludedRule,
    PySigmaEngine,
)
from sigmabench.sigma_eval import (
    KEYWORDS,
    NO_SOPORTADO,
    PLACEHOLDER,
    REGEX_INVALIDO,
    Unsupported,
    compile_condition,
)

SIGMA_DIR = Path(__file__).parent / "fixtures" / "sigma"

WHOAMI = "00000000-0000-4000-8000-000000000001"
LOGON = "00000000-0000-4000-8000-000000000002"
PS_SCRIPT = "00000000-0000-4000-8000-000000000003"
REG_RUN = "00000000-0000-4000-8000-000000000004"
REG_RUN_USER = "00000000-0000-4000-8000-000000000005"
DUP = "00000000-0000-4000-8000-000000000006"
MULTI_1 = "00000000-0000-4000-8000-000000000007"
MULTI_2 = "00000000-0000-4000-8000-000000000008"

SYSMON = "Microsoft-Windows-Sysmon/Operational"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
Event = dict[str, Any]


@pytest.fixture(scope="module")
def loaded() -> tuple[PySigmaEngine, list[RuleInfo]]:
    engine = PySigmaEngine()
    return engine, list(engine.load_rules(SIGMA_DIR))


@pytest.fixture
def engine(loaded: tuple[PySigmaEngine, list[RuleInfo]]) -> PySigmaEngine:
    return loaded[0]


def _sysmon(event_id: int, **fields: Any) -> Event:
    return {"EventID": event_id, "Channel": SYSMON, **fields}


def _security(event_id: int, **fields: Any) -> Event:
    return {"EventID": event_id, "Channel": "Security", **fields}


def _ids(failures: Sequence[VariantFailure]) -> list[str]:
    return [f.rule_id for f in failures]


WHOAMI_EXE = r"C:\Windows\System32\whoami.exe"

EVENTS: list[Event] = [
    _sysmon(1, Image=WHOAMI_EXE, ParentImage=r"C:\x\cmd.exe"),  # whoami (A)
    _sysmon(1, Image=WHOAMI_EXE, ParentImage=r"C:\x\trusted.exe"),  # filtrado por el padre
    _sysmon(1, Image=r"C:\x\other.exe", ParentImage=r"C:\x\cmd.exe"),
    _security(4688, NewProcessName=WHOAMI_EXE.upper(), ParentProcessName=r"C:\x\cmd.exe"),  # (B)
    _security(4688, NewProcessName=WHOAMI_EXE),  # sin padre: el filtro no filtra (decisión 20)
    _security(4688, NewProcessName=WHOAMI_EXE, ParentProcessName=r"C:\x\trusted.exe"),
    _security(4624, LogonType=10),
    _security(4624, LogonType=3),
    _security(1102),
    {"EventID": 4104, "Channel": POWERSHELL, "ScriptBlockText": "x Invoke-Thing y -force"},
    {
        "EventID": 4104,
        "Channel": "PowerShellCore/Operational",
        "ScriptBlockText": "Invoke-Thing -Force",
    },
    _security(4104, ScriptBlockText="Invoke-Thing -Force"),  # canal equivocado
    _sysmon(13, TargetObject=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x"),
    _sysmon(
        13,
        TargetObject=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x",
        User=r"NT AUTHORITY\SYSTEM",
    ),
    _sysmon(12, TargetObject=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x"),
    _security(
        4657,
        ObjectName=r"\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run",
        OperationType="Existing registry value modified",
    ),
    _security(
        4657,
        ObjectName=r"\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run",
        OperationType="New registry value created",
    ),
    {"EventID": 7045, "Channel": "System"},
    {"EventID": 7036, "Channel": "System"},
    {"EventID": 99999, "Channel": "Nope"},
    {"Channel": "Security"},  # sin EventID
]


def _by_source(engine: PySigmaEngine) -> dict[str, ExcludedRule]:
    return {x.source: x for x in engine.excluded if x.source.count("/") >= 1}


def test_cumple_el_protocolo_y_el_nombre() -> None:
    engine: RuleEngine = PySigmaEngine()
    assert engine.name == "pysigma-ast"
    assert isinstance(engine, ReportsVariantFailures)


def test_reglas_evaluadas_en_orden_de_ruta(loaded: tuple[PySigmaEngine, list[RuleInfo]]) -> None:
    infos = loaded[1]
    assert [i.rule_id for i in infos] == [
        DUP,
        MULTI_1,
        MULTI_2,
        WHOAMI,
        PS_SCRIPT,
        REG_RUN,
        REG_RUN_USER,
        LOGON,
    ]
    sources = [i.source for i in infos]
    assert sources == sorted(sources)


def test_metadatos_de_la_regla(loaded: tuple[PySigmaEngine, list[RuleInfo]]) -> None:
    info = next(i for i in loaded[1] if i.rule_id == WHOAMI)
    assert info.title == "Fixture - whoami"
    assert info.source == "rules/windows/proc_whoami.yml"
    assert info.origin == "rules"
    assert info.status == "test"
    assert info.level == "medium"
    assert info.techniques == frozenset({"T1033"})
    assert info.tactics == frozenset({"discovery"})
    assert info.author is None  # la regla no trae `author` (decisión 31)
    # Sin `level` en la regla, `level` es None y las etiquetas salen del campo `tags`.
    multi = next(i for i in loaded[1] if i.rule_id == MULTI_1)
    assert multi.level == "low"
    assert multi.techniques == frozenset()


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ("rules/linux/linux_proc.yml", PRODUCTO_NO_WINDOWS),
        ("rules-extra/no_product.yml", PRODUCTO_NO_WINDOWS),
        ("rules-extra/deprecated.yml", STATUS_DEPRECATED),
        ("rules-extra/unsupported_status.yml", STATUS_UNSUPPORTED),
        ("rules-extra/keywords.yml", KEYWORDS),
        ("rules-extra/unknown_modifier.yml", NO_SOPORTADO),
        ("rules-extra/timestamp_modifier.yml", NO_SOPORTADO),
        ("rules-extra/expand_placeholder.yml", PLACEHOLDER),
        ("rules-extra/regex_python_no_compila.yml", REGEX_INVALIDO),
        ("rules-extra/aggregation.yml", CORRELACION_AGREGACION),
        ("rules-extra/correlation.yml", CORRELACION_AGREGACION),
        ("rules-extra/no_id.yml", SIN_ID),
        ("rules-extra/no_mapping.yml", LOGSOURCE_SIN_MAPEO),
        ("rules-extra/broken.yml", ERROR_PARSEO),
        ("rules/windows/dup_b.yml", ID_DUPLICADO),
    ],
)
def test_exclusion_con_motivo(engine: PySigmaEngine, source: str, reason: str) -> None:
    excluded = {x.source: x for x in engine.excluded}
    assert source in excluded
    assert excluded[source].reason == reason


def test_exclusiones_exactas_y_sin_rutas_absolutas(engine: PySigmaEngine) -> None:
    sources = sorted(x.source for x in engine.excluded)
    assert sources == [
        "rules-extra/aggregation.yml",
        "rules-extra/broken.yml",
        "rules-extra/correlation.yml",
        "rules-extra/deprecated.yml",
        "rules-extra/expand_placeholder.yml",
        "rules-extra/keywords.yml",
        "rules-extra/no_id.yml",
        "rules-extra/no_mapping.yml",
        "rules-extra/no_product.yml",
        "rules-extra/regex_python_no_compila.yml",
        "rules-extra/timestamp_modifier.yml",
        "rules-extra/unknown_modifier.yml",
        "rules-extra/unsupported_status.yml",
        "rules/linux/linux_proc.yml",
        "rules/windows/dup_b.yml",
    ]
    for x in engine.excluded:
        assert ":\\" not in x.detail and "\\Users" not in x.detail
        assert ":\\" not in x.source


def test_id_de_las_exclusiones(engine: PySigmaEngine) -> None:
    excluded = {x.source: x for x in engine.excluded}
    assert excluded["rules-extra/no_id.yml"].rule_id == "rules-extra/no_id.yml"  # sin id: la ruta
    assert excluded["rules-extra/deprecated.yml"].rule_id == "00000000-0000-4000-8000-000000000011"
    assert excluded["rules/windows/dup_b.yml"].rule_id == DUP
    assert "dup_a.yml" in excluded["rules/windows/dup_b.yml"].detail


def test_id_duplicado_gana_la_primera_por_ruta(engine: PySigmaEngine) -> None:
    hits = engine.match([_security(1102)])
    assert hits == {DUP: 1}
    assert engine.match([_security(104)]) == {}  # el cuerpo de la excluida no se evalúa


def test_variante_b_solo_cuando_el_pipeline_de_auditoria_transforma(
    engine: PySigmaEngine,
) -> None:
    # whoami (process_creation) y registry_run (registry_set) tienen B; el resto no.
    # registry_run_user usa `User`, que 4657 no tiene: pySigma falla en B y se descarta solo B.
    assert engine.rules_with_variant_b == 2
    engine.match(EVENTS)
    assert set(engine.last_variant_hits[VARIANT_B]) == {WHOAMI, REG_RUN}
    assert REG_RUN_USER in engine.last_variant_hits[VARIANT_A]


def test_disparos_por_regla_y_variante(engine: PySigmaEngine) -> None:
    result = engine.match(EVENTS)
    assert result == {
        DUP: 1,
        MULTI_1: 1,
        MULTI_2: 1,
        PS_SCRIPT: 2,
        REG_RUN: 3,  # sysmon 13 (dos veces) + 4657 «modificado»
        REG_RUN_USER: 1,
        LOGON: 1,
        WHOAMI: 3,  # sysmon sin filtrar + dos 4688 (mayúsculas y sin padre)
    }
    assert engine.last_variant_hits[VARIANT_A][WHOAMI] == 1
    assert engine.last_variant_hits[VARIANT_B][WHOAMI] == 2
    assert engine.last_variant_hits[VARIANT_A][REG_RUN] == 2
    assert engine.last_variant_hits[VARIANT_B][REG_RUN] == 1


@pytest.mark.parametrize("prefilter", [True, False])
def test_union_de_variantes_sin_contar_doble(engine: PySigmaEngine, prefilter: bool) -> None:
    # Un evento con Channel/EventID en lista casa a la vez con el guardia de A y el de B.
    both: Event = {
        "EventID": [1, 4688],
        "Channel": [SYSMON, "Security"],
        "Image": WHOAMI_EXE,
        "NewProcessName": WHOAMI_EXE,
    }
    assert engine.match([both], prefilter=prefilter) == {WHOAMI: 1}
    assert engine.last_variant_hits[VARIANT_A] == {WHOAMI: 1}
    assert engine.last_variant_hits[VARIANT_B] == {WHOAMI: 1}


def test_match_devuelve_solo_reglas_con_disparos_y_ordenado(engine: PySigmaEngine) -> None:
    assert engine.match([]) == {}
    assert engine.match([{"EventID": 99999, "Channel": "Nope"}]) == {}
    assert engine.last_variant_hits == {VARIANT_A: {}, VARIANT_B: {}}
    result = engine.match(EVENTS)
    assert list(result) == sorted(result)


def test_prefiltro_equivale_a_evaluar_sin_prefiltro(engine: PySigmaEngine) -> None:
    with_filter = dict(engine.match(EVENTS))
    variants_with = {v: dict(h) for v, h in engine.last_variant_hits.items()}
    evaluated_with = engine.last_body_evaluations
    without = dict(engine.match(EVENTS, prefilter=False))
    assert without == with_filter
    assert engine.last_variant_hits == variants_with
    assert engine.last_body_evaluations > evaluated_with


def _independent(infos: list[RuleInfo], events: list[Event]) -> tuple[dict[str, int], Any]:
    """Evaluación construida aparte del motor: por cada variante de cada regla, la regla se
    vuelve a leer, se le aplican los pipelines y se compila su árbol transformado COMPLETO con
    `compile_condition`, sin partirlo en guardia y cuerpo ni agrupar."""
    chains = {
        VARIANT_A: lambda: [sysmon_pipeline(), windows_logsource_pipeline()],
        VARIANT_B: lambda: [windows_audit_pipeline(), windows_logsource_pipeline()],
    }
    preds: list[tuple[str, str, list[Any]]] = []
    for info in infos:
        text = (SIGMA_DIR / info.source).read_text(encoding="utf-8")
        for variant in info.variants or ():
            rule = next(
                r
                for r in SigmaCollection.from_yaml(text).rules
                if isinstance(r, SigmaRule) and str(r.id) == info.rule_id
            )
            for pipeline in chains[variant]():
                pipeline.apply(rule)
            trees = [c.parse() for c in rule.detection.parsed_condition]
            preds.append((info.rule_id, variant, [compile_condition(t) for t in trees]))
    counts: dict[str, int] = {}
    hits: dict[str, dict[str, int]] = {VARIANT_A: {}, VARIANT_B: {}}
    for event in events:
        fired: set[str] = set()
        for rid, variant, trees_preds in preds:
            if any(p(event) for p in trees_preds):
                hits[variant][rid] = hits[variant].get(rid, 0) + 1
                fired.add(rid)
        for rid in fired:
            counts[rid] = counts.get(rid, 0) + 1
    return counts, hits


# Eventos sin Channel, sin EventID o sin ninguno de los dos, además de los de EVENTS.
EVENTS_SIN_GUARDIA: list[Event] = [
    {"Image": WHOAMI_EXE},
    {"EventID": 1, "Image": WHOAMI_EXE},
    {"Channel": SYSMON, "Image": WHOAMI_EXE},
    {"EventID": 4688, "NewProcessName": WHOAMI_EXE},
    {"Channel": "Security", "LogonType": 10},
    {"EventID": 4624, "LogonType": 10},
    {"ScriptBlockText": "Invoke-Thing -Force"},
    {"TargetObject": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x"},
    {},
]


def test_prefiltro_equivale_a_una_evaluacion_independiente(
    loaded: tuple[PySigmaEngine, list[RuleInfo]],
) -> None:
    engine, infos = loaded
    events = EVENTS + EVENTS_SIN_GUARDIA
    expected_counts, expected_hits = _independent(infos, events)
    assert engine.match(events) == expected_counts
    assert engine.last_variant_hits == expected_hits
    # La comparación no es trivial: disparan reglas de grupos distintos y ambas variantes.
    assert len(expected_counts) >= 6 and expected_hits[VARIANT_B]
    # Los eventos sin Channel o sin EventID no disparan nada (ni por un camino ni por el otro).
    assert engine.match(EVENTS_SIN_GUARDIA) == {} == _independent(infos, EVENTS_SIN_GUARDIA)[0]


def test_variantes_de_cada_regla(loaded: tuple[PySigmaEngine, list[RuleInfo]]) -> None:
    variants = {i.rule_id: i.variants for i in loaded[1]}
    assert variants[WHOAMI] == (VARIANT_A, VARIANT_B)
    assert variants[REG_RUN] == (VARIANT_A, VARIANT_B)
    assert variants[REG_RUN_USER] == (VARIANT_A,)  # B falla en pySigma: se descarta solo B
    assert variants[LOGON] == (VARIANT_A,)
    assert loaded[0].variant_a_failed == []
    # Decisión 29: el fallo de B al aplicar su pipeline queda visible, con tipo y motivo.
    (failed,) = loaded[0].variant_b_failed
    assert (failed.rule_id, failed.error_type, failed.reason) == (
        REG_RUN_USER,
        "SigmaTransformationError",
        ERROR_PIPELINE,
    )


class _FailingPipeline:
    """Pipeline falso que falla siempre, para forzar el fallo de la variante A."""

    applied_ids: list[str] = []

    def apply(self, rule: Any) -> None:
        raise SigmaError("fallo forzado de la variante A")


def test_fallo_de_a_evalua_solo_con_b_y_queda_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Decisión 28: si A falla y B se construye, la regla se evalúa solo con B y se lista en
    # `variant_a_failed`; si no queda ninguna variante, se excluye con `error_pipeline`.
    for name in ("proc_whoami.yml", "security_logon.yml"):
        shutil.copy(SIGMA_DIR / "rules" / "windows" / name, tmp_path / name)
    real = pysigma_engine._pipelines

    def failing_a() -> dict[str, list[Any]]:
        chains: dict[str, list[Any]] = dict(real())
        chains[VARIANT_A] = [_FailingPipeline()]
        return chains

    monkeypatch.setattr(pysigma_engine, "_pipelines", failing_a)
    engine = PySigmaEngine()
    (info,) = engine.load_rules(tmp_path)
    assert (info.rule_id, info.variants) == (WHOAMI, (VARIANT_B,))
    assert _ids(engine.variant_a_failed) == [WHOAMI]
    (excluded,) = engine.excluded
    assert (excluded.rule_id, excluded.reason) == (LOGON, ERROR_PIPELINE)
    assert excluded.detail.startswith("A: SigmaError: fallo forzado")
    sysmon = _sysmon(1, Image=WHOAMI_EXE, ParentImage=r"C:\x\cmd.exe")
    audit = _security(4688, NewProcessName=WHOAMI_EXE)
    assert engine.match([sysmon, audit]) == {WHOAMI: 1}  # solo el 4688, por B
    assert engine.last_variant_hits == {VARIANT_A: {}, VARIANT_B: {WHOAMI: 1}}
    # Sin el parche no falla nada.
    monkeypatch.undo()
    assert PySigmaEngine().load_rules(tmp_path)[0].variants == (VARIANT_A, VARIANT_B)


FILTER_DOC = """\
title: Fixture - documento de filtro
id: 00000000-0000-4000-8000-000000000030
logsource:
  product: windows
  category: process_creation
filter:
  rules:
    - 00000000-0000-4000-8000-000000000001
  selection:
    ParentImage|endswith: '\\\\trusted.exe'
  condition: not selection
"""


def test_documento_de_filtro_se_excluye_como_filtro(tmp_path: Path) -> None:
    # Con id, se excluye con ese id; sin id, con la ruta relativa.
    (tmp_path / "filtro.yml").write_text(FILTER_DOC, encoding="utf-8")
    no_id = "\n".join(x for x in FILTER_DOC.splitlines() if not x.startswith("id:")) + "\n"
    (tmp_path / "filtro_sin_id.yml").write_text(no_id, encoding="utf-8")
    engine = PySigmaEngine()
    assert list(engine.load_rules(tmp_path)) == []
    assert [(x.rule_id, x.source, x.reason) for x in engine.excluded] == [
        ("00000000-0000-4000-8000-000000000030", "filtro.yml", FILTRO),
        ("filtro_sin_id.yml", "filtro_sin_id.yml", FILTRO),
    ]


NO_MAPPING_OWN_EVENTID = """\
title: Fixture - sin mapeo con EventID propio
id: 00000000-0000-4000-8000-000000000031
status: test
logsource:
  product: windows
  category: file_access
detection:
  selection:
    EventID: 11
    TargetFilename|endswith: '.txt'
  condition: selection
"""


def test_eventid_propio_de_la_regla_no_cuenta_como_mapeo(tmp_path: Path) -> None:
    # El guardia del prefiltro solo toma Channel/EventID que añade el pipeline; el EventID que
    # trae la propia regla es cuerpo, así que sin mapeo de logsource la regla se excluye.
    (tmp_path / "r.yml").write_text(NO_MAPPING_OWN_EVENTID, encoding="utf-8")
    engine = PySigmaEngine()
    assert list(engine.load_rules(tmp_path)) == []
    assert [(x.rule_id, x.reason) for x in engine.excluded] == [
        ("00000000-0000-4000-8000-000000000031", LOGSOURCE_SIN_MAPEO)
    ]


CONDITION_LIST = """\
title: Fixture - lista de condiciones
id: 00000000-0000-4000-8000-000000000032
status: test
logsource:
  product: windows
  category: process_creation
detection:
  sel_a:
    Image|endswith: '\\\\a.exe'
  sel_b:
    Image|endswith: '\\\\b.exe'
  condition:
    - sel_a
    - sel_b
"""


def test_lista_de_condiciones_dispara_si_casa_alguna(tmp_path: Path) -> None:
    (tmp_path / "r.yml").write_text(CONDITION_LIST, encoding="utf-8")
    engine = PySigmaEngine()
    (info,) = engine.load_rules(tmp_path)
    rid = info.rule_id
    for prefilter in (True, False):
        assert engine.match([_sysmon(1, Image=r"C:\x\a.exe")], prefilter=prefilter) == {rid: 1}
        assert engine.match([_sysmon(1, Image=r"C:\x\b.exe")], prefilter=prefilter) == {rid: 1}
        assert engine.match([_sysmon(1, Image=r"C:\x\c.exe")], prefilter=prefilter) == {}


class _TypeErrorPipeline(_FailingPipeline):
    """Pipeline falso que lanza una excepción inesperada (no SigmaError)."""

    def apply(self, rule: Any) -> None:
        raise TypeError("fallo inesperado de la variante A")


def test_excepcion_inesperada_en_el_pipeline_es_fallo_de_variante(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Decisiones 18 y 28: un TypeError en A no aborta la carga; la regla queda solo con B.
    for name in ("proc_whoami.yml", "security_logon.yml"):
        shutil.copy(SIGMA_DIR / "rules" / "windows" / name, tmp_path / name)
    real = pysigma_engine._pipelines

    def failing_a() -> dict[str, list[Any]]:
        chains: dict[str, list[Any]] = dict(real())
        chains[VARIANT_A] = [_TypeErrorPipeline()]
        return chains

    monkeypatch.setattr(pysigma_engine, "_pipelines", failing_a)
    engine = PySigmaEngine()
    (info,) = engine.load_rules(tmp_path)
    assert (info.rule_id, info.variants) == (WHOAMI, (VARIANT_B,))
    assert _ids(engine.variant_a_failed) == [WHOAMI]
    (excluded,) = engine.excluded
    assert (excluded.rule_id, excluded.reason) == (LOGON, ERROR_PIPELINE)
    assert excluded.detail.startswith("A: TypeError: fallo inesperado")


def test_excepcion_inesperada_al_compilar_es_fallo_de_variante(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Un TypeError al compilar A se trata igual; si fallan A y B, la regla va a error_pipeline.
    for name in ("proc_whoami.yml", "security_logon.yml"):
        shutil.copy(SIGMA_DIR / "rules" / "windows" / name, tmp_path / name)
    real = pysigma_engine._build_variant

    def failing_compile(name: str, rule: Any, added: set[str]) -> Any:
        if name == VARIANT_A:
            raise TypeError("compilador roto")
        return real(name, rule, added)

    monkeypatch.setattr(pysigma_engine, "_build_variant", failing_compile)
    engine = PySigmaEngine()
    (info,) = engine.load_rules(tmp_path)
    assert (info.rule_id, info.variants) == (WHOAMI, (VARIANT_B,))
    assert _ids(engine.variant_a_failed) == [WHOAMI]
    (excluded,) = engine.excluded
    assert (excluded.rule_id, excluded.reason) == (LOGON, ERROR_PIPELINE)

    def always_fails(name: str, rule: Any, added: set[str]) -> Any:
        raise TypeError("compilador roto")

    monkeypatch.setattr(pysigma_engine, "_build_variant", always_fails)
    engine = PySigmaEngine()
    assert list(engine.load_rules(tmp_path)) == []
    assert engine.variant_a_failed == []
    assert sorted((x.rule_id, x.reason) for x in engine.excluded) == sorted(
        [(WHOAMI, ERROR_PIPELINE), (LOGON, ERROR_PIPELINE)]
    )
    whoami = next(x for x in engine.excluded if x.rule_id == WHOAMI)
    assert "A: TypeError" in whoami.detail and "B: TypeError" in whoami.detail


# --- decisión 29: fallos por variante, simétricos -----------------------------------------


def _load_whoami(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    pipelines: dict[str, Any] | None = None,
    build: dict[str, Any] | None = None,
) -> tuple[PySigmaEngine, list[RuleInfo]]:
    """Carga solo proc_whoami.yml (con A y B) sustituyendo pipelines o compiladores por variante."""
    shutil.copy(SIGMA_DIR / "rules" / "windows" / "proc_whoami.yml", tmp_path / "w.yml")
    real_pipelines, real_build = pysigma_engine._pipelines, pysigma_engine._build_variant

    def patched_pipelines() -> dict[str, list[Any]]:
        chains: dict[str, list[Any]] = dict(real_pipelines())
        chains.update(pipelines or {})
        return chains

    def patched_build(name: str, rule: Any, added: set[str]) -> Any:
        fake = (build or {}).get(name)
        return fake(name, rule, added, real_build) if fake else real_build(name, rule, added)

    monkeypatch.setattr(pysigma_engine, "_pipelines", patched_pipelines)
    monkeypatch.setattr(pysigma_engine, "_build_variant", patched_build)
    engine = PySigmaEngine()
    return engine, list(engine.load_rules(tmp_path))


def _unsupported(reason: str) -> Any:
    def fake(name: str, rule: Any, added: set[str], real: Any) -> Any:
        raise Unsupported(reason, f"forzado en {name}")

    return fake


def _sin_mapeo(name: str, rule: Any, added: set[str], real: Any) -> Any:
    # La variante compila, pero sin condición de Channel/EventID: no tiene motivo propio.
    return dataclasses.replace(real(name, rule, added), guard_key=repr([]))


class _FailingB(_FailingPipeline):
    def apply(self, rule: Any) -> None:
        raise SigmaError("fallo forzado de la variante B")


def test_b_falla_al_aplicar_sigue_con_a(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    engine, infos = _load_whoami(tmp_path, monkeypatch, pipelines={VARIANT_B: [_FailingB()]})
    assert [(i.rule_id, i.variants) for i in infos] == [(WHOAMI, (VARIANT_A,))]
    assert engine.variant_a_failed == []
    (failed,) = engine.variant_b_failed
    assert (failed.rule_id, failed.error_type, failed.reason) == (
        WHOAMI,
        "SigmaError",
        ERROR_PIPELINE,
    )
    assert engine.excluded == []
    assert engine.rules_with_variant_b == 0


def test_b_no_soportada_al_compilar_sigue_con_a(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, infos = _load_whoami(
        tmp_path, monkeypatch, build={VARIANT_B: _unsupported(NO_SOPORTADO)}
    )
    assert [(i.rule_id, i.variants) for i in infos] == [(WHOAMI, (VARIANT_A,))]
    assert engine.variant_a_failed == []
    (failed,) = engine.variant_b_failed
    assert (failed.rule_id, failed.error_type, failed.reason) == (
        WHOAMI,
        "Unsupported",
        NO_SOPORTADO,
    )
    assert engine.excluded == []
    sysmon = _sysmon(1, Image=WHOAMI_EXE, ParentImage=r"C:\x\cmd.exe")
    audit = _security(4688, NewProcessName=WHOAMI_EXE)
    assert engine.match([sysmon, audit]) == {WHOAMI: 1}  # solo el de Sysmon, por A
    assert engine.last_variant_hits == {VARIANT_A: {WHOAMI: 1}, VARIANT_B: {}}


def test_a_no_soportada_con_b_valida_sigue_con_b(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, infos = _load_whoami(
        tmp_path, monkeypatch, build={VARIANT_A: _unsupported(NO_SOPORTADO)}
    )
    assert [(i.rule_id, i.variants) for i in infos] == [(WHOAMI, (VARIANT_B,))]
    (failed,) = engine.variant_a_failed
    assert (failed.rule_id, failed.error_type, failed.reason) == (
        WHOAMI,
        "Unsupported",
        NO_SOPORTADO,
    )
    assert engine.variant_b_failed == []
    assert engine.excluded == []


def test_fallan_ambas_se_excluye_con_el_motivo_de_a(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, infos = _load_whoami(
        tmp_path,
        monkeypatch,
        build={VARIANT_A: _unsupported(NO_SOPORTADO), VARIANT_B: _unsupported(KEYWORDS)},
    )
    assert infos == []
    assert engine.variant_a_failed == engine.variant_b_failed == []
    (excluded,) = engine.excluded
    assert (excluded.rule_id, excluded.reason) == (WHOAMI, NO_SOPORTADO)
    assert excluded.detail == "forzado en A"


def test_a_sin_motivo_propio_y_b_falla_es_error_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, infos = _load_whoami(
        tmp_path,
        monkeypatch,
        build={VARIANT_A: _sin_mapeo, VARIANT_B: _unsupported(NO_SOPORTADO)},
    )
    assert infos == []
    assert engine.variant_a_failed == engine.variant_b_failed == []
    (excluded,) = engine.excluded
    assert (excluded.rule_id, excluded.reason) == (WHOAMI, ERROR_PIPELINE)
    assert excluded.detail == "B: forzado en B"


def _sigma_error(message: str) -> Any:
    def fake(name: str, rule: Any, added: set[str], real: Any) -> Any:
        raise SigmaError(message)

    return fake


@pytest.mark.parametrize(
    ("fake", "error_type", "reason"),
    [
        (_unsupported(NO_SOPORTADO), "Unsupported", NO_SOPORTADO),
        (_unsupported(KEYWORDS), "Unsupported", KEYWORDS),
        (_sigma_error("Unknown modifier 'raro'"), "SigmaError", NO_SOPORTADO),
        (_sigma_error("otro fallo de pySigma"), "SigmaError", ERROR_PARSEO),
    ],
)
def test_fallo_al_compilar_se_clasifica_con_su_motivo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake: Any,
    error_type: str,
    reason: str,
) -> None:
    # Un SigmaError o un Unsupported al compilar lleva su motivo propio, nunca error_pipeline.
    engine, infos = _load_whoami(tmp_path, monkeypatch, build={VARIANT_A: fake})
    assert [i.variants for i in infos] == [(VARIANT_B,)]
    (failed,) = engine.variant_a_failed
    assert (failed.error_type, failed.reason) == (error_type, reason)
    monkeypatch.undo()
    # Si fallan las dos, la regla se excluye con ese motivo de A, no con error_pipeline.
    engine, infos = _load_whoami(tmp_path, monkeypatch, build={VARIANT_A: fake, VARIANT_B: fake})
    assert infos == []
    (excluded,) = engine.excluded
    assert excluded.reason == reason != ERROR_PIPELINE


@pytest.mark.parametrize(
    ("variant", "failing"), [(VARIANT_A, _FailingPipeline), (VARIANT_B, _FailingB)]
)
def test_id_duplicado_no_entra_en_las_listas_de_variantes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variant: str, failing: type[Any]
) -> None:
    # Dos ficheros con el mismo id y una variante rota: solo la primera por ruta queda en
    # variant_*_failed; la segunda se excluye por id_duplicado y no entra en ninguna lista.
    for name in ("a.yml", "b.yml"):
        shutil.copy(SIGMA_DIR / "rules" / "windows" / "proc_whoami.yml", tmp_path / name)
    real = pysigma_engine._pipelines

    def patched() -> dict[str, list[Any]]:
        chains: dict[str, list[Any]] = dict(real())
        chains[variant] = [failing()]
        return chains

    monkeypatch.setattr(pysigma_engine, "_pipelines", patched)
    engine = PySigmaEngine()
    assert [(i.rule_id, i.source) for i in engine.load_rules(tmp_path)] == [(WHOAMI, "a.yml")]
    failed = engine.variant_a_failed if variant == VARIANT_A else engine.variant_b_failed
    other = engine.variant_b_failed if variant == VARIANT_A else engine.variant_a_failed
    assert (_ids(failed), other) == ([WHOAMI], [])
    assert [(x.source, x.reason) for x in engine.excluded] == [("b.yml", ID_DUPLICADO)]


def test_b_no_transforma_no_entra_en_ninguna_lista(
    loaded: tuple[PySigmaEngine, list[RuleInfo]],
) -> None:
    # security_logon.yml no tiene B porque el pipeline de auditoría no la transforma.
    engine, infos = loaded
    assert next(i for i in infos if i.rule_id == LOGON).variants == (VARIANT_A,)
    assert LOGON not in _ids(engine.variant_a_failed) + _ids(engine.variant_b_failed)


def test_prefiltro_no_evalua_cuerpos_si_falla_el_guardia(engine: PySigmaEngine) -> None:
    unknown = [{"EventID": 99999, "Channel": "Nope"}] * 5
    engine.match(unknown)
    assert engine.last_body_evaluations == 0
    engine.match(unknown, prefilter=False)
    assert engine.last_body_evaluations > 0


def test_prefiltro_evalua_cuerpos_solo_del_grupo(engine: PySigmaEngine) -> None:
    # Un 4624 de Security solo evalúa las reglas cuyo guardia es Channel=Security (y EventID).
    engine.match([_security(4624, LogonType=10)])
    one_event = engine.last_body_evaluations
    engine.match([_security(4624, LogonType=10)], prefilter=False)
    assert 0 < one_event < engine.last_body_evaluations


def test_carga_determinista_y_repetible() -> None:
    first, second = PySigmaEngine(), PySigmaEngine()
    assert first.load_rules(SIGMA_DIR) == second.load_rules(SIGMA_DIR)
    assert first.excluded == second.excluded
    # Cargar otra vez en el mismo motor no acumula nada.
    again = list(first.load_rules(SIGMA_DIR))
    assert len(again) == 8
    assert len(first.excluded) == 15
    assert first.match(EVENTS) == second.match(EVENTS)


def test_directorio_vacio(tmp_path: Path) -> None:
    engine = PySigmaEngine()
    assert list(engine.load_rules(tmp_path)) == []
    assert engine.excluded == []
    assert engine.match([_security(4624)]) == {}


def test_acepta_yaml_y_yml(tmp_path: Path) -> None:
    rule = (SIGMA_DIR / "rules/windows/security_logon.yml").read_text(encoding="utf-8")
    (tmp_path / "a.yaml").write_text(rule, encoding="utf-8")
    (tmp_path / "ignorado.txt").write_text(rule, encoding="utf-8")
    engine = PySigmaEngine()
    assert [i.source for i in engine.load_rules(tmp_path)] == ["a.yaml"]
    assert engine.excluded == []
    assert next(iter(engine.load_rules(tmp_path))).origin == "."


# --- ronda 4 de mutación (decisión 38) -----------------------------------------------------

WHOAMI_TEXT = (SIGMA_DIR / "rules" / "windows" / "proc_whoami.yml").read_text(encoding="utf-8")


def _whoami(rule_id: str = WHOAMI, **replace: str) -> str:
    """proc_whoami.yml con otro id y sustituciones de texto (cada una debe aparecer)."""
    text = WHOAMI_TEXT.replace(WHOAMI, rule_id)
    for old, new in replace.items():
        assert old in text, old
        text = text.replace(old, new)
    return text


def _excluded_after_load(tmp_path: Path, files: dict[str, str]) -> list[tuple[str, str]]:
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    engine = PySigmaEngine()
    engine.load_rules(tmp_path)
    return [(x.source, x.reason) for x in engine.excluded]


def test_cascada_status_antes_que_producto_ausente_y_errores(tmp_path: Path) -> None:
    # G01 y G03: el orden de la cascada es correlación, producto distinto de windows, status,
    # errores de la regla y producto ausente. Una regla obsoleta sin producto, o con un
    # modificador desconocido, se excluye por status.
    deprecated = "status: deprecated"
    files = {
        "a_sin_producto.yml": _whoami(**{"status: test": deprecated, "  product: windows\n": ""}),
        "b_con_error.yml": _whoami(
            **{"status: test": deprecated, "Image|endswith": "Image|nosuchmodifier"}
        ),
        "c_sin_producto_con_error.yml": _whoami(
            **{"  product: windows\n": "", "Image|endswith": "Image|nosuchmodifier"}
        ),
    }
    assert _excluded_after_load(tmp_path, files) == [
        ("a_sin_producto.yml", STATUS_DEPRECATED),
        ("b_con_error.yml", STATUS_DEPRECATED),
        ("c_sin_producto_con_error.yml", NO_SOPORTADO),  # los errores van antes que el producto
    ]


def test_id_repetido_sin_mapeo_se_excluye_por_mapeo_no_por_duplicado(tmp_path: Path) -> None:
    # G05: el id se registra solo si la regla llega a evaluarse; una segunda con el mismo id que
    # no tiene mapeo se excluye por eso, no por id_duplicado.
    files = {
        "a.yml": _whoami(),
        "b.yml": _whoami(**{"category: process_creation": "category: file_access"}),
    }
    assert _excluded_after_load(tmp_path, files) == [("b.yml", LOGSOURCE_SIN_MAPEO)]


def test_prefiltro_agrupa_por_channel_y_eventid(engine: PySigmaEngine) -> None:
    # G09: el guardia incluye EventID. Un Sysmon 13 solo evalúa los cuerpos de las dos reglas
    # de registro (grupo Channel=Sysmon y EventID=13), no el de whoami (EventID=1), y viceversa.
    engine.match([_sysmon(13, TargetObject="x")])
    assert engine.last_body_evaluations == 2
    engine.match([_sysmon(1, Image="x")])
    assert engine.last_body_evaluations == 1


def test_orden_de_carga_por_texto_posix(tmp_path: Path) -> None:
    # G11: orden por la ruta en texto POSIX («B» < «a»), igual en Windows (donde WindowsPath
    # ignora mayúsculas) y Linux; decide qué fichero gana con un id repetido.
    for name in ("a.yml", "B.yml"):
        (tmp_path / name).write_text(_whoami(), encoding="utf-8")
    engine = PySigmaEngine()
    assert [i.source for i in engine.load_rules(tmp_path)] == ["B.yml"]
    assert [(x.source, x.reason) for x in engine.excluded] == [("a.yml", ID_DUPLICADO)]


def test_orden_de_carga_por_texto_posix_portable(tmp_path: Path) -> None:
    # G11 en cualquier sistema: por texto, «a.yml» va antes que «a/x.yml» («.» < «/»); por
    # partes de Path, «a» va antes que «a.yml». Gana la primera por texto.
    (tmp_path / "a").mkdir()
    for name in ("a.yml", "a/x.yml"):
        (tmp_path / name).write_text(_whoami(), encoding="utf-8")
    engine = PySigmaEngine()
    assert [i.source for i in engine.load_rules(tmp_path)] == ["a.yml"]
    assert [(x.source, x.reason) for x in engine.excluded] == [("a/x.yml", ID_DUPLICADO)]


def test_variant_a_failed_ordenada_por_id(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # G13: la lista va por id, no por ruta.
    high, low = "00000000-0000-4000-8000-000000000099", "00000000-0000-4000-8000-000000000050"
    (tmp_path / "a.yml").write_text(_whoami(high), encoding="utf-8")
    (tmp_path / "b.yml").write_text(_whoami(low), encoding="utf-8")
    real = pysigma_engine._pipelines

    def failing_a() -> dict[str, list[Any]]:
        chains: dict[str, list[Any]] = dict(real())
        chains[VARIANT_A] = [_FailingPipeline()]
        return chains

    monkeypatch.setattr(pysigma_engine, "_pipelines", failing_a)
    engine = PySigmaEngine()
    assert [i.source for i in engine.load_rules(tmp_path)] == ["a.yml", "b.yml"]
    assert _ids(engine.variant_a_failed) == [low, high]


def test_autor_en_lista_se_une_con_coma(tmp_path: Path) -> None:
    # G15: algún YAML trae `author` como lista. pySigma rechaza la regla (SigmaAuthorError ->
    # error_parseo), pero la exclusión conserva el autor, unido con «, ».
    text = _whoami(**{"status: test": "status: test\nauthor:\n  - Equipo A\n  - Equipo B"})
    (tmp_path / "r.yml").write_text(text, encoding="utf-8")
    engine = PySigmaEngine()
    assert list(engine.load_rules(tmp_path)) == []
    (x,) = engine.excluded
    assert (x.reason, x.author, x.author_email_omitted) == (
        ERROR_PARSEO,
        "Equipo A, Equipo B",
        False,
    )


def test_documento_sin_reglas_se_excluye(tmp_path: Path) -> None:
    # G16: un YAML vacío (o con solo `---`) no aporta reglas ni filtros: error_parseo.
    (tmp_path / "vacio.yml").write_text("", encoding="utf-8")
    (tmp_path / "separador.yml").write_text("---\n", encoding="utf-8")
    engine = PySigmaEngine()
    assert list(engine.load_rules(tmp_path)) == []
    assert [(x.source, x.reason, x.detail) for x in engine.excluded] == [
        ("separador.yml", ERROR_PARSEO, "sin reglas"),
        ("vacio.yml", ERROR_PARSEO, "sin reglas"),
    ]


def test_brief_enmascara_rutas_y_recorta() -> None:
    # G17: el detalle de una excepción no lleva rutas de Windows; solo la primera línea.
    exc = ValueError("fallo en C:\\Users\\alguien\\r.yml al leer\nsegunda línea")
    assert pysigma_engine._brief(exc) == "ValueError: fallo en <ruta> al leer"
    assert len(pysigma_engine._brief(ValueError("x" * 500))) == len("ValueError: ") + 160
