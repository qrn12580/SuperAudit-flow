"""workflow 编译与跨阶段引用校验测试（精简五阶段版）。"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnscan.plugins.registry import build_plugin_registry
from vulnscan.runner.config import ExperimentConfig
from vulnscan.runner.synthesis import load_and_synthesize
from vulnscan.workflow import build_stage_registry, validate_workflow
from vulnscan.workflow.compiler import compile_workflow
from vulnscan.workflow.registry import (
    BaseStageConfig,
    StageContext,
    StageDefinition,
    StageExecution,
    StageRegistry,
)

_RETRY = {
    "initial_interval_seconds": 0,
    "backoff_factor": 1,
    "max_interval_seconds": 0,
    "max_attempts": 1,
    "jitter": False,
}


def _stage(stage_id: str, depends_on: list[str], *, enabled: bool = True) -> dict:
    return {
        "id": stage_id,
        "type": "prepare",
        "enabled": enabled,
        "depends_on": depends_on,
        "config": {
            "timeout_seconds": 1,
            "retry": dict(_RETRY),
            "plugins": [],
            "settings": {"copy_exclude_names": [".git", ".codegraph", "logs"]},
        },
    }


def _config(stages: list[dict]) -> ExperimentConfig:
    return ExperimentConfig.model_validate(
        {
            "schema_version": 14,
            "name": "workflow-test",
            "target": {"path": str(Path.cwd()), "languages": ["python"]},
            "models": [],
            "stages": stages,
        }
    )


def _full_config(config_tree):
    path = config_tree.project(
        name="full-flow",
        target=".",
        language="java",
        segments={"prepare": True, "autofind": True, "build": True, "poc": True, "report": True},
    )
    return load_and_synthesize(path).value


def test_full_flow_production_config_validates(config_tree) -> None:
    config = _full_config(config_tree)
    parsed = validate_workflow(config, build_stage_registry(), build_plugin_registry())
    assert set(parsed) == {"prepare", "autofind", "build", "poc", "report"}


def test_all_five_stage_types_have_concrete_implementations() -> None:
    registry = build_stage_registry()
    for stage_type in (
        "prepare",
        "autonomous_discovery",
        "build",
        "poc",
        "report",
    ):
        definition = registry.resolve(stage_type)
        assert definition.handler.__name__ != "_not_migrated_handler"


def test_enabled_stage_cannot_depend_on_disabled_stage() -> None:
    config = _config([_stage("prepare", [], enabled=False), _stage("scan", ["prepare"])])
    with pytest.raises(ValueError, match="依赖了禁用 Stage"):
        validate_workflow(config, build_stage_registry())


def test_enabled_stage_graph_must_be_acyclic() -> None:
    config = _config([_stage("a", ["b"]), _stage("b", ["a"])])
    with pytest.raises(ValueError, match="构成了环"):
        validate_workflow(config, build_stage_registry())


def test_disabled_stage_configuration_is_still_validated() -> None:
    raw = _stage("prepare", [], enabled=False)
    raw["config"].pop("retry")
    config = _config([raw])
    with pytest.raises(ValueError, match="retry"):
        validate_workflow(config, build_stage_registry())


def test_stage_rejects_duplicate_plugin_ids() -> None:
    raw = _stage("prepare", [])
    plugin = {"id": "codebase_memory_indexer", "enabled": False, "config": {}}
    raw["config"]["plugins"] = [plugin, plugin]
    with pytest.raises(ValueError, match="plugins.id 必须唯一"):
        _config([raw])


def test_poc_source_reference_type_mismatch_is_rejected(config_tree) -> None:
    config = _full_config(config_tree)
    poc = next(stage for stage in config.stages if stage.type == "poc")
    poc.config["settings"]["vulnerability_source_stage_ids"] = ["prepare"]
    with pytest.raises(ValueError, match="应为 autonomous_discovery"):
        validate_workflow(config, build_stage_registry(), build_plugin_registry())


def test_poc_source_reference_must_be_in_depends_on(config_tree) -> None:
    config = _full_config(config_tree)
    poc = next(stage for stage in config.stages if stage.type == "poc")
    poc.depends_on = ["build"]
    with pytest.raises(ValueError, match="depends_on 未包含"):
        validate_workflow(config, build_stage_registry(), build_plugin_registry())


def test_poc_source_reference_missing_stage_is_rejected(config_tree) -> None:
    config = _full_config(config_tree)
    poc = next(stage for stage in config.stages if stage.type == "poc")
    poc.config["settings"]["vulnerability_source_stage_ids"] = ["ghost"]
    with pytest.raises(ValueError, match="不存在或未启用"):
        validate_workflow(config, build_stage_registry(), build_plugin_registry())


def test_report_reference_type_mismatch_is_rejected(config_tree) -> None:
    config = _full_config(config_tree)
    report = next(stage for stage in config.stages if stage.type == "report")
    report.config["settings"]["autonomous_discovery_stage_id"] = "build"
    with pytest.raises(ValueError, match="应为 autonomous_discovery"):
        validate_workflow(config, build_stage_registry(), build_plugin_registry())


def test_report_reference_must_be_in_depends_on(config_tree) -> None:
    config = _full_config(config_tree)
    report = next(stage for stage in config.stages if stage.type == "report")
    report.depends_on = ["build", "poc"]
    with pytest.raises(ValueError, match="depends_on 未包含"):
        validate_workflow(config, build_stage_registry(), build_plugin_registry())


# ── 编译执行：超时隔离 / 失败级联 / report 永续 / 降级边 ─────────────────────


class _StubRecord:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.skipped: tuple[str, list[str]] | None = None
        self.failed: list[str] = []

    def start_stage(self, stage_id: str, *_args) -> str:
        self.calls.append(f"start:{stage_id}")
        return stage_id

    def complete_stage(self, *_args, **_kwargs) -> None:
        pass

    def fail_stage(self, attempt: str, _error: BaseException) -> None:
        self.failed.append(attempt)

    def skip_stage(self, stage_id: str, _type: str, because: list[str]) -> None:
        self.skipped = (stage_id, because)


def _run_graph(config, registry, handler, record=None):
    record = record or _StubRecord()
    context = StageContext(
        experiment_id="test",
        experiment_config=config,
        target_path=Path.cwd(),
        temporary_root=Path.cwd(),
        record=record,
        models=SimpleNamespace(),
        plugins=SimpleNamespace(),
    )
    graph = compile_workflow(config, registry, context)
    result = asyncio.run(
        graph.ainvoke(
            {
                "experiment_id": "test",
                "target_path": str(Path.cwd()),
                "languages": ["python"],
                "stage_outputs": {},
            }
        )
    )
    return result, record


def test_stage_timeout_is_isolated_not_fatal() -> None:
    async def slow_handler(_state, _context, _config):
        await asyncio.sleep(1)
        return StageExecution(output={}, updates={}, metrics={})

    raw = _stage("slow", [])
    raw["type"] = "slow"
    raw["config"]["timeout_seconds"] = 0.01
    config = _config([raw])
    registry = StageRegistry()
    registry.register(StageDefinition("slow", BaseStageConfig, slow_handler, frozenset()))
    record = _StubRecord()
    result, record = _run_graph(config, registry, slow_handler, record)

    assert record.failed == ["slow"]
    outcome = result["stage_outcomes"]["slow"]
    assert outcome["status"] == "failed"
    assert outcome["type"] == "TimeoutError"


def test_retry_recovers_transient_failure() -> None:
    attempts = {"n": 0}

    async def flaky(_state, _context, _config):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise RuntimeError("transient")
        return StageExecution(output={"ok": True}, updates={}, metrics={})

    registry = StageRegistry()
    registry.register(StageDefinition("prepare", BaseStageConfig, flaky, frozenset()))
    raw = _stage("prepare", [])
    raw["config"]["retry"]["max_attempts"] = 2
    config = _config([raw])
    result, record = _run_graph(config, registry, flaky)

    assert attempts["n"] == 2
    assert result["stage_outcomes"]["prepare"] == {"status": "completed"}
    assert result["stage_outputs"]["prepare"] == {"ok": True}
    # 首次 attempt 失败如实封存，重试成功不撤销该失败留痕
    assert record.failed == ["prepare"]


def test_retry_exhausted_failure_is_isolated() -> None:
    async def always_fail(_state, _context, _config):
        raise RuntimeError("boom")

    registry = StageRegistry()
    registry.register(StageDefinition("prepare", BaseStageConfig, always_fail, frozenset()))
    raw = _stage("prepare", [])
    raw["config"]["retry"]["max_attempts"] = 3
    config = _config([raw])
    result, record = _run_graph(config, registry, always_fail)

    assert len(record.failed) == 3
    assert result["stage_outcomes"]["prepare"]["status"] == "failed"


def test_failure_cascades_skip_but_report_runs() -> None:
    executed: list[str] = []

    async def handler(_state, _context, config):
        name = config.settings["_stage_id"]
        executed.append(name)
        if name == "autofind":
            raise RuntimeError("boom")
        return StageExecution(output={"ok": name}, updates={}, metrics={})

    def typed(stage_id: str, stage_type: str, depends: list[str]) -> dict:
        value = _stage(stage_id, depends)
        value["type"] = stage_type
        value["config"]["settings"] = {"_stage_id": stage_id}
        return value

    config = _config(
        [
            typed("prepare", "prepare", []),
            typed("autofind", "autonomous_discovery", ["prepare"]),
            typed("build", "build", ["prepare", "autofind"]),
            typed("report", "report", ["autofind", "build"]),
        ]
    )
    registry = StageRegistry()
    for stage_type in ("prepare", "autonomous_discovery", "build", "report"):
        registry.register(StageDefinition(stage_type, BaseStageConfig, handler, frozenset()))
    record = _StubRecord()
    result, record = _run_graph(config, registry, handler, record)

    outcomes = result["stage_outcomes"]
    assert outcomes["prepare"] == {"status": "completed"}
    assert outcomes["autofind"]["status"] == "failed"
    # build 硬依赖 autofind → 级联跳过；report 永续执行
    assert outcomes["build"]["status"] == "skipped"
    assert outcomes["build"]["skipped_because"] == ["autofind"]
    assert outcomes["report"] == {"status": "completed"}
    assert record.skipped == ("build", ["autofind"])
    assert "report" in executed


def test_poc_degrades_when_autofind_fails() -> None:
    from pydantic import BaseModel

    from vulnscan.workflow.registry import BaseStageConfig

    class _PocSettings(BaseModel):
        build_stage_id: str
        vulnerability_source_stage_ids: list[str]

    class _PocCfg(BaseStageConfig):
        settings: _PocSettings

    executed: list[str] = []

    async def handler(_state, _context, config):
        name = (
            config.settings["_stage_id"]
            if isinstance(config.settings, dict)
            else _context.experiment_config
            and next(
                stage.id
                for stage in _context.experiment_config.stages
                if stage.type == "poc"
            )
        )
        executed.append(name)
        if name == "autofind":
            raise RuntimeError("boom")
        return StageExecution(output={"ok": name}, updates={}, metrics={})

    def typed(stage_id: str, stage_type: str, depends: list[str]) -> dict:
        value = _stage(stage_id, depends)
        value["type"] = stage_type
        if stage_type == "poc":
            value["config"]["settings"] = {
                "build_stage_id": "build",
                "vulnerability_source_stage_ids": ["autofind"],
            }
        else:
            value["config"]["settings"] = {"_stage_id": stage_id}
        return value

    config = _config(
        [
            typed("prepare", "prepare", []),
            typed("autofind", "autonomous_discovery", ["prepare"]),
            typed("build", "build", ["prepare", "autofind"]),
            typed("poc", "poc", ["build", "autofind"]),
        ]
    )
    registry = StageRegistry()
    registry.register(StageDefinition("prepare", BaseStageConfig, handler, frozenset()))
    registry.register(
        StageDefinition("autonomous_discovery", BaseStageConfig, handler, frozenset())
    )
    registry.register(StageDefinition("build", BaseStageConfig, handler, frozenset()))
    registry.register(StageDefinition("poc", _PocCfg, handler, frozenset()))
    # build 硬依赖 autofind 会级联跳过；此处改用不依赖 autofind 的 build 以验证 poc 容错边
    build_stage = next(stage for stage in config.stages if stage.id == "build")
    build_stage.depends_on = ["prepare"]
    result, _record = _run_graph(config, registry, handler)

    assert result["stage_outcomes"]["autofind"]["status"] == "failed"
    assert result["stage_outcomes"]["build"] == {"status": "completed"}
    assert result["stage_outcomes"]["poc"] == {"status": "completed"}
    assert "poc" in executed
