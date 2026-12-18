"""用注册进临时 StageRegistry 的 probe/report 假 Stage 驱动真实 compile_workflow +
graph.ainvoke，验证： - 短链（static→dataflow）不被同批慢节点（autofind）阻塞；- handler 输入快照含已完成依赖的
outputs/updates；- 失败隔离、级联跳过、report 永续语义与边调度时代一致。
"""

from __future__ import annotations

import asyncio
import time

import pytest
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from vulnscan.runner.config import ExperimentConfig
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


class _ProbeConfig(BaseStageConfig):
    """假 Stage 配置：settings 自由 dict 携带行为指令。"""


class _StubRecord:
    """记录层桩：只保留 skip/fail 信号供断言。"""

    def __init__(self) -> None:
        self.skipped: list[tuple[str, list[str]]] = []
        self.failed: list[str] = []

    def skip_stage(self, stage_id: str, stage_type: str, unhealthy: list[str]) -> None:
        self.skipped.append((stage_id, unhealthy))

    def start_stage(self, stage_id: str, stage_type: str, input_data: Any) -> dict:
        return {"stage_id": stage_id, "number": 1}

    def complete_stage(
        self, attempt: dict, output: dict, metrics: dict, *, degraded: bool = False
    ) -> None:
        pass

    def fail_stage(self, attempt: dict, error: BaseException) -> None:
        self.failed.append(attempt["stage_id"])


def _stage(
    stage_id: str,
    *,
    stage_type: str = "probe",
    depends_on: list[str] | None = None,
    enabled: bool = True,
) -> dict:
    return {
        "id": stage_id,
        "type": stage_type,
        "enabled": enabled,
        "depends_on": depends_on or [],
        "config": {
            "timeout_seconds": 30,
            "retry": dict(_RETRY),
            "plugins": [],
            "settings": {},
        },
    }


def _config(stages: list[dict]) -> ExperimentConfig:
    return ExperimentConfig.model_validate(
        {
            "schema_version": 14,
            "name": "barrier-test",
            "target": {"path": str(Path.cwd()), "languages": ["python"]},
            "models": [
                {
                    "id": "m",
                    "provider": "openai_compatible",
                    "api_style": "chat_completions",
                    "model": "m",
                    "base_url": "http://x",
                    "api_key_env": "X",
                    "timeout_seconds": 30,
                    "max_retries": 0,
                    "temperature": 0.0,
                    "seed": None,
                }
            ],
            "stages": stages,
        }
    )


def _registry_and_context(
    behaviors: dict[str, Any], timings: dict[str, float], record: _StubRecord
) -> tuple[StageRegistry, StageContext]:
    """注册 probe/report 假类型；behaviors 控制输出/更新/异常，timings 控制时长。"""

    async def _handler(state: dict, context: StageContext, config: BaseModel):
        stage_id = config.settings.get("_stage_id")
        timings.setdefault(f"{stage_id}:start", time.monotonic())
        duration = float(config.settings.get("duration", 0))
        if duration:
            await asyncio.sleep(duration)
        behavior = behaviors.get(stage_id, {})
        if behavior.get("raise"):
            raise RuntimeError(f"{stage_id} boom")
        timings[f"{stage_id}:end"] = time.monotonic()
        return StageExecution(
            output={"marker": behavior.get("output", f"{stage_id}-out")},
            updates=behavior.get("updates", {}),
            metrics={},
        )

    registry = StageRegistry()
    for stage_type in ("probe", "report"):
        registry.register(
            StageDefinition(
                type=stage_type,
                config_model=_ProbeConfig,
                handler=_handler,
                plugin_kinds=frozenset(),
            )
        )
    config = ExperimentConfig.model_validate(
        {
            "schema_version": 14,
            "name": "ctx",
            "target": {"path": ".", "languages": ["python"]},
            "models": [],
            "stages": [],
        }
    )
    context = StageContext(
        experiment_id="exp",
        experiment_config=config,
        target_path=Path("."),
        temporary_root=Path("."),
        record=record,
        models=None,
        plugins=None,
    )
    return registry, context


def _inject_stage_ids(stages: list[dict]) -> list[dict]:
    """把 stage id 注入 settings._stage_id 供 handler 识别自身。"""

    for stage in stages:
        stage["config"]["settings"]["_stage_id"] = stage["id"]
    return stages


async def _run(stages: list[dict]) -> tuple[dict[str, Any], dict[str, float], _StubRecord]:
    behaviors: dict[str, Any] = {}
    for stage in stages:
        behaviors[stage["id"]] = stage["config"]["settings"].get("behavior", {})
    timings: dict[str, float] = {}
    record = _StubRecord()
    registry, context = _registry_and_context(behaviors, timings, record)
    graph = compile_workflow(_config(stages), registry, context)
    result = await graph.ainvoke({"stage_outputs": {}, "stage_outcomes": {}})
    return result, timings, record


@pytest.mark.anyio
async def test_short_chain_not_blocked_by_slow_sibling() -> None:

    stages = _inject_stage_ids(
        [
            _stage("prepare", depends_on=[]),
            _stage("static", depends_on=["prepare"]),
            _stage("dataflow", depends_on=["prepare", "static"]),
            _stage("autofind", depends_on=["prepare"]),
        ]
    )
    by_id = {s["id"]: s for s in stages}
    by_id["prepare"]["config"]["settings"]["duration"] = 0.05
    by_id["static"]["config"]["settings"]["duration"] = 0.1
    by_id["dataflow"]["config"]["settings"]["duration"] = 0.05
    by_id["autofind"]["config"]["settings"]["duration"] = 1.2

    result, timings, record = await _run(stages)

    # dataflow 在 static 完成后立即结束，远早于 autofind
    assert timings["dataflow:end"] - timings["static:end"] < 0.6
    assert timings["dataflow:end"] < timings["autofind:end"]
    assert result["stage_outcomes"]["autofind"]["status"] == "completed"
    assert record.skipped == []


@pytest.mark.anyio
async def test_handler_input_snapshots_dependency_outputs_and_updates() -> None:
    """handler 输入快照：已完成依赖的 outputs 与状态更新可见。"""

    seen: dict[str, Any] = {}

    async def spy_handler(state: dict, context: StageContext, config: BaseModel):
        stage_id = config.settings.get("_stage_id")
        behavior = behaviors.get(stage_id, {})
        if stage_id == "verify":
            seen["outputs"] = dict(state.get("stage_outputs", {}))
            seen["working_path"] = state.get("working_path")
        timings.setdefault(f"{stage_id}:start", time.monotonic())
        return StageExecution(
            output={"marker": behavior.get("output", f"{stage_id}-out")},
            updates=behavior.get("updates", {}),
            metrics={},
        )

    stages = _inject_stage_ids(
        [
            _stage("prepare", depends_on=[]),
            _stage("static", depends_on=["prepare"]),
            _stage("verify", depends_on=["static"]),
        ]
    )
    by_id = {s["id"]: s for s in stages}
    by_id["prepare"]["config"]["settings"]["behavior"] = {"updates": {"working_path": "/tmp/w"}}
    by_id["static"]["config"]["settings"]["behavior"] = {"output": "static-out"}

    behaviors = {sid: s["config"]["settings"].get("behavior", {}) for sid, s in by_id.items()}
    timings: dict[str, float] = {}
    record = _StubRecord()
    registry, context = _registry_and_context(behaviors, timings, record)
    # 替换为 spy handler
    registry._definitions["probe"] = StageDefinition(
        type="probe",
        config_model=_ProbeConfig,
        handler=spy_handler,
        plugin_kinds=frozenset(),
    )
    graph = compile_workflow(_config(stages), registry, context)
    await graph.ainvoke({"stage_outputs": {}, "stage_outcomes": {}})

    assert seen["outputs"]["static"] == {"marker": "static-out"}
    assert seen["working_path"] == "/tmp/w"


@pytest.mark.anyio
async def test_failure_isolation_and_cascade_skip() -> None:
    """失败封存不冒泡；依赖失败的健康 Stage 级联跳过；旁支照常完成。"""

    stages = _inject_stage_ids(
        [
            _stage("prepare", depends_on=[]),
            _stage("static", depends_on=["prepare"]),
            _stage("verify", depends_on=["static"]),
            _stage("autofind", depends_on=["prepare"]),
        ]
    )
    by_id = {s["id"]: s for s in stages}
    by_id["static"]["config"]["settings"]["behavior"] = {"raise": True}

    result, timings, record = await _run(stages)

    assert result["stage_outcomes"]["static"]["status"] == "failed"
    assert result["stage_outcomes"]["verify"]["status"] == "skipped"
    assert result["stage_outcomes"]["verify"]["skipped_because"] == ["static"]
    assert result["stage_outcomes"]["autofind"]["status"] == "completed"
    assert ("verify", ["static"]) in record.skipped
    # 失败 Stage 无输出，旁支输出正常归集
    assert "static" not in result["stage_outputs"]
    assert result["stage_outputs"]["autofind"]["marker"] == "autofind-out"


@pytest.mark.anyio
async def test_report_evergreen_runs_despite_failed_dependency() -> None:
    """report 豁免级联跳过：依赖失败仍执行，从快照如实汇总。"""

    stages = _inject_stage_ids(
        [
            _stage("prepare", depends_on=[]),
            _stage("verify", depends_on=["prepare"]),
            _stage("report", stage_type="report", depends_on=["verify"]),
        ]
    )
    by_id = {s["id"]: s for s in stages}
    by_id["verify"]["config"]["settings"]["behavior"] = {"raise": True}

    result, timings, record = await _run(stages)

    assert result["stage_outcomes"]["verify"]["status"] == "failed"
    assert result["stage_outcomes"]["report"]["status"] == "completed"
    assert record.skipped == []
