"""PluginExecutor.run_tool 测试：args 校验、agent_tool handler 三参调用、失败抛异常。"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import BaseModel, ConfigDict

from vulnscan.plugins.runtime import (
    PluginContext,
    PluginDefinition,
    PluginExecution,
    PluginExecutor,
    PluginRegistry,
)
from vulnscan.runner.config import PluginConfig
from vulnscan.runner.record import PluginAttempt


class _ToolConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    greeting: str


class _ToolArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str


class _FakeRecord:
    """最小记录桩：记录 start/complete/fail 调用。"""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.events: list[str] = []

    def start_plugin(self, *, stage_id, plugin_id, plugin_kind, input_data) -> PluginAttempt:
        self.events.append("start")
        return PluginAttempt(
            stage_id=stage_id,
            plugin_id=plugin_id,
            plugin_kind=plugin_kind,
            number=1,
            root=self.root,
            started_at=datetime.now(UTC).isoformat(),
        )

    def complete_plugin(self, attempt, output, metrics) -> None:
        self.events.append("complete")

    def fail_plugin(self, attempt, error) -> None:
        self.events.append("fail")


def _registry() -> PluginRegistry:
    registry = PluginRegistry()

    async def _handler(
        _ctx: PluginContext, config: _ToolConfig, args: _ToolArgs
    ) -> PluginExecution:
        return PluginExecution(
            output={"msg": f"{config.greeting} {args.name}"},
            updates={},
            metrics={},
        )

    registry.register(
        PluginDefinition(
            id="greeter",
            kind="agent_tool",
            config_model=_ToolConfig,
            handler=_handler,
            args_model=_ToolArgs,
            tool_description="greets",
        )
    )
    # 非 agent_tool，用于验证 run_tool 拒绝非工具插件
    registry.register(
        PluginDefinition(
            id="not_tool",
            kind="tool",
            config_model=_ToolConfig,
            handler=_handler,
        )
    )
    return registry


def _executor(tmp_path: Path) -> tuple[PluginExecutor, _FakeRecord]:
    record = _FakeRecord(tmp_path)
    executor = PluginExecutor(
        registry=_registry(),
        record=record,  # type: ignore[arg-type]
        target_path=tmp_path,
        temporary_root=tmp_path,
        models=None,
    )
    return executor, record


def test_run_tool_calls_agent_tool_handler(tmp_path: Path) -> None:
    executor, record = _executor(tmp_path)
    plugin = PluginConfig(id="greeter", enabled=True, config={"greeting": "hello"})
    result = asyncio.run(
        executor.run_tool(
            stage_id="s",
            plugin=plugin,
            working_path=tmp_path,
            args={"name": "world"},
        )
    )
    assert result.output["msg"] == "hello world"
    assert record.events == ["start", "complete"]


def test_run_tool_rejects_non_agent_tool(tmp_path: Path) -> None:
    executor, _ = _executor(tmp_path)
    plugin = PluginConfig(id="not_tool", enabled=True, config={"greeting": "hi"})
    with pytest.raises(ValueError, match="仅执行 agent_tool"):
        asyncio.run(
            executor.run_tool(
                stage_id="s", plugin=plugin, working_path=tmp_path, args={"name": "x"}
            )
        )


def test_run_tool_rejects_disabled(tmp_path: Path) -> None:
    executor, _ = _executor(tmp_path)
    plugin = PluginConfig(id="greeter", enabled=False, config={"greeting": "hi"})
    with pytest.raises(ValueError, match="已禁用"):
        asyncio.run(
            executor.run_tool(
                stage_id="s", plugin=plugin, working_path=tmp_path, args={"name": "x"}
            )
        )


def test_run_tool_invalid_args_fails_plugin(tmp_path: Path) -> None:
    executor, record = _executor(tmp_path)
    plugin = PluginConfig(id="greeter", enabled=True, config={"greeting": "hi"})
    with pytest.raises(Exception):
        asyncio.run(executor.run_tool(stage_id="s", plugin=plugin, working_path=tmp_path, args={}))
    assert record.events == ["start", "fail"]
