"""Stage Type 注册表（精简五阶段版）。"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, TYPE_CHECKING

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.runner.config import ExperimentConfig, PluginConfig

if TYPE_CHECKING:
    from vulnscan.plugins.runtime import PluginExecutor


class RetryConfig(BaseModel):
    """显式映射到 LangGraph RetryPolicy 的配置。"""

    model_config = ConfigDict(extra="forbid")

    initial_interval_seconds: float = Field(ge=0)
    backoff_factor: float = Field(ge=1)
    max_interval_seconds: float = Field(ge=0)
    max_attempts: int = Field(ge=1)
    jitter: bool


class BaseStageConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timeout_seconds: float = Field(gt=0)
    retry: RetryConfig
    plugins: list[PluginConfig]
    settings: dict[str, Any]


@dataclass(frozen=True)
class StageExecution:
    """Stage 实现返回给 LangGraph 和记录器的结果。"""

    output: dict[str, Any]
    updates: dict[str, Any]
    metrics: dict[str, int | float]
    # degraded Stage 不计入实验 completed 判定、不被 Resume 白名单复用。
    degraded: bool = False


@dataclass(frozen=True)
class StageContext:
    """Stage 执行需要但不属于 LangGraph State 的只读上下文。"""

    experiment_id: str
    experiment_config: ExperimentConfig
    target_path: Path
    temporary_root: Path
    record: Any
    models: Any
    plugins: PluginExecutor


StageHandler = Callable[[dict[str, Any], StageContext, BaseModel], Awaitable[StageExecution]]


@dataclass(frozen=True)
class StageDefinition:
    type: str
    config_model: type[BaseModel]
    handler: StageHandler
    plugin_kinds: frozenset[str]


class StageRegistry:
    """以稳定 Stage Type 找到配置模型和节点实现。"""

    def __init__(self) -> None:
        self._definitions: dict[str, StageDefinition] = {}

    def register(self, definition: StageDefinition) -> None:
        if definition.type in self._definitions:
            raise ValueError(f"Stage Type 重复注册: {definition.type}")
        self._definitions[definition.type] = definition

    def resolve(self, stage_type: str) -> StageDefinition:
        try:
            return self._definitions[stage_type]
        except KeyError as exc:
            raise ValueError(f"无法识别的 Stage Type: {stage_type}") from exc


def build_stage_registry() -> StageRegistry:
    """创建精简五阶段（prepare/autofind/build/poc/report）的 Stage 注册表。"""

    from vulnscan.stages.prepare import PrepareConfig, run_prepare
    from vulnscan.stages.autonomous_discovery import (
        AutonomousDiscoveryConfig,
        run_autonomous_discovery,
    )
    from vulnscan.stages.build import BuildConfig, run_build
    from vulnscan.stages.poc import PocConfig, run_poc
    from vulnscan.stages.report import ReportConfig, run_report

    registry = StageRegistry()
    registry.register(StageDefinition("prepare", PrepareConfig, run_prepare, frozenset({"tool"})))
    registry.register(
        StageDefinition(
            "autonomous_discovery",
            AutonomousDiscoveryConfig,
            run_autonomous_discovery,
            frozenset({"agent_tool"}),
        )
    )
    registry.register(
        StageDefinition(
            "build",
            BuildConfig,
            run_build,
            frozenset({"agent_tool"}),
        )
    )
    registry.register(
        StageDefinition(
            "poc",
            PocConfig,
            run_poc,
            frozenset({"agent_tool"}),
        )
    )
    registry.register(
        StageDefinition(
            "report",
            ReportConfig,
            run_report,
            frozenset({"agent_tool"}),
        )
    )
    return registry
