"""插件定义、调用与实验记录之间的唯一运行时接缝。"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable

from pydantic import BaseModel, ConfigDict

from vulnscan.llm.scope import interaction_scope
from vulnscan.plugins.agent_tools._json_coerce import normalize_args_against_schema
from vulnscan.runner.config import PluginConfig
from vulnscan.runner.record import ExperimentRecord


class EmptyPluginConfig(BaseModel):
    """不接受参数的插件仍需显式提供空 config。"""

    model_config = ConfigDict(extra="forbid")


@dataclass(frozen=True)
class PluginExecution:
    output: dict[str, Any]
    updates: dict[str, Any]
    metrics: dict[str, int | float]


@dataclass(frozen=True)
class PluginContext:
    """插件需要的运行上下文；attempt_root 是它唯一可写的记录目录。"""

    stage_id: str
    target_path: Path
    working_path: Path
    temporary_root: Path
    attempt_root: Path
    models: Any
    input_data: dict[str, Any]


PluginHandler = Callable[[PluginContext, BaseModel], Awaitable[PluginExecution]]

AgentToolHandler = Callable[[PluginContext, BaseModel, BaseModel], Awaitable[PluginExecution]]
"""agent_tool 插件 handler：(context, config, args)。

``config`` 是 yaml 部署配置（config_model 校验后），
``args`` 是 LLM 经 function-calling 传入的调用入参（args_model 校验后）。
与 PluginHandler 的区别仅在第三个参数——agent_tool 的入参由模型生成。
"""


@dataclass(frozen=True)
class PluginDefinition:
    """一个稳定 Plugin ID 对应的种类、配置模型和实现。"""

    id: str
    kind: str
    config_model: type[BaseModel]
    handler: PluginHandler
    languages: frozenset[str] | None = None
    capabilities: frozenset[str] = frozenset()
    # ── agent_tool 专用（kind=="agent_tool" 时必填）──
    args_model: type[BaseModel] | None = None
    tool_description: str | None = None
    # claim 工具的正确调用结构示例：agent runtime 熔断时 注入给模型。只有 record_* 类 claim 工具需要提供；None 表示不参与熔断示例。
    claim_example: str | None = None


def agent_tool_schema(
    definition: PluginDefinition, plugin_config: dict[str, Any] | None = None
) -> dict[str, object]:
    """把一个 agent_tool PluginDefinition 派生为 LLM function-calling 的工具描述。

    plugin_config 传该阶段 YAML 中此插件的 config 原始字典。run_shell/batch_shell 声明了
    allowed_commands 时把实际白名单动态拼入 description——静态描述与 阶段白名单不一致会诱导 agent 调用被拒命令（croc 实验
    poc 阶段 ls 被拒 14 次 的根因：描述举例 ls 而白名单无 ls）。白名单本身仍是 YAML 唯一行为源， 此处只做透传展示。
    """

    if definition.args_model is None:
        raise ValueError(f"agent_tool {definition.id} 缺少 args_model")
    description = definition.tool_description or ""
    if definition.id in ("run_shell", "batch_shell") and plugin_config:
        allowed = plugin_config.get("allowed_commands")
        if isinstance(allowed, list) and allowed:
            description += f" 本阶段实际白名单: {', '.join(map(str, allowed))}。"
    return {
        "name": definition.id,
        "description": description,
        "parameters": definition.args_model.model_json_schema(),
    }


class PluginRegistry:
    """保存源码内可用插件；YAML 只负责选择和配置它们。"""

    def __init__(self) -> None:
        self._definitions: dict[str, PluginDefinition] = {}

    def register(self, definition: PluginDefinition) -> None:
        if definition.id in self._definitions:
            raise ValueError(f"Plugin ID 重复注册: {definition.id}")
        self._definitions[definition.id] = definition

    def resolve(self, plugin_id: str) -> PluginDefinition:
        try:
            return self._definitions[plugin_id]
        except KeyError as exc:
            raise ValueError(f"无法识别的 Plugin ID: {plugin_id}") from exc

    def validate(self, plugin: PluginConfig) -> BaseModel:
        definition = self.resolve(plugin.id)
        return definition.config_model.model_validate(plugin.config)


class PluginExecutor:
    """统一执行插件，并无条件产生 input/output/error 与 attempt 元数据。"""

    def __init__(
        self,
        *,
        registry: PluginRegistry,
        record: ExperimentRecord,
        target_path: Path,
        temporary_root: Path,
        models: Any,
    ) -> None:
        self.registry = registry
        self.record = record
        self.target_path = target_path
        self.temporary_root = temporary_root
        self.models = models

    async def run(
        self,
        *,
        stage_id: str,
        plugin: PluginConfig,
        working_path: Path,
        input_data: dict[str, Any],
        expected_kind: str | None = None,
    ) -> PluginExecution:
        if not plugin.enabled:
            raise ValueError(f"不能调用已禁用 Plugin: {plugin.id}")
        definition = self.registry.resolve(plugin.id)
        if expected_kind is not None and definition.kind != expected_kind:
            raise ValueError(
                f"Stage {stage_id} 需要 {expected_kind} Plugin，"
                f"但 {plugin.id} 的种类是 {definition.kind}"
            )
        parsed_config = definition.config_model.model_validate(plugin.config)
        attempt = self.record.start_plugin(
            stage_id=stage_id,
            plugin_id=plugin.id,
            plugin_kind=definition.kind,
            input_data={"input": input_data, "config": plugin.config},
        )
        context = PluginContext(
            stage_id=stage_id,
            target_path=self.target_path,
            working_path=working_path,
            temporary_root=self.temporary_root,
            attempt_root=attempt.root,
            models=self.models,
            input_data=input_data,
        )
        try:
            with interaction_scope(
                stage_id=stage_id,
                plugin_id=plugin.id,
                attempt_id=f"{attempt.number:03d}",
            ):
                result = await definition.handler(context, parsed_config)
            self.record.complete_plugin(attempt, result.output, result.metrics)
            return result
        except BaseException as exc:
            self.record.fail_plugin(attempt, exc)
            raise

    async def run_tool(
        self,
        *,
        stage_id: str,
        plugin: PluginConfig,
        working_path: Path,
        args: dict[str, Any],
    ) -> PluginExecution:
        """执行一个 agent_tool 插件（ReAct agent 循环调用入口）。

        与 ``run`` 的区别：入参 ``args`` 由 LLM 经 function-calling 生成， 额外用 ``args_model``
        校验；handler 收到三个参数 (context, config, args)。失败必抛异常并
        fail_plugin（遵循"插件失败必抛异常"约束）。
        """

        if not plugin.enabled:
            raise ValueError(f"不能调用已禁用 Plugin: {plugin.id}")
        definition = self.registry.resolve(plugin.id)
        if definition.kind != "agent_tool":
            raise ValueError(f"run_tool 仅执行 agent_tool，{plugin.id} 的种类是 {definition.kind}")
        if definition.args_model is None or definition.tool_description is None:
            raise ValueError(f"agent_tool {plugin.id} 未声明 args_model/tool_description")
        parsed_config = definition.config_model.model_validate(plugin.config)
        attempt = self.record.start_plugin(
            stage_id=stage_id,
            plugin_id=plugin.id,
            plugin_kind=definition.kind,
            input_data={"input": args, "config": plugin.config},
        )
        context = PluginContext(
            stage_id=stage_id,
            target_path=self.target_path,
            working_path=working_path,
            temporary_root=self.temporary_root,
            attempt_root=attempt.root,
            models=self.models,
            input_data=args,
        )
        try:
            with interaction_scope(
                stage_id=stage_id,
                plugin_id=plugin.id,
                attempt_id=f"{attempt.number:03d}",
            ):
                # args_model 校验在 start_plugin 之后，使 LLM 传参错误也被封存为 fail。
                normalized_args, _ = normalize_args_against_schema(
                    args, definition.args_model.model_json_schema()
                )
                parsed_args = definition.args_model.model_validate(normalized_args)
                # agent_tool handler 是 3 参数 (context, config, args)。
                result = await definition.handler(context, parsed_config, parsed_args)
            self.record.complete_plugin(attempt, result.output, result.metrics)
            return result
        except BaseException as exc:
            self.record.fail_plugin(attempt, exc)
            raise
