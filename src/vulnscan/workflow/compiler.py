"""将已校验的 Stage 配置编译为 LangGraph。"""

from __future__ import annotations

import asyncio
import random
from collections import deque
from typing import Any

from langgraph.graph import END, START, StateGraph

from vulnscan.workflow.scheduler import StageScheduler

from vulnscan.llm.scope import interaction_scope
from vulnscan.runner.config import ExperimentConfig, StageConfig
from vulnscan.plugins.runtime import PluginRegistry
from vulnscan.workflow.registry import (
    BaseStageConfig,
    RetryConfig,
    StageContext,
    StageRegistry,
)
from vulnscan.workflow.state import WorkflowState


# Resume 复用白名单：输出为纯数据 JSON 的 Stage 类型，completed 输出可被续跑直接复用（节点短路回填）。prepare 输出全是临时绝对路径、
# build/poc 输出引用易失环境（compose 文件/容器现场），三者恒重跑—— build/poc 重跑仍可经 Agent Checkpoint 从断点继续。
RESUMABLE_STAGE_TYPES = frozenset(
    {
        "autonomous_discovery",
        "report",
    }
)


# 候选消费边失败容错：(消费 Stage 类型, 提供 Stage 类型) 对—— 提供者 failed/skipped 时消费 Stage 不跳过，而是以空/部分输入降级执行
# （degraded_inputs 溯源）。精简版仅保留 ("poc", "autonomous_discovery")：autofind 失败时
# poc 照常以空任务降级完成。其余依赖（prepare→*、build→poc）为硬依赖，维持级联跳过；report 维持永续豁免。
DEGRADED_DEPENDENCY_EDGES = frozenset(
    {
        # autofind 失败时 poc 仍以空任务降级执行（不级联跳过）
        ("poc", "autonomous_discovery"),
    }
)


def _validate_cross_stage_references(
    config: ExperimentConfig, parsed: dict[str, BaseStageConfig]
) -> None:
    """校验跨 Stage 引用（poc/report 的 settings 引用）。

    遵循「预检优先于运行失败」：引用必须指向存在且启用的 Stage、类型匹配、
    且被本阶段 depends_on 显式包含。只校验启用 Stage。
    """

    enabled_by_id = {stage.id: stage for stage in config.stages if stage.enabled}

    def require_ref(stage: StageConfig, field: str, ref: str, expected_type: str) -> None:
        target = enabled_by_id.get(ref)
        if target is None:
            raise ValueError(f"Stage {stage.id} 的 {field} 引用了不存在或未启用的 Stage: {ref}")
        if target.type != expected_type:
            raise ValueError(
                f"Stage {stage.id} 的 {field} 引用了 {ref}，"
                f"但其类型为 {target.type}（应为 {expected_type}）"
            )
        if ref not in stage.depends_on:
            raise ValueError(f"Stage {stage.id} 引用了 {ref}，但 depends_on 未包含它")

    for stage in config.stages:
        if not stage.enabled:
            continue
        settings = getattr(parsed[stage.id], "settings", None)
        if stage.type == "poc":
            build_id = getattr(settings, "build_stage_id", None)
            if isinstance(build_id, str) and build_id:
                require_ref(stage, "build_stage_id", build_id, "build")
            source_ids = getattr(settings, "vulnerability_source_stage_ids", None) or []
            if not source_ids:
                raise ValueError(
                    f"Stage {stage.id} 必须声明 vulnerability_source_stage_ids 作为漏洞来源"
                )
            for source_id in source_ids:
                require_ref(
                    stage,
                    "vulnerability_source_stage_ids",
                    source_id,
                    "autonomous_discovery",
                )
        elif stage.type == "report":
            for field, expected_type in (
                ("autonomous_discovery_stage_id", "autonomous_discovery"),
                ("build_stage_id", "build"),
                ("poc_stage_id", "poc"),
            ):
                ref = getattr(settings, field, None)
                if isinstance(ref, str) and ref:
                    require_ref(stage, field, ref, expected_type)


def validate_workflow(
    config: ExperimentConfig,
    registry: StageRegistry,
    plugin_registry: PluginRegistry | None = None,
) -> dict[str, BaseStageConfig]:
    """在创建 Experiment 前完成类型、依赖与 DAG 校验。"""

    parsed: dict[str, BaseStageConfig] = {}
    by_id = {stage.id: stage for stage in config.stages}
    for stage in config.stages:
        definition = registry.resolve(stage.type)
        parsed[stage.id] = definition.config_model.model_validate(stage.config)
        if plugin_registry is not None:
            for plugin in parsed[stage.id].plugins:
                plugin_definition = plugin_registry.resolve(plugin.id)
                plugin_registry.validate(plugin)
                if plugin_definition.kind not in definition.plugin_kinds:
                    raise ValueError(
                        f"Stage {stage.id} 不接受 {plugin_definition.kind} Plugin: {plugin.id}"
                    )
                if (
                    plugin.enabled
                    and plugin_definition.languages is not None
                    and not plugin_definition.languages.intersection(config.target.languages)
                ):
                    raise ValueError(
                        f"启用 Plugin {plugin.id} 不适用于 target.languages: "
                        f"{config.target.languages}"
                    )
                if plugin_definition.kind == "agent_tool" and (
                    plugin_definition.args_model is None
                    or plugin_definition.tool_description is None
                ):
                    raise ValueError(f"agent_tool {plugin.id} 未声明 args_model/tool_description")

    enabled = {stage.id for stage in config.stages if stage.enabled}
    for stage in config.stages:
        if not stage.enabled:
            continue
        disabled_dependencies = set(stage.depends_on) - enabled
        if disabled_dependencies:
            raise ValueError(
                f"启用 Stage {stage.id} 依赖了禁用 Stage: {sorted(disabled_dependencies)}"
            )
    _validate_acyclic([by_id[stage_id] for stage_id in enabled])
    _validate_cross_stage_references(config, parsed)
    return parsed


def _validate_acyclic(stages: list[StageConfig]) -> None:
    enabled = {stage.id for stage in stages}
    indegree = {stage.id: 0 for stage in stages}
    downstream: dict[str, list[str]] = {stage.id: [] for stage in stages}
    for stage in stages:
        for dependency in stage.depends_on:
            if dependency not in enabled:
                continue
            indegree[stage.id] += 1
            downstream[dependency].append(stage.id)
    queue = deque(stage_id for stage_id, degree in indegree.items() if degree == 0)
    visited = 0
    while queue:
        current = queue.popleft()
        visited += 1
        for target in downstream[current]:
            indegree[target] -= 1
            if indegree[target] == 0:
                queue.append(target)
    if visited != len(stages):
        raise ValueError("启用 Stage 的 depends_on 构成了环")


def _retry_interval_seconds(retry: RetryConfig, attempt_no: int) -> float:
    """按 YAML 声明计算第 attempt_no 次失败后的退避间隔（秒）。"""

    interval = float(retry.initial_interval_seconds) * (
        float(retry.backoff_factor) ** max(attempt_no - 1, 0)
    )
    if retry.max_interval_seconds > 0:
        interval = min(interval, float(retry.max_interval_seconds))
    if retry.jitter and interval > 0:
        interval = random.uniform(0, interval)
    return interval


def compile_workflow(
    config: ExperimentConfig,
    registry: StageRegistry,
    context: StageContext,
):
    """编译为扁平单超级步图 + 节点内事件屏障调度。

    LangGraph 的 Pregel 批语义下，depends_on 编译为边必然产生超级步 阻塞（同批最慢节点拖住后续全部超级步）。本函数改为：图上全部启用
    Stage 从 START 直连、直连 END（单超级步并发执行）；依赖等待由 StageScheduler 的完成事件在节点包装层承担——依赖一满足立即执行，
    static→dataflow→verify 不再等 autofind。

    Stage 失败不向 LangGraph 冒泡而是写入 stage_outcomes，依赖未全部成功的 Stage 级联 跳过（report
    例外：永续执行，如实报告缺失）。外部取消（CancelledError）不可隔离，屏障等待与执行期间均冒泡终止全图。

    handler 输入快照 = 初始 state ∪ 已完成 Stage 的 updates/outputs（宽松可见性：report 合法地全量汇总；其余
    Stage 按跨阶段引用校验 只读已声明依赖）。
    """

    parsed = validate_workflow(config, registry)
    enabled_stages = [stage for stage in config.stages if stage.enabled]
    if not enabled_stages:
        raise ValueError("至少需要启用一个 Stage")

    scheduler = StageScheduler([stage.id for stage in enabled_stages])
    enabled_ids = {stage.id for stage in enabled_stages}
    stage_types = {stage.id: stage.type for stage in enabled_stages}
    graph = StateGraph(WorkflowState)

    for stage in enabled_stages:
        definition = registry.resolve(stage.type)
        stage_config = parsed[stage.id]
        retry = stage_config.retry

        async def node(
            state: WorkflowState,
            *,
            current_stage: StageConfig = stage,
            current_definition=definition,
            current_config: BaseStageConfig = stage_config,
        ) -> dict[str, Any]:
            # Resume 短路：initial state 预填充了可复用 Stage 的 completed 输出与结局；此处不执行 handler、不写新
            # attempt， 直接向屏障调度发布 completed 放行下游。
            restored_outcome = state.get("stage_outcomes", {}).get(current_stage.id)
            restored_output = state.get("stage_outputs", {}).get(current_stage.id)
            if (
                current_stage.type in RESUMABLE_STAGE_TYPES
                and isinstance(restored_outcome, dict)
                and restored_outcome.get("status") == "completed"
                and isinstance(restored_output, dict)
            ):
                context.record.log(
                    f"Stage 复用已封存输出（Resume）id={current_stage.id} type={current_stage.type}"
                )
                scheduler.publish(
                    current_stage.id,
                    outcome={"status": "completed"},
                    output=restored_output,
                )
                # initial state 已预填充该 Stage 的输出与结局；
                # 返回空更新（merge reducer 拒绝同一 Stage 重复写结局）。
                return {}

            dependencies = [item for item in current_stage.depends_on if item in enabled_ids]
            # 屏障：等待依赖终态（CancelledError 自然冒泡，不隔离）
            await scheduler.wait_stages(dependencies)
            outcomes = scheduler.outcome_snapshot()
            unhealthy = [
                dependency
                for dependency in dependencies
                if outcomes.get(dependency, {}).get("status") != "completed"
            ]
            tolerated = [
                dependency
                for dependency in unhealthy
                if (
                    current_stage.type,
                    stage_types.get(dependency, ""),
                )
                in DEGRADED_DEPENDENCY_EDGES
            ]
            blocking = [d for d in unhealthy if d not in tolerated]
            if blocking and current_stage.type != "report":
                context.record.skip_stage(current_stage.id, current_stage.type, blocking)
                scheduler.publish(
                    current_stage.id,
                    outcome={
                        "status": "skipped",
                        "skipped_because": blocking,
                    },
                )
                return {
                    "stage_outcomes": {
                        current_stage.id: {
                            "status": "skipped",
                            "skipped_because": blocking,
                        }
                    }
                }

            input_data = {
                **dict(state),
                **scheduler.updates_snapshot(),
                "stage_outputs": scheduler.outputs_snapshot(),
                "stage_outcomes": outcomes,
            }
            last_error: dict[str, Any] | None = None
            for attempt_no in range(1, retry.max_attempts + 1):
                attempt = context.record.start_stage(
                    current_stage.id, current_stage.type, input_data
                )
                try:
                    with interaction_scope(stage_id=current_stage.id):
                        result = await asyncio.wait_for(
                            current_definition.handler(input_data, context, current_config),
                            timeout=current_config.timeout_seconds,
                        )
                    context.record.complete_stage(
                        attempt,
                        result.output,
                        result.metrics,
                        degraded=result.degraded,
                    )
                    outcome = {"status": "completed"}
                    if result.degraded:
                        outcome["degraded"] = True
                    scheduler.publish(
                        current_stage.id,
                        outcome=outcome,
                        output=result.output,
                        updates=result.updates,
                    )
                    return {
                        **result.updates,
                        "stage_outputs": {current_stage.id: result.output},
                        "stage_outcomes": {
                            current_stage.id: outcome,
                        },
                    }
                except asyncio.CancelledError as exc:
                    # 外部取消（进程终止/图级取消）：不可隔离，冒泡终止全图
                    context.record.fail_stage(attempt, exc)
                    raise
                except BaseException as exc:
                    context.record.fail_stage(attempt, exc)
                    last_error = {
                        "type": type(exc).__name__,
                        "message": str(exc),
                    }
                    if attempt_no < retry.max_attempts:
                        interval = _retry_interval_seconds(retry, attempt_no)
                        if interval > 0:
                            await asyncio.sleep(interval)
            # 重试耗尽：失败封存进 stage_outcomes，图继续执行其余分支
            assert last_error is not None
            scheduler.publish(
                current_stage.id,
                outcome={"status": "failed", **last_error},
            )
            return {"stage_outcomes": {current_stage.id: {"status": "failed", **last_error}}}

        graph.add_node(stage.id, node)

    # 扁平图：START→全部节点→END；依赖语义由 scheduler 屏障承载
    for stage in enabled_stages:
        graph.add_edge(START, stage.id)
        graph.add_edge(stage.id, END)
    return graph.compile()
