"""build Stage：ReAct agent 自主搭建 docker 环境并分层验证，产出 build_results。

handler 构造 system prompt、初始消息（目标语言 + UID:GID + skill 方法论 + 架构概览） 与
claim_collector，调用通用 agent_runtime.run_react_agent 执行 ReAct 循环。build agent 自主生成
docker-compose.yml（强制非 root）、起环境、按 L1-L4 分层验证， 经 record_build_result 提交环境就绪状态。build
失败不算 Stage 异常。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from vulnscan.llm.scope import current_interaction_scope
from vulnscan.logging_utils import get_logger
from vulnscan.plugins.runtime import agent_tool_schema
from vulnscan.stages.agent_runtime import AgentSettings, run_react_agent
from vulnscan.workflow.registry import BaseStageConfig, StageContext, StageExecution

logger = get_logger(__name__)


class BuildSettings(AgentSettings):
    """build agent 的循环参数继承 AgentSettings，额外需要方法论 skill 路径。

    非 None 且清单命中当前 repo 时走零 LLM 快路径（确定性重发 compose + L1 健康检查，失败回落完整 agent
    构建）；None=未启用（主干模板缺省）。
    """

    skill_path: str
    image_cache_manifest: str | None = None


class BuildConfig(BaseStageConfig):
    settings: BuildSettings


def _render_architecture(result: Any) -> str:
    """把 get_architecture 结果渲染为紧凑文本（截断防爆）。

    cbm --json 返回 {"text": "...架构描述..."}（key:value 文本），直接截断返回。
    """

    if isinstance(result, dict):
        text = result.get("text")
        if isinstance(text, str) and text.strip():
            return text[:3500]
    return ""


async def _probe_architecture(
    plugins: Any, plugin_map: dict[str, Any], working_path: Path, stage_id: str
) -> str:
    """若 codebase_memory 工具启用，主动查 get_architecture 作为初始上下文。"""

    plugin = plugin_map.get("codebase_memory")
    if plugin is None:
        return ""
    try:
        execution = await plugins.run_tool(
            stage_id=stage_id,
            plugin=plugin,
            working_path=working_path,
            args={"tool": "get_architecture", "params": {}},
        )
    except Exception:
        return ""
    return _render_architecture(execution.output.get("result"))


def _resolve_agent_tools(
    context: StageContext, plugins_cfg: list[Any]
) -> tuple[dict[str, Any], list[dict[str, object]]]:
    """解析启用的 agent_tool 插件为 plugin_map 与 LLM tools schema。"""

    plugin_map: dict[str, Any] = {}
    tools: list[dict[str, object]] = []
    for plugin in plugins_cfg:
        if not plugin.enabled:
            continue
        definition = context.plugins.registry.resolve(plugin.id)
        if definition.kind != "agent_tool":
            continue
        plugin_map[plugin.id] = plugin
        tools.append(agent_tool_schema(definition, plugin.config))
    return plugin_map, tools


def _build_claim_collector(name: str, output: dict[str, Any]) -> dict[str, Any] | None:
    if name == "record_build_result" and output.get("recorded"):
        return output.get("result")
    return None


def _initial_user_message(
    languages: list[str],
    detected: str | None,
    manifests: Any,
    uid_gid: str,
    architecture: str,
) -> str:
    parts = [
        "开始为目标项目搭建可运行的 docker 环境并验证。",
        f"目标语言: {', '.join(languages) or '未知'}",
    ]
    if detected:
        parts.append(f"检测主语言: {detected}")
    if manifests:
        parts.append(f"清单文件: {json.dumps(manifests, ensure_ascii=False)[:1000]}")
    parts.append(
        f"当前用户 UID:GID = {uid_gid}（docker-compose 每个 service 必须写死 "
        f'user: "{uid_gid}"，禁止 root 运行）'
    )
    if architecture:
        parts.append(f"\n【架构概览（codebase_memory 探测）】\n{architecture}")
    parts.append(
        "\n请规划并执行：生成 docker-compose.yml 到 tasks/build/、起环境、分层验证、"
        "用 record_build_result 提交。"
    )
    parts.append(
        "同仓库可能有并行实验在运行：若 docker compose up 报宿主端口冲突"
        "（port is already allocated），把宿主侧换成其他空闲端口（容器侧与"
        "服务间引用不变）后重试，不要放弃。"
    )
    return "\n".join(parts)


async def run_build(
    state: dict[str, Any], context: StageContext, config: BuildConfig
) -> StageExecution:
    """构造消息与 claim_collector，调用 run_react_agent；产出 build_results。"""

    stage_id = current_interaction_scope().stage_id
    if stage_id is None:
        raise RuntimeError("build 缺少当前 LangGraph 节点作用域")
    working_path_value = state.get("working_path")
    if not isinstance(working_path_value, str):
        raise ValueError("build 需要 prepare 提供 working_path")
    working_path = Path(working_path_value)
    settings = config.settings
    provider = context.models.get(settings.model_id)

    image_cache_status: dict[str, Any] | None = None
    if settings.image_cache_manifest:
        from vulnscan.stages.build_cache import try_cached_build

        attempt = await try_cached_build(
            settings.image_cache_manifest,
            context.target_path,
            working_path,
        )
        if attempt.ok and attempt.result is not None:
            logger.info(
                "build 走镜像缓存快路径：image=%s 用时 %.1fs（%s）",
                attempt.image,
                attempt.elapsed_seconds,
                attempt.reason,
            )
            output = {
                "schema": "build_results/v2",
                "agent": {
                    "model_id": settings.model_id,
                    "steps_used": 0,
                    "token_used": 0,
                    "terminated_reason": "cached_image_reuse",
                    "cost_used": 0,
                    "cache_hit_tokens": 0,
                    "cache_miss_tokens": 0,
                },
                "result": attempt.result,
            }
            return StageExecution(
                output=output,
                updates={},
                metrics={
                    "steps_used": 0,
                    "token_used": 0,
                    "cost_used": 0,
                    "build_ready": 1,
                    "image_cache_hit": 1,
                    "image_cache_elapsed_seconds": round(attempt.elapsed_seconds, 1),
                },
            )
        image_cache_status = {
            "hit": 0,
            "fallback_reason": attempt.reason,
        }
        logger.info("build 镜像缓存未命中，回落 agent 构建：%s", attempt.reason)

    plugin_map, tools = _resolve_agent_tools(context, config.plugins)
    if not tools:
        raise ValueError("build 至少需要一个启用的 agent_tool 插件")

    skill_path = Path(settings.skill_path)
    if not skill_path.is_file():
        raise FileNotFoundError(f"build skill_path 不存在: {settings.skill_path}")
    skill_text = skill_path.read_text(encoding="utf-8", errors="replace")[:50000]
    # 主机已有环境清单：与 SKILL.md 同目录的 environment.md 若存在， 作为静态后缀拼入 system prompt——agent
    # 无法用工具读到扫描器仓库内的该文件， 且静态拼接不破坏前缀缓存（内容随基线固定）。
    environment_path = skill_path.parent / "environment.md"
    if environment_path.is_file():
        environment_text = environment_path.read_text(encoding="utf-8", errors="replace")[:15000]
        skill_text = (
            f"{skill_text}\n\n---\n\n# 主机已有环境清单（第一优先级事实，"
            f"优先使用已有环境）\n\n{environment_text}"
        )

    languages = state.get("languages", []) or []
    prepare_output = state.get("stage_outputs", {}).get("prepare")
    detected = None
    manifests = None
    if isinstance(prepare_output, dict):
        detected = prepare_output.get("detected_primary_language")
        manifests = prepare_output.get("manifests")

    architecture = await _probe_architecture(context.plugins, plugin_map, working_path, stage_id)
    uid_gid = f"{os.getuid()}:{os.getgid()}"
    initial_user_message = _initial_user_message(
        languages, detected, manifests, uid_gid, architecture
    )

    # resume_notice 告知物理现场（已写文件）已随旧 工作副本销毁，由 agent 依据历史自愈重写。
    result = await run_react_agent(
        provider=provider,
        tools=tools,
        settings=settings,
        # prompt 单一事实源：SKILL.md 即 system prompt。
        system_prompt=skill_text,
        initial_user_message=initial_user_message,
        plugins=context.plugins,
        plugin_map=plugin_map,
        working_path=working_path,
        stage_id=stage_id,
        claim_collector=_build_claim_collector,
        checkpoint_writer=context.record.agent_checkpoint_writer(stage_id, "main"),
        resume_state=context.record.load_agent_checkpoint(stage_id, "main"),
        resume_notice=(
            "[续跑提示] 实验从崩溃点恢复：工作副本已重建到新的临时目录，"
            "你此前通过 write_file 写入的文件（含 docker-compose.yml 等）"
            "已不存在、此前启动的容器可能仍在运行（docker ps 可查）。"
            "请依据上方历史自愈：重写必要文件、核对容器状态后继续任务，"
            "不要重复已确认的验证步骤。"
        ),
    )

    if result.claims:
        build_result = result.claims[-1]
    else:
        # 兜底：探测 agent 是否写了 compose，便于 poc 的 finally 清理容器。
        compose_candidate = "tasks/build/docker-compose.yml"
        compose_path = compose_candidate if (working_path / compose_candidate).is_file() else ""
        build_result = {
            "status": "failed",
            "docker_compose_path": compose_path,
            "project_type": "unknown",
            "verification_levels_passed": [],
            "access_info": None,
            "evidence": None,
            "failed_reason": (
                f"agent 未提交 record_build_result（terminated: {result.terminated_reason}）"
            ),
        }
    output = {
        "schema": "build_results/v2",
        "agent": {
            "model_id": settings.model_id,
            "steps_used": result.step,
            "token_used": result.token_used,
            "terminated_reason": result.terminated_reason,
            # 成本加权口径：预算判定依据；token_used 保留全量供比较
            "cost_used": result.total_cost_used,
            "cache_hit_tokens": result.cache_hit_tokens,
            "cache_miss_tokens": result.cache_miss_tokens,
        },
        "result": build_result,
    }
    return StageExecution(
        output=output,
        updates={},
        metrics={
            "steps_used": result.step,
            "token_used": result.token_used,
            "cost_used": result.total_cost_used,
            "build_ready": 1 if build_result.get("status") == "ready" else 0,
            **({"image_cache_hit": 0} if image_cache_status else {}),
        },
    )
