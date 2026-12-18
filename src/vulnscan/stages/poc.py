"""poc Stage：双子相位（静态深审 → 精选动态验证），产出 poc_results。

按通道保底配额 + 全局置信度排序选取至多 poc_candidate_cap 个 true_vulnerability 进入相位二——每漏洞一个独立 PoC
agent 并发执行（Semaphore 限流，共享 build 的 access_info）。选择层同构家族合并名额；相位二 gather 包
try/finally——阶段异常时已完成候选的 results/audit_verdicts/selection 仍写入 stage output
封存（阶段结局仍如实标 failed）。
"""

from __future__ import annotations

import asyncio
import json
import math
from pathlib import Path
from typing import Any

from pydantic import Field

from vulnscan.llm.scope import current_interaction_scope
from vulnscan.logging_utils import get_logger
from vulnscan.plugins.runtime import agent_tool_schema
from vulnscan.stages._tolerance import degraded_inputs, provider_unhealthy
from vulnscan.stages.agent_runtime import AgentResult, AgentSettings, run_react_agent
from vulnscan.workflow.registry import BaseStageConfig, StageContext, StageExecution

logger = get_logger(__name__)


class PocSettings(AgentSettings):
    """poc agent 的循环参数继承 AgentSettings，额外需要 skill/build 引用与漏洞来源。

    本精简系统只保留 autofind 作为漏洞来源（vulnerability_source_stage_ids 显式来自
    YAML，编译期/预检校验其非空且指向启用的 autonomous_discovery Stage）。
    """

    skill_path: str
    build_stage_id: str
    vulnerability_source_stage_ids: list[str]
    audit_skill_path: str
    audit_max_concurrency: int
    poc_subagent_max_concurrency: int
    poc_candidate_cap: int
    channel_reserved_slots: int
    poc_candidate_timeout_seconds: int | None = None
    poc_candidate_cap_oversubscribe_ratio: float = Field(gt=0)
    audit_reroute_slots: int = Field(ge=0)
    audit_reroute_confidence_below: float = Field(ge=0.0, le=1.0)


class PocConfig(BaseStageConfig):
    settings: PocSettings


# 深审 reviewer 的步数与 token 预算。
_AUDIT_MAX_STEPS = 28
_AUDIT_TOKEN_BUDGET = 550_000
# 步数临期提醒：剩 3 步仍无 claim 时注入催促。
_AUDIT_SUBMIT_REMINDER_STEP = _AUDIT_MAX_STEPS - 3
_AUDIT_SUBMIT_REMINDER_TEXT = (
    "步数即将耗尽（还剩 3 步）。请立即用 record_audit_verdict 提交当前最优裁决——"
    "基于已核实的证据裁决即可，不要继续探索。未提交 = 本候选深审产出全部丢失。"
)

_POC_SUBMIT_REMINDER_OFFSET = 3
_POC_SUBMIT_REMINDER_TEXT = (
    "步数即将耗尽（还剩 3 步）。若验证已执行，立即用 record_poc_result 提交结果；"
    "若验证未完成，也必须基于已有证据提交（status=inconclusive/unverified 并说明"
    "受阻原因）。未提交 = 本候选验证产出全部丢失。"
)
_POC_SUBMIT_GATE_TEXT = (
    "你已终止循环但尚未提交任何 record_poc_result。现在唯一允许的动作：立即调用 "
    "record_poc_result 提交最终结果（status=confirmed/not_triggered/inconclusive/"
    "unverified 之一，附 payload/evidence/reasoning；验证受阻就如实提交 inconclusive"
    "并写明原因）。禁止再调用任何其他工具——本消息后没有下一轮。"
)

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "unknown": 4,
}


def _evidence_richness(task: dict[str, Any]) -> int:
    """去重时比较证据丰富度的启发式分数。"""

    score = len(task.get("code_snippets") or []) * 10
    score += min(len(task.get("evidence_summary") or ""), 500)
    if task.get("source") == "autofind":
        score += 50  # autoFind 通常携带完整证据链
    return score


def _dedupe_tasks(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """按 (file, line) 去重，保留证据更全的来源。"""

    by_key: dict[tuple[str, int], dict[str, Any]] = {}
    for task in tasks:
        key = (task["file"], task["line"])
        if key not in by_key or _evidence_richness(task) > _evidence_richness(by_key[key]):
            by_key[key] = task
    return list(by_key.values())


def _collect_tasks(state: dict[str, Any], source_ids: list[str]) -> list[dict[str, Any]]:
    """归一化 autofind findings 为 Vulnerability Task 列表。"""

    tasks: list[dict[str, Any]] = []
    outputs = state.get("stage_outputs", {})
    for sid in source_ids:
        output = outputs.get(sid)
        if not isinstance(output, dict):
            continue
        findings = output.get("findings")
        if isinstance(findings, list):
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                tasks.append(
                    {
                        "id": f"af-{finding.get('id', '')}",
                        "source": "autofind",
                        "channels": ["autofind"],
                        "type": finding.get("type", "unknown"),
                        "file": finding.get("file", ""),
                        "line": int(finding.get("line", 0) or 0),
                        "severity": finding.get("severity", "unknown"),
                        "evidence_summary": finding.get("reachability_reasoning", ""),
                        "code_snippets": finding.get("code_snippets") or [],
                        "subject_id": str(finding.get("id", "")),
                    }
                )
    return _dedupe_tasks(tasks)


def _resolve_agent_tools(
    context: StageContext, plugins_cfg: list[Any]
) -> tuple[dict[str, Any], list[dict[str, object]]]:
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


def _poc_claim_collector(name: str, output: dict[str, Any]) -> dict[str, Any] | None:
    if name == "record_poc_result" and output.get("recorded"):
        return output.get("result")
    return None


def _default_inconclusive(task: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        "source_finding_id": task["id"],
        "status": "inconclusive",
        "exploit_script_path": "",
        "payload": None,
        "evidence": None,
        "reasoning": "",
        "failure_reason": reason,
    }


def _build_initial_message(
    task: dict[str, Any],
    access_info: Any,
    build_status: str,
    compose_path: str,
) -> str:
    parts = [
        "验证以下漏洞是否真实存在（仅此一个漏洞）：",
        json.dumps(task, ensure_ascii=False, indent=2),
    ]
    if access_info:
        parts.append(
            f"\n【环境访问信息（build 已就绪）】\n{json.dumps(access_info, ensure_ascii=False)}"
        )
    else:
        parts.append(
            "\n【环境状态：build 未就绪（status="
            f"{build_status}）】\n"
            "先尝试自救：若 build agent 留下了 compose 文件（"
            f"docker_compose_path={compose_path or '（无）'}），可 "
            "`docker compose -f <path> up -d` 自行拉起并验证可用性；"
            "自救失败或不适用，则严格走 SKILL.md 第 6 步降级路径（unverified）："
            "基于源码证据编写静态触发脚本到 tasks/poc/<vuln_id>/exploit.py "
            "并给出静态论证，禁止虚构环境信息。"
        )
    parts.append(
        "\n请构造 payload、执行验证（可用 docker exec 进容器内验证副作用）、"
        "用 record_poc_result 提交结果。"
    )
    return "\n".join(parts)


async def _run_one_poc_agent(
    *,
    task: dict[str, Any],
    access_info: Any,
    build_status: str,
    compose_path: str,
    provider: Any,
    tools: list[dict[str, object]],
    settings: AgentSettings,
    skill_text: str,
    plugins: Any,
    plugin_map: dict[str, Any],
    working_path: Path,
    stage_id: str,
    record: Any = None,
) -> AgentResult:
    """对单个漏洞运行一个独立 ReAct agent 实例。"""

    # record 为 None 时（防御性缺省） 不落盘。
    checkpoint_writer = (
        record.agent_checkpoint_writer(stage_id, f"poc-{task['id']}")
        if record is not None
        else None
    )
    resume_state = (
        record.load_agent_checkpoint(stage_id, f"poc-{task['id']}") if record is not None else None
    )
    return await run_react_agent(
        provider=provider,
        tools=tools,
        settings=settings,
        # prompt 单一事实源：SKILL.md 即 system prompt。
        system_prompt=skill_text,
        initial_user_message=_build_initial_message(task, access_info, build_status, compose_path),
        plugins=plugins,
        plugin_map=plugin_map,
        working_path=working_path,
        stage_id=stage_id,
        claim_collector=_poc_claim_collector,
        step_reminder=(
            settings.max_steps - _POC_SUBMIT_REMINDER_OFFSET,
            _POC_SUBMIT_REMINDER_TEXT,
        ),
        submit_gate_text=_POC_SUBMIT_GATE_TEXT,
        checkpoint_writer=checkpoint_writer,
        resume_state=resume_state,
        resume_notice=(
            "[续跑提示] 实验从崩溃点恢复：工作副本已重建到新的临时目录，"
            "你此前写入 tasks/poc/ 的脚本已不存在、此前启动的容器可能仍在"
            "运行（docker ps 可查）。请依据上方历史自愈：重写 payload 脚本、"
            "核对容器状态后继续验证，不要重复已确认的验证步骤。"
        ),
    )


def _audit_claim_collector(name: str, output: dict[str, Any]) -> dict[str, Any] | None:
    if name == "record_audit_verdict" and output.get("recorded"):
        return output.get("result")
    return None


def _audit_reviewer_toolset(
    tools: list[dict[str, object]], plugin_map: dict[str, Any]
) -> tuple[list[dict[str, object]], dict[str, Any]]:
    """深审 reviewer 工具集。

    剔除 record_poc_result 与 gen_evidence——二者是 PoC 动态验证阶段的专属 提交/取证入口；reviewer 误投
    record_poc_result 会被错误收集器丢弃。
    """

    excluded = {"record_poc_result", "gen_evidence"}
    return (
        [t for t in tools if t.get("name") not in excluded],
        {k: v for k, v in plugin_map.items() if k not in excluded},
    )


def _audit_initial_message(task: dict[str, Any], threat_model_block: str = "") -> str:
    return "\n".join(
        [
            "请对以下候选漏洞做 poc 前静态深审（仅此一个候选）。",
            threat_model_block,
            f"【候选（id: {task['id']}，通道: {','.join(task.get('channels', []))}）】",
            json.dumps(task, ensure_ascii=False)[:40000],
            "",
            "步骤：① read_file/search_code 深入阅读漏洞源码，确认代码与路径真实存在"
            "（防幻觉）；② 逐环核实**通用证据链**——按候选类型构造链："
            "数据流类 entry(攻击者输入)→transfer*→[guard(净化/校验, weak|bypassed)]"
            "→sink(危险操作)；业务逻辑类 entry(低权 actor/触发请求)→[guard(授权/状态"
            "校验/原子性/绑定白名单, missing|weak|bypassed)]→sink(越权操作/状态变更)"
            "——缺失类漏洞的guard失效就是链的核心证据，不是链断裂；竞态类提交两条"
            "共享 resource_ref 的链 + interleaving_window；每环记录 file:line 与"
            "默认配置可达性；③ 逐维自检六个维度（威胁模型/非默认配置/输入可控性/"
            "隐式防护/危害夸大/强前提）——它们是参考信号：某维命中不代表"
            "必须拒收（如'非默认但常见启用路径'、'防护看似存在但存在绕过'仍可能是真"
            "漏洞），是否受理由你综合论证；拒收（not_exploitable/security_code_defect）"
            "必须有可指认依据——六维任一命中、链断裂或链格式不良至少居其一；"
            "④ 用 record_audit_verdict 提交裁决（finding_id 用上述 id）。"
            "未读实际代码不得裁决。",
            "",
            "节约纪律：步数上限很低，优先核实证据链关键环节而非穷尽阅读；"
            "证据足以支撑四值裁决之一即立即提交——步数耗尽未提交 = 本候选深审产出"
            "全部丢失。",
        ]
    )


async def _run_one_audit(
    *,
    task: dict[str, Any],
    provider: Any,
    tools: list[dict[str, object]],
    settings: AgentSettings,
    skill_text: str,
    plugins: Any,
    plugin_map: dict[str, Any],
    working_path: Path,
    stage_id: str,
    record: Any = None,
    threat_model_block: str = "",
) -> AgentResult:
    """单个候选的深审 reviewer：限步小循环，读码后提交 Audit Verdict。"""

    checkpoint_writer = (
        record.agent_checkpoint_writer(stage_id, f"audit-{task['id']}")
        if record is not None
        else None
    )
    resume_state = (
        record.load_agent_checkpoint(stage_id, f"audit-{task['id']}")
        if record is not None
        else None
    )
    return await run_react_agent(
        provider=provider,
        tools=tools,
        settings=settings,
        system_prompt=skill_text,
        initial_user_message=_audit_initial_message(task, threat_model_block),
        plugins=plugins,
        plugin_map=plugin_map,
        working_path=working_path,
        stage_id=stage_id,
        claim_collector=_audit_claim_collector,
        step_reminder=(_AUDIT_SUBMIT_REMINDER_STEP, _AUDIT_SUBMIT_REMINDER_TEXT),
        checkpoint_writer=checkpoint_writer,
        resume_state=resume_state,
    )


def _verdict_sort_key(item: tuple[dict[str, Any], dict[str, Any]]) -> tuple:
    """全局排序键。

    链完整度归一从 /8×0.5 升为 /6×0.5（权重 提升）；通道数作次级键（多通道互证 = 更强信号）；severity 与 id 仍作稳定序。
    """

    task, verdict = item
    chain_len = len(verdict.get("chain") or [])
    chain_richness = min(chain_len / 6.0, 1.0)
    blended = 0.5 * float(verdict.get("confidence", 0.0)) + 0.5 * chain_richness
    return (
        -blended,
        -len(task.get("channels") or []),
        _SEVERITY_RANK.get(str(task.get("severity", "unknown")).lower(), 4),
        str(task.get("id", "")),
    )


def _task_family(task: dict[str, Any]) -> tuple[str, str]:

    return (str(task.get("file", "")), str(task.get("type", "unknown")).lower())


def _task_channel(task: dict[str, Any]) -> str:
    channels = task.get("channels") or []
    return str(channels[0]) if channels else "autofind"


def _select_poc_candidates(
    tasks: list[dict[str, Any]],
    verdicts: dict[str, dict[str, Any]],
    *,
    cap: int,
    reserved: int,
    oversubscribe_ratio: float,
) -> tuple[list[str], dict[str, Any]]:
    """通道保底 + 全局排序 + 同构家族合并 + 名额动态化。

    保底：autofind 通道取混合分最高的至多 reserved 个；

    ratio=1.0 即关闭。返回入选 id 列表与分配摘要（含 effective_cap 生效值）。
    """

    pool = [
        (task, verdicts[task["id"]])
        for task in tasks
        if task["id"] in verdicts and verdicts[task["id"]].get("verdict") == "true_vulnerability"
    ]
    effective_cap = cap
    if len(pool) > cap and oversubscribe_ratio > 1.0:
        effective_cap = min(math.ceil(cap * oversubscribe_ratio), len(pool))
    selection: list[str] = []
    selected_set: set[str] = set()
    type_counts: dict[str, int] = {}
    family_counts: dict[tuple[str, str], int] = {}
    channel_filled = {"autofind": 0}
    max_per_type = max(effective_cap // 3, 1)
    family_merged = 0

    def _try_fill(
        candidates: list[tuple[dict[str, Any], dict[str, Any]]],
        limit: int,
        *,
        enforce_type_cap: bool = True,
    ) -> None:
        nonlocal family_merged
        added = 0
        for task, _verdict in sorted(candidates, key=_verdict_sort_key):
            if len(selection) >= effective_cap or added >= limit:
                return
            if task["id"] in selected_set:
                continue
            vuln_type = str(task.get("type", "unknown"))
            if enforce_type_cap and type_counts.get(vuln_type, 0) >= max_per_type:
                continue
            family = _task_family(task)
            # 家族合并：同族已有入选者时，仅当还有余量且无其他家族候选
            # 可补时才替补（相位三放宽阶段），正常阶段跳过同族后续成员。
            if family_counts.get(family, 0) >= 1 and enforce_type_cap:
                family_merged += 1
                continue
            selection.append(task["id"])
            selected_set.add(task["id"])
            type_counts[vuln_type] = type_counts.get(vuln_type, 0) + 1
            family_counts[family] = family_counts.get(family, 0) + 1
            channel = _task_channel(task)
            channel_filled[channel] = channel_filled.get(channel, 0) + 1
            added += 1

    # 相位一：autofind 通道保底（类型/家族约束生效）
    if reserved > 0:
        members = [item for item in pool if _task_channel(item[0]) == "autofind"]
        _try_fill(members, reserved)
    # 相位二：余额全局补足（带类型/家族约束）
    _try_fill(pool, effective_cap)
    # 相位三：仍未满且无其他候选可补时放宽类型与家族限制补满——
    # 多样性是"防同构包揽"不是"强制空位"，同族优秀候选应可占满名额。
    if len(selection) < effective_cap:
        _try_fill(pool, effective_cap, enforce_type_cap=False)

    summary = {
        "cap": cap,
        "effective_cap": effective_cap,
        "oversubscribe_ratio": oversubscribe_ratio,
        "channel_reserved_slots": reserved,
        "true_vulnerability_count": len(pool),
        "selected_ids": selection,
        "channel_filled": channel_filled,
        "type_distribution": type_counts,
        "family_distribution": {f"{f[0]}|{f[1]}": c for f, c in family_counts.items()},
        "family_merged_skip_count": family_merged,
    }
    return selection, summary


def _select_reroute_candidates(
    tasks: list[dict[str, Any]],
    verdicts: dict[str, dict[str, Any]],
    *,
    slots: int,
    confidence_below: float,
) -> list[str]:
    """口径：verdict ∈ {not_exploitable, security_code_defect} 且 confidence < 阈值——reviewer
    倾向拒收但自评不确定的候选；hallucination 排除（代码不存在则动态验证无从构造）。按 confidence 升序取最不确定的 至多 slots
    个（席位不与 true 候选竞争同一配额池）。
    """

    if slots <= 0:
        return []
    pool: list[tuple[float, str]] = []
    for task in tasks:
        verdict = verdicts.get(task["id"])
        if verdict is None:
            continue
        if str(verdict.get("verdict", "")) not in (
            "not_exploitable",
            "security_code_defect",
        ):
            continue
        confidence = float(verdict.get("confidence", 1.0))
        if confidence >= confidence_below:
            continue
        pool.append((confidence, str(task.get("id", ""))))
    pool.sort()
    return [task_id for _, task_id in pool[:slots]]


async def run_poc(
    state: dict[str, Any], context: StageContext, config: PocConfig
) -> StageExecution:
    """双子相位：深审全量 → 选 top-N（动态超配 + 回流席位）→ 并发动态验证。

    产出 poc_results。
    """

    stage_id = current_interaction_scope().stage_id
    if stage_id is None:
        raise RuntimeError("poc 缺少当前节点作用域")
    working_path_value = state.get("working_path")
    if not isinstance(working_path_value, str):
        raise ValueError("poc 需要 prepare 提供 working_path")
    working_path = Path(working_path_value)
    settings = config.settings
    provider = context.models.get(settings.model_id)

    build_output = state.get("stage_outputs", {}).get(settings.build_stage_id)
    build_result = build_output.get("result", {}) if isinstance(build_output, dict) else {}
    build_status = (
        build_result.get("status", "failed") if isinstance(build_result, dict) else "failed"
    )
    access_info = build_result.get("access_info") if isinstance(build_result, dict) else None
    compose_path = (
        build_result.get("docker_compose_path", "") if isinstance(build_result, dict) else ""
    )

    plugin_map, tools = _resolve_agent_tools(context, config.plugins)
    if not tools:
        raise ValueError("poc 至少需要一个启用的 agent_tool 插件")
    # 裁决权分离：record_audit_verdict 只属于深审 reviewer， PoC agent 工具集剔除之，杜绝动态验证阶段翻案审计结论。
    poc_tools = [t for t in tools if t.get("name") != "record_audit_verdict"]
    poc_plugin_map = {k: v for k, v in plugin_map.items() if k != "record_audit_verdict"}
    audit_tools, audit_plugin_map = _audit_reviewer_toolset(tools, plugin_map)
    if not any(t.get("name") == "record_audit_verdict" for t in audit_tools):
        # 提交入口完整性：插件缺失=配置错误，立即失败而非空转烧 token。
        raise ValueError(
            "poc 深审 reviewer 需要 record_audit_verdict 插件，但未在 poc 阶段"
            " plugins 中启用（检查语言模板；预检亦会拦截此配置）"
        )

    skill_path = Path(settings.skill_path)
    if not skill_path.is_file():
        raise FileNotFoundError(f"poc skill_path 不存在: {settings.skill_path}")
    skill_text = skill_path.read_text(encoding="utf-8", errors="replace")[:50000]
    audit_skill_path = Path(settings.audit_skill_path)
    if not audit_skill_path.is_file():
        raise FileNotFoundError(f"poc audit_skill_path 不存在: {settings.audit_skill_path}")
    audit_skill_text = audit_skill_path.read_text(encoding="utf-8", errors="replace")[:50000]

    outcomes = state.get("stage_outcomes", {})
    # build 为硬依赖，由依赖屏障保证 completed；autofind 是唯一漏洞来源通道
    # （失败时以空任务降级执行，degraded_inputs 留痕）。
    degraded_providers = degraded_inputs(
        outcomes,
        list(settings.vulnerability_source_stage_ids),
    )
    tasks = _collect_tasks(state, settings.vulnerability_source_stage_ids)

    results: list[dict[str, Any]] = []
    audit_verdicts: dict[str, dict[str, Any]] = {}
    total_steps = 0
    audit_steps = 0
    cache_hit_total = 0
    cache_miss_total = 0
    total_tokens = 0
    audit_tokens = 0
    total_cost = 0
    audit_cost = 0
    submit_gate_used_count = 0
    audit_settings = settings.model_copy(
        update={"max_steps": _AUDIT_MAX_STEPS, "token_budget": _AUDIT_TOKEN_BUDGET}
    )
    from vulnscan.stages.agent_runtime import render_threat_model_block

    threat_model_block = render_threat_model_block(state.get("threat_model_contract"))
    # ── 相位一：静态深审全量候选 ──
    audit_semaphore = asyncio.Semaphore(settings.audit_max_concurrency)
    audit_absorbed: list[str] = []

    async def _audit_one(task: dict[str, Any]) -> None:
        async with audit_semaphore:
            try:
                agent_result = await _run_one_audit(
                    task=task,
                    provider=provider,
                    tools=audit_tools,
                    settings=audit_settings,
                    skill_text=audit_skill_text,
                    plugins=context.plugins,
                    plugin_map=audit_plugin_map,
                    working_path=working_path,
                    stage_id=stage_id,
                    record=context.record,
                    threat_model_block=threat_model_block,
                )
            except Exception as exc:
                nonlocal audit_absorbed
                audit_absorbed.append(f"{task['id']}: {type(exc).__name__}: {exc}")
                return
            nonlocal audit_steps, audit_tokens, audit_cost
            audit_steps += agent_result.step
            audit_tokens += agent_result.token_used
            audit_cost += agent_result.total_cost_used
            if agent_result.claims:
                audit_verdicts[task["id"]] = agent_result.claims[-1]

    await asyncio.gather(*(_audit_one(task) for task in tasks))
    # 全零/部分缺失显式标记：reviewer 未提交裁决 = 疑似系统性 故障（如提交插件漏配），记入 verdict_stats._missing 与 metrics，
    # 阶段不因此失败但信号不得静默。
    audit_missing_count = len(tasks) - len(audit_verdicts)

    # ── 名额分配：通道保底 + 全局排序 + 动态超配， 仅取 true_vulnerability ──
    selected_ids, selection_summary = _select_poc_candidates(
        tasks,
        audit_verdicts,
        cap=settings.poc_candidate_cap,
        reserved=settings.channel_reserved_slots,
        oversubscribe_ratio=settings.poc_candidate_cap_oversubscribe_ratio,
    )
    # ──
    reroute_ids = _select_reroute_candidates(
        tasks,
        audit_verdicts,
        slots=settings.audit_reroute_slots,
        confidence_below=settings.audit_reroute_confidence_below,
    )
    reroute_id_set = set(reroute_ids)
    selection_summary["audit_reroute"] = {
        "slots": settings.audit_reroute_slots,
        "confidence_below": settings.audit_reroute_confidence_below,
        "rerouted_ids": reroute_ids,
    }
    selected_tasks = [t for t in tasks if t["id"] in set(selected_ids) | reroute_id_set]

    # ── 相位二：并发动态验证（每漏洞一个独立 agent）── build 未就绪不再短路：agent 照常启动，可尝试自救环境（compose 存在时 docker
    # compose up）或走 SKILL.md 降级路径产出 unverified 静态触发脚本——初始消息由 access_info 是否为 None 区分。
    poc_semaphore = asyncio.Semaphore(settings.poc_subagent_max_concurrency)

    async def _verify_one(task: dict[str, Any]) -> dict[str, Any]:
        async with poc_semaphore:
            # 单候选异常/卡死只记该候选 inconclusive，其余候选照常完成、 阶段不失败——已验证结果全部保留（部分封存语义落地在
            # "阶段不再因单候选失败"，阶段级失败只剩配置错误等前置异常）。
            agent_task = asyncio.create_task(
                _run_one_poc_agent(
                    task=task,
                    access_info=access_info,
                    build_status=build_status,
                    compose_path=compose_path,
                    provider=provider,
                    tools=poc_tools,
                    settings=settings,
                    skill_text=skill_text,
                    plugins=context.plugins,
                    plugin_map=poc_plugin_map,
                    working_path=working_path,
                    stage_id=stage_id,
                    record=context.record,
                )
            )
            try:
                if settings.poc_candidate_timeout_seconds is not None:
                    agent_result = await asyncio.wait_for(
                        agent_task, timeout=settings.poc_candidate_timeout_seconds
                    )
                else:
                    agent_result = await agent_task
            except asyncio.TimeoutError:
                agent_task.cancel()
                return _default_inconclusive(
                    task,
                    f"poc 候选墙钟超时（{settings.poc_candidate_timeout_seconds}s）",
                )
            except Exception as exc:
                agent_task.cancel()
                return _default_inconclusive(
                    task, f"poc 候选 agent 异常（吸收）: {type(exc).__name__}: {exc}"
                )
            nonlocal total_steps, total_tokens, total_cost
            nonlocal cache_hit_total, cache_miss_total
            nonlocal submit_gate_used_count
            total_steps += agent_result.step
            total_tokens += agent_result.token_used
            total_cost += agent_result.total_cost_used
            cache_hit_total += agent_result.cache_hit_tokens
            cache_miss_total += agent_result.cache_miss_tokens
            if agent_result.submit_gate_used:
                submit_gate_used_count += 1
            if agent_result.claims:
                return agent_result.claims[-1]
            return _default_inconclusive(
                task,
                f"agent_no_submission（terminated: {agent_result.terminated_reason}）",
            )

    # 未裁决候选（reviewer 步数耗尽等）不进动态验证；
    # _verify_one 吸收候选级异常/超时，gather 不再因单候选失败而整体作废。
    results = list(await asyncio.gather(*(_verify_one(task) for task in selected_tasks)))
    for result in results:
        if isinstance(result, dict) and result.get("source_finding_id") in (reroute_id_set):
            result["audit_rerouted"] = True

    confirmed = sum(1 for r in results if r.get("status") == "confirmed")
    unit_test_verified = sum(
        1
        for r in results
        if r.get("status") == "unverified" and r.get("verification_mode") == "unit_test"
    )
    no_submission_count = sum(
        1 for r in results if str(r.get("failure_reason", "")).startswith("agent_no_submission")
    )
    verdict_stats: dict[str, int] = {}
    for verdict in audit_verdicts.values():
        key = str(verdict.get("verdict", "none"))
        verdict_stats[key] = verdict_stats.get(key, 0) + 1
    if audit_missing_count > 0:
        verdict_stats["_missing"] = audit_missing_count
    # 反馈信号契约后处理：确定性映射（零 LLM），经验蒸馏的 唯一学习输入；不可判定任务 skipped 留痕，ENV_FAIL 只记录不学习。
    from vulnscan.feedback_signals import build_feedback_signals

    feedback_signals = build_feedback_signals(
        tasks=tasks,
        audit_verdicts=audit_verdicts,
        results=results,
        reroute_task_ids=reroute_id_set,
    )
    output = {
        "schema": "poc_results/v7",
        "agent": {
            "model_id": settings.model_id,
            "total_steps": audit_steps + total_steps,
            "token_used": audit_tokens + total_tokens,
            # 成本加权口径：预算判定依据；token_used 保留全量供比较
            "cost_used": audit_cost + total_cost,
            "cache_hit_tokens": cache_hit_total,
            "cache_miss_tokens": cache_miss_total,
            "audit_phase": {
                "steps": audit_steps,
                "token_used": audit_tokens,
                "cost_used": audit_cost,
            },
            "poc_phase": {
                "steps": total_steps,
                "token_used": total_tokens,
                "cost_used": total_cost,
            },
            "submit_gate_used_count": submit_gate_used_count,
            "no_submission_count": no_submission_count,
        },
        "build_status": build_status,
        "vulnerability_count": len(tasks),
        "degraded_inputs": degraded_providers,
        "audit_absorbed_errors": audit_absorbed,
        # 深审裁决（全量候选；未裁决的候选不出现）
        "audit_verdicts": list(audit_verdicts.values()),
        "verdict_stats": verdict_stats,
        # 名额分配摘要（保底/排序/类型与家族分布可解释）
        "selection": selection_summary,
        "selected_candidates": selected_ids,
        "results": results,
        # 反馈信号：poc 末尾确定性 产出，封存进实验记录供跨实验经验蒸馏消费；回流任务信号带 audit_rerouted 标记。
        "feedback_signals": feedback_signals,
    }
    return StageExecution(
        output=output,
        updates={},
        degraded=bool(degraded_providers),
        metrics={
            "vulnerability_count": len(tasks),
            "audited_count": len(audit_verdicts),
            "audit_missing_count": audit_missing_count,
            "true_vulnerability_count": selection_summary["true_vulnerability_count"],
            "selected_count": len(selected_ids),
            "audit_reroute_count": len(reroute_ids),
            "confirmed_count": confirmed,
            "unit_test_verified_count": unit_test_verified,
            "no_submission_count": no_submission_count,
            "submit_gate_used_count": submit_gate_used_count,
            "feedback_signal_count": len(feedback_signals["signals"]),
            "feedback_skipped_count": len(feedback_signals["skipped"]),
            "total_steps": audit_steps + total_steps,
            "token_used": audit_tokens + total_tokens,
            "cost_used": audit_cost + total_cost,
        },
    )
