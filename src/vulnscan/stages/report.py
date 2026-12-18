"""report Stage：前置评判 + agent 撰写领域报告。

派发集合由确定性筛选得出，不经主 agent 自主派发，避免派发行为缺陷（020745 单发烧步教训）传导到 report。漏洞定级由 Severity Mapping
确定性规则与审查裁决共同决定， agent 的定级自由度仅限 agent_assessed 通道的 CVE 名额分配。
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from vulnscan.llm.scope import current_interaction_scope
from vulnscan.plugins.runtime import agent_tool_schema
from vulnscan.stages.agent_runtime import (
    AgentResult,
    AgentSettings,
    run_react_agent,
)
from vulnscan.workflow.registry import BaseStageConfig, StageContext, StageExecution

# 审查员 sub agent 的独立预算与步数。
_REVIEWER_MAX_STEPS = 60
_REVIEWER_TOKEN_BUDGET = 600_000

_REVIEWER_SYSTEM_PROMPT = """你是一位资深安全审核专家，对提交的漏洞报告进行严格合规性审查。

## 职责

对分配给你的单个候选漏洞做终审裁决：它是真实安全漏洞，还是误报、设计意图或
一般缺陷？你必须亲自读源码核实，禁止仅凭报告文本裁决。

## 审查清单（逐项核实后再裁决）

1. 漏洞是否真实存在于代码中，以及是否能触发；
2. 报告的漏洞描述与细节是否清晰准确（file:line 必须亲自读过）；
3. 证据链是否完整可复现、正确合理（通用证据链：数据流类
   entry→transfer*→sink；业务逻辑类 guard(missing|weak|bypassed) 失效
   即核心证据；unverified+unit_test 为组件级实证需如实标注边界）；
4. 是否在默认配置下确认有效（需要特殊配置/非默认分支才触发的要如实标注）；
5. 是真实可利用的安全漏洞，还是 bug / 数据正确性问题 / 设计意图；
6. 是否需要利用其他漏洞才能触发（前提条件强度：none/weak/strong，
   需链式利用其他漏洞为 strong）；
7. 是否存在合理的攻击者模型及跨信任边界影响。

## 目标类型与免责条款（裁决口径）

目标是库/框架/生成器时，威胁主体是"把不可信数据传入公开 API 的上层调用者"：
- 文档免责（如"user has to ensure..."）≠ 不可利用——上层生成代码与常见调用
  模式（如生成器把 HTTP 参数直传 API）可构成漏洞条件，免责只影响责任归属，
  不消灭漏洞本身。评估时把调用侧现实纳入论证。
- "需显式调用 unsafe API"≠ 不可利用——只要该 API 存在于常见调用路径
（如 ORM 的 sort 接收端），缺乏纵深防护即构成可注入面。
- "非默认配置"同理：非默认但常见启用路径（启用即触发高危操作）仍是
  可利用漏洞，只是严重性可在 CVSS 向量中体现。

## 降级与驳回判据

发现以下情形须明确指出缺陷并降级或驳回：功能已弃用或实际不会被使用、
前提条件过强、缺乏安全影响论证、属 by design（含声明的调用方责任）、
纯可靠性缺陷或数据正确性问题。以上判据是参考信号——
如"非默认配置"但常见启用路径（启用即 RCE）仍是可利用漏洞，由你综合
论证后裁决，在 reasoning 中如实引用维度。

## 裁决提交

读完源码后用 record_review_verdict 提交唯一裁决（verdict 三选一：
accepted=受理进正文 / rejected=驳回 / downgraded=真实安全相关缺陷但非
可利用漏洞），reasoning 必须引用你亲自读过的 file:line 证据。
未读码证真（code_verified=false）却受理会被拒绝——这是唯一的硬口径。

## 铁律

- 未读实际代码不得裁决；file:line 必须真实。
- 预算有限（60 步），聚焦该候选的证据链核实，不要漫游无关区域。
- 每轮消息尽量批量发出工具调用（如同时读多个相关文件）。
"""


class ReportSettings(AgentSettings):
    """report agent 循环参数 + 上游 Stage 引用（均可空，容忍任意组合）。"""

    skill_path: str
    subagent_max_concurrency: int
    cve_candidate_cap: int
    autonomous_discovery_stage_id: str | None = None
    build_stage_id: str | None = None
    poc_stage_id: str | None = None


class ReportConfig(BaseStageConfig):
    settings: ReportSettings


def _output_dict(outputs: dict[str, Any], stage_id: str | None) -> dict[str, Any] | None:
    if not stage_id:
        return None
    value = outputs.get(stage_id)
    return value if isinstance(value, dict) else None


def _collect_facts(state: dict[str, Any], settings: ReportSettings) -> dict[str, Any]:
    """汇总上游结构化事实（autofind / build / poc），作为评判与撰写的唯一信息来源。"""

    outputs = state.get("stage_outputs", {})
    build = _output_dict(outputs, settings.build_stage_id)
    poc_output = _output_dict(outputs, settings.poc_stage_id)
    return {
        "autonomous_findings": (
            _output_dict(outputs, settings.autonomous_discovery_stage_id) or {}
        ).get("findings", []),
        "poc_results": (poc_output or {}).get("results", []),
        "build_result": (build or {}).get("result"),
        "stage_outcomes": {
            stage_id: outcome for stage_id, outcome in (state.get("stage_outcomes") or {}).items()
        },
        "experiment_id": state.get("experiment_id", ""),
        "languages": state.get("languages", []) or [],
    }


def _confirmed_finding_ids(facts: dict[str, Any]) -> set[str]:

    confirmed: set[str] = set()
    for result in facts["poc_results"]:
        if isinstance(result, dict) and result.get("status") == "confirmed":
            source_id = result.get("source_finding_id")
            if isinstance(source_id, str) and source_id:
                confirmed.add(source_id)
    return confirmed


def _select_review_targets(facts: dict[str, Any]) -> list[dict[str, Any]]:
    """正文候选 = autofind findings 扣除 poc confirmed 的条目。"""

    confirmed = _confirmed_finding_ids(facts)
    targets: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in facts["autonomous_findings"]:
        if not isinstance(finding, dict):
            continue
        ref_id = str(finding.get("id") or "")
        if not ref_id or ref_id in seen:
            continue
        seen.add(ref_id)
        if ref_id in confirmed:
            continue
        targets.append({"review_id": ref_id, "channel": "autofind", "finding": finding})
    return targets


def _reviewer_claim_collector(name: str, output: dict[str, Any]) -> dict[str, Any] | None:
    if name == "record_review_verdict" and output.get("recorded"):
        return output.get("result")
    return None


async def _run_reviewers(
    targets: list[dict[str, Any]],
    *,
    provider: Any,
    tools: list[dict[str, object]],
    plugin_map: dict[str, Any],
    settings: ReportSettings,
    plugins: Any,
    working_path: Path,
    stage_id: str,
    facts: dict[str, Any],
    record: Any = None,
    threat_model_block: str = "",
) -> list[dict[str, Any]]:
    """并发直派审查员 sub agent；每个 target 一个独立 run，Semaphore 限并发。

    未裁决（审查员未提交 claim，如步数耗尽）不阻塞报告：该候选回退 确定性分级（info）并在裁决列表标注 reviewed=false——与缺席通道的
    可空语义一致，不静默补全。
    """

    reviewer_settings = settings.model_copy(
        update={
            "max_steps": _REVIEWER_MAX_STEPS,
            "token_budget": _REVIEWER_TOKEN_BUDGET,
        }
    )
    semaphore = asyncio.Semaphore(settings.subagent_max_concurrency)
    context_line = (
        f"experiment_id={facts['experiment_id']}；目标语言: "
        f"{', '.join(facts['languages']) or '未知'}"
    )

    async def _review_one(target: dict[str, Any]) -> dict[str, Any]:
        async with semaphore:
            initial = "\n".join(
                [
                    f"请终审裁决以下候选漏洞（{context_line}）。",
                    threat_model_block,
                    f"\n【候选（通道: {target['channel']}，review_id: {target['review_id']}）】",
                    json.dumps(target["finding"], ensure_ascii=False)[:40000],
                    "\n读相关源码核实后，用 record_review_verdict 提交裁决"
                    "（finding_id 用上述 review_id）。",
                ]
            )
            try:
                result: AgentResult = await run_react_agent(
                    provider=provider,
                    tools=tools,
                    settings=reviewer_settings,
                    system_prompt=_REVIEWER_SYSTEM_PROMPT,
                    initial_user_message=initial,
                    plugins=plugins,
                    plugin_map=plugin_map,
                    working_path=working_path,
                    stage_id=stage_id,
                    claim_collector=_reviewer_claim_collector,
                    checkpoint_writer=(
                        record.agent_checkpoint_writer(stage_id, f"review-{target['review_id']}")
                        if record is not None
                        else None
                    ),
                    resume_state=(
                        record.load_agent_checkpoint(stage_id, f"review-{target['review_id']}")
                        if record is not None
                        else None
                    ),
                )
            except Exception:
                result = AgentResult(
                    messages=[],
                    claims=[],
                    step=0,
                    token_used=0,
                    terminated_reason="error",
                )
            verdict = result.claims[-1] if result.claims else None
            return {
                "review_id": target["review_id"],
                "channel": target["channel"],
                "reviewed": verdict is not None,
                "verdict": verdict,
            }

    return list(await asyncio.gather(*[_review_one(t) for t in targets]))


def _render_severity_rules(cve_candidate_cap: int) -> str:
    """Severity Mapping 规则文本：确定性分级 + 审查裁决通道。"""

    return (
        "【严重性映射表（确定性规则 + 审查裁决，你无自由发挥空间）】\n"
        "- CVE 级（severity_source=poc_confirmed）：仅限 poc status=confirmed 的"
        "漏洞任务包。\n"
        f"- CVE 级（severity_source=agent_assessed）：从审查裁决为 accepted 的候选中"
        f"至多选 {cve_candidate_cap} 个进 CVE 级——硬门槛仅两个证据性布尔："
        "code_verified=true 且 attack_chain_complete=true（防幻觉线）。其余维度"
        "（triggerable/default_config_valid/design_intent/precondition_strength）"
        "是参考信号：非默认配置或需前提不否定漏洞成立（如'启用某常见选项后即 RCE'"
        "仍是 CVE 级漏洞），其影响在 calc_cvss 的向量与 reasoning 中体现，不做受理过滤。\n"
        "- info 级：其余 accepted 候选、审查 downgraded 条目、未裁决"
        "（reviewed=false）候选、poc inconclusive/unverified、not_evaluated 候选、"
        "build 默认凭据等环境风险。\n"
        "- 审查 rejected 的候选不进正文，只计入 stats 统计。\n"
        "- 每个 CVE 级条目的 CVSS 向量必须由 calc_cvss 工具实际计算得出，"
        "不得自行估算分数。\n"
        "- findings 条目必须带 severity_source 字段（poc_confirmed 或 "
        "agent_assessed），与上述通道一一对应。"
    )


def _render_review_digest(reviews: list[dict[str, Any]]) -> str:
    """把审查裁决渲染为主 agent 初始消息的裁决区块。"""

    if not reviews:
        return "【审查裁决】本次实验无未实证正文候选，无需评判。"
    lines = ["【审查裁决（sub agent 已逐条终审，直接生效不可翻案）】"]
    for item in reviews:
        verdict = item.get("verdict")
        if not verdict:
            lines.append(
                f"- {item['review_id']}（{item['channel']}）：未裁决"
                "（审查员未提交，回退 info 级，不得选为 CVE 候选）"
            )
            continue
        dims = verdict.get("review_dimensions", {})
        lines.append(
            f"- {item['review_id']}（{item['channel']}）：{verdict['verdict']}"
            f"｜triggerable={dims.get('triggerable')}, "
            f"attack_chain={dims.get('attack_chain_complete')}, "
            f"default_config={dims.get('default_config_valid')}, "
            f"design_intent={dims.get('design_intent')}, "
            f"precondition={dims.get('precondition_strength')}, "
            f"trust_boundary={dims.get('trust_boundary_impact')}\n"
            f"  理由: {verdict.get('reasoning', '')[:500]}"
        )
    lines.append(
        "\n注意：rejected 条目不得进正文；你的 CVE 名额分配以上述裁决维度为准，不得推翻裁决结论。"
    )
    return "\n".join(lines)


async def run_report(
    state: dict[str, Any], context: StageContext, config: ReportConfig
) -> StageExecution:
    """执行前置评判 → 主 agent 撰写；产出 agent_report 与裁决统计。"""

    stage_id = current_interaction_scope().stage_id
    if stage_id is None:
        raise RuntimeError("report 缺少当前 LangGraph 节点作用域")
    working_path_value = state.get("working_path")
    if not isinstance(working_path_value, str):
        raise ValueError("report 需要 prepare 提供 working_path")
    working_path = Path(working_path_value)

    settings = config.settings
    provider = context.models.get(settings.model_id)
    plugin_map, tools = _resolve_agent_tools(context, config.plugins)
    if not tools:
        raise ValueError("report 至少需要一个启用的 agent_tool 插件")

    skill_path = Path(settings.skill_path)
    if not skill_path.is_file():
        raise FileNotFoundError(f"report skill_path 不存在: {settings.skill_path}")
    # prompt 单一事实源：SKILL.md 即 system prompt。
    skill_text = skill_path.read_text(encoding="utf-8", errors="replace")[:50000]

    facts = _collect_facts(state, settings)

    from vulnscan.stages.agent_runtime import render_threat_model_block

    threat_model_block = render_threat_model_block(state.get("threat_model_contract"))

    # 裁决权专属审查员：record_review_verdict 只暴露给审查员 run， 主 agent 的工具集剔除之，杜绝翻案通道。
    targets = _select_review_targets(facts)
    reviews = await _run_reviewers(
        targets,
        provider=provider,
        tools=tools,
        plugin_map=plugin_map,
        settings=settings,
        plugins=context.plugins,
        working_path=working_path,
        stage_id=stage_id,
        facts=facts,
        record=context.record,
        threat_model_block=threat_model_block,
    )
    main_tools = [t for t in tools if t.get("name") != "record_review_verdict"]
    main_plugin_map = {k: v for k, v in plugin_map.items() if k != "record_review_verdict"}

    # 阶段二：主 agent 收齐裁决，分配 CVE 名额并撰写报告树。
    initial_user_message = "\n".join(
        [
            "请基于以下结构化事实与审查裁决撰写领域报告树（report/SCAN_REPORT.md"
            " 与每个 CVE 级漏洞的独立目录），完成后经 record_report_result 提交。",
            f"\n【实验信息】experiment_id={facts['experiment_id']}；"
            f"目标语言: {', '.join(facts['languages']) or '未知'}",
            threat_model_block,
            "\n【上游结构化事实（唯一信息来源，禁止编造其中不存在的漏洞）】",
            json.dumps(facts, ensure_ascii=False)[:120000],
            "",
            _render_review_digest(reviews),
            "",
            _render_severity_rules(settings.cve_candidate_cap),
        ]
    )

    result = await run_react_agent(
        provider=provider,
        tools=main_tools,
        settings=settings,
        system_prompt=skill_text,
        initial_user_message=initial_user_message,
        plugins=context.plugins,
        plugin_map=main_plugin_map,
        working_path=working_path,
        stage_id=stage_id,
        claim_collector=_build_claim_collector,
        # 恢复时提示报告树已随旧 工作副本销毁，agent 依据历史重写。
        checkpoint_writer=context.record.agent_checkpoint_writer(stage_id, "main"),
        resume_state=context.record.load_agent_checkpoint(stage_id, "main"),
        resume_notice=(
            "[续跑提示] 实验从崩溃点恢复：工作副本已重建，你此前写入 "
            "report/ 的报告文件已不存在。请依据上方历史自愈：重写必要"
            "报告文件后继续完成任务，不要重复已确认的审查结论。"
        ),
    )

    if not result.claims:
        raise ValueError("report agent 未提交任何 record_report_result；报告树不完整或缺失")
    # claims 元素即 record_report_result 返回的 manifest 本身（与
    # build/poc 的 claim 语义一致），多次提交时以最后一次为准。
    manifest = result.claims[-1]

    # 整树封存进实验记录；Report 唯一归属 Experiment Record。
    source_tree = working_path / "report"
    if not source_tree.is_dir():
        raise FileNotFoundError(f"报告树不存在: {source_tree}")
    archive_stats = context.record.archive_tree(source_tree, "reports")

    verdict_stats = _verdict_stats(reviews)
    return StageExecution(
        output={**manifest, "archive": archive_stats, "review_verdicts": reviews},
        updates={},
        metrics={
            "cve_count": manifest["stats"]["cve_count"],
            "info_count": manifest["stats"]["info_count"],
            "archived_file_count": archive_stats["file_count"],
            **verdict_stats,
        },
    )


def _verdict_stats(reviews: list[dict[str, Any]]) -> dict[str, int]:
    """裁决统计：各 verdict 计数与未裁决数。"""

    stats = {
        "review_total": len(reviews),
        "review_accepted": 0,
        "review_downgraded": 0,
        "review_rejected": 0,
        "review_unreviewed": 0,
    }
    for item in reviews:
        verdict = item.get("verdict")
        if not verdict:
            stats["review_unreviewed"] += 1
        elif verdict.get("verdict") == "accepted":
            stats["review_accepted"] += 1
        elif verdict.get("verdict") == "downgraded":
            stats["review_downgraded"] += 1
        elif verdict.get("verdict") == "rejected":
            stats["review_rejected"] += 1
    return stats


def _resolve_agent_tools(
    context: StageContext, plugins: Any
) -> tuple[dict[str, Any], list[dict[str, object]]]:
    plugin_map: dict[str, Any] = {}
    tools: list[dict[str, object]] = []
    for plugin in plugins:
        definition = context.plugins.registry.resolve(plugin.id)
        if definition.kind != "agent_tool":
            continue
        plugin_map[plugin.id] = plugin
        tools.append(agent_tool_schema(definition, plugin.config))
    return plugin_map, tools


def _build_claim_collector(name: str, output: dict[str, Any]) -> dict[str, Any] | None:
    if name == "record_report_result" and output.get("recorded"):
        return output.get("result")
    return None
