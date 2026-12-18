"""通用 Agent Runtime：autonomous_discovery / build / poc 三个 agent stage 共用的 ReAct 骨架。

提供 plan/act/摘要/终止循环，参数化 system_prompt、initial_user_message 与
claim_collector，使各 stage 只写差异部分。每步 LLM 调用经 record_llm_interaction
封存，每个工具调用经 PluginExecutor.run_tool 封存为 Plugin Attempt。
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, TypedDict

from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, ConfigDict, Field

from vulnscan.llm.base import ChatMessage, ContextOverflowError
from vulnscan.llm.openai_provider import extract_cache_usage

ClaimCollector = Callable[[str, dict[str, Any]], dict[str, Any] | None]
"""调用方注册的回调：判定一次工具调用是否构成 claim 并返回结构化产物（或 None）。

runtime 不感知具体 claim 工具名（record_finding / record_build_result / record_poc_result），
据此累积 AgentResult.claims 并重置 no_progress（连续无新 claim 即终止）。
"""

# 成本加权系数：缓存命中 token 按全价的 0.1 计入预算， 近似真实 API 成本（hit 通常为原价 1/10）。这是预算计量货币的系统级语义（如同 token
# 本身的定义），不是 per-experiment 行为参数，故为代码常量；模型定价结构变化时校准此值并提交。
_CACHE_COST_WEIGHT = 0.1

# claim 熔断阈值：同一 record 工具连续被拒达到该次数时 注入结构示例（PluginDefinition.claim_example），再失败一次即终止本 run
# 走兜底。
_CLAIM_REJECT_EXAMPLE_AT = 3
_CLAIM_REJECT_ABORT_AT = 4

# 派发纠偏阈值：主 agent 连续 N 轮单发 dispatch_subagent 时注入催促。纠偏行为非资源参数，写死在代码；并发上限本身是 YAML
# 参数（subagent_max_concurrency）。
_SINGLE_DISPATCH_NUDGE_AT = 2

# 工具纪律软闸门：search_code 连续 N 轮 为主且从未伴随 trace_path/codebase_memory 时注入一次纠偏。
_GREP_CHAIN_NUDGE_AT = 4


def _cost_weighted_delta(usage: dict[str, Any], hit: int | None, miss: int | None) -> int:
    """一次 LLM 调用的成本加权 token 增量：hit×0.1 + miss + completion。

    缓存信息缺失（双方言都不匹配）时退回 total_tokens 全价，保证预算闸门
    永不因计量缺失而放行。token_used（全量口径）继续保留用于可见性与跨实验 比较；预算判定一律用本函数口径。
    """

    total = int(usage.get("total_tokens") or 0)
    if hit is None or miss is None:
        return total
    completion = int(usage.get("completion_tokens") or 0)
    return int(round(hit * _CACHE_COST_WEIGHT)) + int(miss) + completion


class AgentSettings(BaseModel):
    """agent 循环的行为参数，全部由 yaml 显式给出；三个 agent stage 共用。"""

    model_config = ConfigDict(extra="forbid")

    model_id: str
    max_steps: int = Field(ge=1)
    token_budget: int = Field(ge=1)
    # 单 claim agent（build/poc）无"连续无新 claim"语义，显式置 null 禁用该闸门；资源由
    # max_steps/token_budget/timeout 三闸门约束。
    no_progress_threshold: int | None = Field(ge=1)
    message_window: int = Field(ge=1)
    summary_trigger: int = Field(ge=1)
    max_tokens_per_step: int = Field(ge=1)
    max_repeat_warnings: int = Field(default=2, ge=0)
    # 墙钟软期限（秒；None=不启用现行为）。到点后 agent 在下一 plan 步
    # 优雅终止（terminated_reason=time_budget），已 claim 的 findings 全量
    # 保留、Stage 正常完成——不触发编译层 asyncio.wait_for 硬取消
    # （硬取消会丢弃全部中间产物并使 Stage 记 failed）。须显式配置且
    # 小于所在 Stage 的 timeout_seconds（margin 由 YAML 保证）。
    wall_clock_seconds: int | None = Field(default=None, ge=1)


class AgentState(TypedDict, total=False):
    """ReAct Subgraph 的内部状态。"""

    messages: list[dict[str, Any]]
    claims: list[dict[str, Any]]
    explored: list[str]
    dispatched_dirs: list[str]
    step: int
    token_used: int
    no_progress: int
    finished: bool
    pending_tool_calls: list[dict[str, Any]]
    steps_since_notebook: int
    coverage_done: int
    last_summary: str
    subagent_cache: dict[str, list[dict[str, Any]]]
    subagent_token_used: int  # 本 run 内子 agent 消耗累计（双层预算的全局池侧）
    cache_hit_tokens: int  # prompt 缓存命中累计（可见性，不参与预算计量）
    cache_miss_tokens: int  # prompt 缓存未命中累计
    warning_counts: dict[str, int]  # 同类动态警告注入次数（频控）
    contract: dict[str, Any] | None  # 主 agent 的审计上下文契约（record_contract 提交）
    terminated_reason: str  # plan 节点异常终止时显式记录（context_overflow）
    cost_used: int  # 成本加权消耗累计（预算闸门唯一判定口径）
    subagent_cost_used: int  # 子 agent 成本加权消耗累计
    claim_reject_streak: int  # claim 工具连续被拒次数（熔断计数，成功 claim 重置）
    single_dispatch_streak: int  # 主 agent 连续单发派发轮数（派发纠偏计数）
    grep_chain_streak: int  # 连续「search_code 为主、无图工具」轮数（工具纪律闸门）
    contract_attempts: int  # record_contract 提交次数（完备性校验只约束首次）
    # ── 墙钟软期限 ──
    _deadline_at: float | None  # time.monotonic() 绝对期限（None=未启用）
    # ── 结束门──
    _submit_gate_used: bool  # 强制提交门已用过（每 run 至多一次）
    _step_ceiling: int | None  # 门后续跑的步数上限覆写（None=用 settings.max_steps）
    # ── 覆盖门──
    _coverage_gate_used: int  # 收工覆盖门已触发次数（每 run 至多 2 次）


@dataclass(frozen=True)
class AgentResult:
    """run_react_agent 的返回值。"""

    messages: list[dict[str, Any]]
    claims: list[dict[str, Any]]
    step: int
    token_used: int
    terminated_reason: str
    last_summary: str = ""
    subagent_token_used: int = 0
    cache_hit_tokens: int = 0
    cache_miss_tokens: int = 0
    # 成本加权口径：hit×0.1 + miss + completion，预算判定唯一依据；token_used 保留全量口径仅供可见性与跨实验比较。
    cost_used: int = 0
    subagent_cost_used: int = 0
    contract: dict[str, Any] | None = None
    submit_gate_used: bool = False
    coverage_gate_used: int = 0

    @property
    def total_token_used(self) -> int:
        """含子 agent 的真实总消耗（全量口径；可见性与比较用，不判预算）。"""

        return self.token_used + self.subagent_token_used

    @property
    def total_cost_used(self) -> int:
        """含子 agent 的成本加权总消耗。"""

        return self.cost_used + self.subagent_cost_used


# ── sub-agent 派发：run_react_agent 的内置可选能力 ── dispatch_subagent 不走 PluginExecutor（handler
# 拿不到 plugin_map/tools 组装子 run）， 而由 act 节点直接拦截、在主 run 内启动子 run_react_agent。子 run
# enable_subagent=False 禁递归。LLM 经 function-calling 调用，schema 由 run_react_agent 在
# enable_subagent=True 时加入 tools 列表暴露给模型。


class DispatchSubagentArgs(BaseModel):
    """dispatch_subagent 的 LLM 调用入参。"""

    model_config = ConfigDict(extra="forbid")

    task: str = Field(description="子 agent 要完成的安全审计任务，如 '审计 S3 上传链路的访问控制'")
    focus_path: str = Field(
        description="子 agent 聚焦的目录路径（相对工作副本根），如 'packages/blocks/fileInput'"
    )
    task_id: str | None = Field(
        default=None,
        description=(
            "可选。传入之前某次 dispatch_subagent 返回的 task_id 可恢复同一子 agent session，"
            "子 agent 继承之前的上下文（不重新理解目录），适合追问特定线索。"
            "不传则启动新 session。"
        ),
    )


_DISPATCH_SUBAGENT_SCHEMA: dict[str, object] = {
    "name": "dispatch_subagent",
    "description": (
        "派子 agent 探索指定目录并返回安全发现结构化摘要（纯协调者模式）。"
        "子 agent 有独立上下文（不占你的消息窗口）和独立预算"
        "（默认 600K tokens/60 步，不计入你的预算），"
        "并自动继承你的架构理解（auth 模型/路由结构等），无需自己重读架构文件。"
        "**这是你的核心工具**——你作为协调者，所有目录探索都应通过此工具委派，"
        "自己只读 1-3 个架构入口文件理解全局，不逐个读 handler。"
        "返回该目录的：漏洞清单 + 待验证线索 + 已排除假设 + 关键文件 + 结构要点。"
        "**并行是强制的**：把待审计目录整理成一批，在一条消息中同时发出"
        " 3~4 个 dispatch_subagent 调用（并发上限内并行执行、超出排队）——"
        "逐个单发会串行等待，实验时长成倍膨胀。"
        "如需追问同一目录的特定线索，传入上次返回的 task_id 恢复子 agent 上下文。"
        "子 agent 发现的漏洞自动合并到总 findings。子 agent 不能再派子 agent。"
    ),
    "parameters": DispatchSubagentArgs.model_json_schema(),
}

_SUBAGENT_SYSTEM_PROMPT = """\
你是 autofind 主 agent 派发的探索子 agent，专注探索指定目录的安全问题。

主 agent 会在初始消息中提供架构上下文（auth 模型、路由注册方式、中间件链、已确认/排除的结论）。
**直接信任并使用这些架构结论，不要重读架构文件去重新推导**——你的职责是读 focus_path 内的 handler
做漏洞检查，不是重新理解全局架构。

工作方式：
- 在 focus_path 目录内探索（read_file/search_code/run_shell/trace_path/codebase_memory），
  映射该目录的结构与危险点（HTTP 路由/危险 sink/auth guard/敏感数据流/对象级授权）。
- 工具路由（省 token 纪律）：追调用链/上下游/谁调用了谁/source→sink → codebase_memory 的
  trace_path（一次返回整条链路）；定位代码/字面量 → search_code 拿 file:line；
  精读 → read_file 按 search_code 给的行号传 start_line/end_line 定范围；
  run_shell 只做 ls/find 等目录操作——**禁止用 grep 逐跳拼调用链**，
  那比 trace_path 多花 5~10 倍 token 且容易漏间接调用。
- 发现漏洞直接 record_finding 提交（带完整证据链），notebook 记录结论。
- 最后用一条消息总结该目录的：发现清单 + 可疑但未确认的点 + 已排除的安全假设 + 目录结构要点。

约束：
- 只在 focus_path 目录内探索，不要跑出范围。
- 你不能再派子 agent（dispatch_subagent 不可用）。
- 预算有限（独立 600K tokens/60 步），聚焦纵深。
- 不要重复读同一行号区间（防循环按精确区间计数，同区间重读会被硬拦；同文件不同
  区间可续读，但跨区间累计有路径级硬顶）——回顾用 notebook search。

证据要求：record_finding 附 reachability_reasoning + code_snippets(≥1) + trace(≥1)。
反幻觉：未读实际代码不得 claim；file:line 必须真实。
"""


class RecordContractArgs(BaseModel):
    """record_contract 的 LLM 调用入参。

    字段必填，schema 层强制威胁建模落地而非 prompt 自觉。
    """

    model_config = ConfigDict(extra="forbid")

    auth_model: str = Field(description="认证模型结论：谁如何认证、公开/受保护边界在哪")
    route_registration: str = Field(
        description="路由注册方式：框架、注册入口文件、中间件链挂载顺序"
    )
    key_files: list[str] = Field(
        description="理解架构所读的关键文件清单（file: 一句话结论），供子 agent 免重读"
    )
    danger_areas: list[str] = Field(description="识别出的危险区域目录及原因（目录: 为什么危险）")
    project_type: str = Field(
        description="项目类型判断（开放集合：Web 应用/CLI 工具/桌面应用/框架或库/传输服务/…）"
    )
    assets: str = Field(description="资产：什么值得攻击（数据/凭据/文件系统/主机/下游用户）")
    entry_points: str = Field(
        description="入口：不可信输入从哪进来（HTTP 请求/命令行参数/协议消息/输入文件/环境变量/上层调用者传入的参数——库的入口是公开 API 的入参）"
    )
    trust_boundaries: str = Field(
        description="信任边界与威胁主体：谁是攻击者（匿名访客/低权用户/恶意对端/本地低权用户/恶意输入文件/上层不可信调用者）"
    )
    attack_surface: str = Field(
        description="攻击面：由资产/入口/威胁主体推导的优先审计区域（不套 Web 清单）"
    )
    execution_boundaries: str = Field(
        description=(
            "执行边界（第五要素）：系统内执行不可信/次级代码或数据的引擎"
            "及其防护——沙箱/表达式引擎/模板引擎/正则引擎/SQL 方言/反序列化器及"
            "其 allowlist；写明引擎所在目录与防护机制（如'表达式求值在 "
            "packages/workflow/src/expression-sandboxing.ts，Proxy allowlist 防护'）；"
            "无执行引擎写'无'——引擎自身的完整性是攻击面，必须作为危险区域派发审计"
        )
    )


_RECORD_CONTRACT_SCHEMA: dict[str, object] = {
    "name": "record_contract",
    "description": (
        "提交你对项目的结构化理解：威胁建模五要素（项目类型/资产/入口/信任边界"
        "与威胁主体/攻击面/执行边界）+ 架构契约（auth 模型/路由注册/关键文件结论/"
        "危险区域）。**完成架构理解后立即调用，且必须在第一次 dispatch_subagent "
        "之前**——你提交的契约会自动注入每个子 agent 与下游裁决者（深审/审查），"
        "使其无需重读架构文件即可获得一致的威胁模型。"
        "之后发现新的架构要点可再次调用更新契约。"
    ),
    "parameters": RecordContractArgs.model_json_schema(),
}


def render_threat_model_block(contract: dict[str, Any] | None) -> str:
    """把审计契约渲染为下游裁决者初始消息的威胁建模块。

    report 审查员与 poc 深审 reviewer 是独立 run，看不到 autofind 的探索
    上下文——没有这块，它们会孤立地用"单应用安全视角"审"库/框架目标"， 把文档免责误当不可利用。contract 缺失时 显式声明并给出通用引导，不静默跳过。
    """

    if not contract:
        return (
            "\n【威胁建模（上下文缺失）】\n"
            "上游 agent 未提交威胁建模契约（record_contract 未被调用）。"
            "请先自行推断项目类型与威胁主体再裁决：目标是库/框架/生成器时，"
            "威胁主体通常是'把不可信数据传入公开 API 的上层调用者'；"
            "CLI/服务类目标是恶意对端或本地低权用户。不要默认单应用 Web 视角。"
        )
    lines = [
        "\n【威胁建模（上游契约，裁决口径的唯一上下文来源）】",
        f"- 项目类型: {contract.get('project_type', '未标注')}",
        f"- 资产: {contract.get('assets', '未标注')}",
        f"- 入口: {contract.get('entry_points', '未标注')}",
        f"- 信任边界与威胁主体: {contract.get('trust_boundaries', '未标注')}",
        f"- 攻击面: {contract.get('attack_surface', '未标注')}",
        f"- 执行边界: {contract.get('execution_boundaries', '未标注')}",
        f"- 认证模型: {contract.get('auth_model', '')}",
    ]
    danger = contract.get("danger_areas") or []
    if danger:
        shown = "\n".join(f"  - {d}" for d in danger[:8])
        lines.append(f"- 危险区域:\n{shown}")
    return "\n".join(lines)


def _render_messages(messages: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for msg in messages:
        role = msg.get("role", "?")
        if role == "assistant":
            tool_calls = msg.get("tool_calls") or []
            names = ",".join(tc.get("function", {}).get("name", "") for tc in tool_calls)
            parts.append(f"[assistant call={names}] {msg.get('content') or ''}")
        elif role == "tool":
            parts.append(f"[tool] {(msg.get('content') or '')[:500]}")
        else:
            parts.append(f"[{role}] {msg.get('content') or ''}")
    return "\n".join(parts)


def _estimate_tokens(messages: list[dict[str, Any]]) -> int:
    """粗估 messages 的 token 数（字符数 ÷ 3.5，中英混合近似）。

    类似 opencode 的 Token.estimate(JSON.stringify(msgs))，目标不是精确而是 判断「是否该压缩」，±30%
    误差可接受。
    """
    total_chars = 0
    for msg in messages:
        content = msg.get("content") or ""
        total_chars += len(content)
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function", {})
            total_chars += len(fn.get("name", "")) + len(fn.get("arguments", ""))
    return int(total_chars / 3.5)


def _prune_tool_outputs(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """notebook 指针式裁剪：把旧 read_file tool result 替换为 notebook 指针。

    先扫描 assistant tool_calls 建立 tool_call_id → (name, path) 映射， 再把对应 read_file 的
    tool result content 替换为指针，让模型知道「读过什么、 结论在哪」——比 opencode 的闷头清空（[Old tool result
    content cleared]）更优， 因为 SuperAudit 有 notebook 可指向。
    """
    tc_map: dict[str, tuple[str, str]] = {}
    for msg in messages:
        if msg.get("role") != "assistant":
            continue
        for tc in msg.get("tool_calls") or []:
            tc_id = tc.get("id", "")
            fn = tc.get("function", {})
            name = fn.get("name", "")
            raw_args = fn.get("arguments", "{}")
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except Exception:
                args = {}
            path = args.get("path") or args.get("file_path") or args.get("filePath") or ""
            tc_map[tc_id] = (name, path)

    result: list[dict[str, Any]] = []
    for msg in messages:
        if msg.get("role") != "tool":
            result.append(msg)
            continue
        tc_id = msg.get("tool_call_id", "")
        info = tc_map.get(tc_id)
        if info is None:
            result.append(msg)
            continue
        name, path = info
        if name != "read_file" or not path:
            result.append(msg)
            continue
        basename = Path(path).name if path else path
        pruned = dict(msg)
        pruned["content"] = (
            f"[已读] {path}。关键结论见 notebook search:{basename}。"
            "如需回顾文件内容请重新 read_file。"
        )
        result.append(pruned)
    return result


_SOFT_STATE_PROMPT = """\
你在压缩一次安全审计 agent 的历史。输出结构化中文摘要，严格按以下格式：

## 审计目标
- [一到两句描述当前审计目标]

## 待验证线索
- [可疑但未确认的安全问题，或 "(none)"]

## 已排除假设
- [已验证排除的假设，避免重复检查，或 "(none)"]

## 关键文件
- [file:line: 为什么重要，或 "(none)"]

## 下一步
1. [最紧急的下一步，或 "(none)"]

规则：
- 保留每个 section，即使为空写 "(none)"
- 用简洁要点，不要写段落
- 保留精确的文件路径、符号名、行号
- 不要描述摘要过程本身
- 已确认漏洞和端点覆盖率由系统自动注入，你不需要输出这两节

如果提供了上一版摘要，从中继承审计目标、约束、决策和待验证线索（即使本次对话未提及），只丢弃已完成且不再需要的；本次对话晚于上版摘要，冲突处以本次为准。
"""


def _format_claims_section(claims: list[dict[str, Any]]) -> str:
    """从 state.claims 重新生成已确认漏洞 section（硬事实，不经 LLM，不漂移）。"""
    if not claims:
        return "## 已确认漏洞（自动生成，勿修改）\n- (none)"
    lines = ["## 已确认漏洞（自动生成，勿修改）"]
    for c in claims:
        ctype = c.get("type") or c.get("id") or "?"
        cfile = c.get("file") or c.get("path") or "?"
        cline = c.get("line") or "?"
        lines.append(f"- [{ctype}] {cfile}:{cline}")
    return "\n".join(lines)


def _format_coverage_section(done: int, target: int) -> str:
    """从 coverage_done 重新生成端点覆盖 section（硬事实，不经 LLM）。"""
    if target <= 0:
        return ""
    return f"## 端点覆盖（自动生成）\n已判定 {done}/{target} 个端点。"


async def _summarize(
    provider: Any,
    old_messages: list[dict[str, Any]],
    previous_summary: str = "",
    claims: list[dict[str, Any]] | None = None,
    coverage_done: int = 0,
    coverage_target: int = 0,
) -> str:
    """混合累积结构化摘要。

    软状态（目标/线索/假设/文件/下一步）由 LLM 从旧消息生成并从上一版摘要累积继承；硬事实（已确认漏洞/端点覆盖）从 state.claims 和
    coverage_done 重新生成，不经 LLM。
    """
    rendered = _render_messages(old_messages)[:16000]
    system_content = _SOFT_STATE_PROMPT
    if previous_summary:
        system_content += (
            "\n\n--- 上一版摘要（继承目标/约束/线索，冲突以本次为准）---\n" + previous_summary
        )
    messages = [
        ChatMessage(role="system", content=system_content),
        ChatMessage(role="user", content=rendered),
    ]
    # 同步 SDK 客户端丢线程池：压缩调用不阻塞事件循环
    result = await asyncio.to_thread(provider.complete, messages)
    soft_state = result.get("content", "")
    hard_facts = "\n\n" + _format_claims_section(claims or [])
    coverage = _format_coverage_section(coverage_done, coverage_target)
    if coverage:
        hard_facts += "\n\n" + coverage
    return soft_state + hard_facts


def _group_rounds(rest: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """把消息按"轮次"分组：一个 assistant(含 tool_calls) + 其后续 tool results 为一轮。

    摘要按整轮切，避免切断 tool_calls/tool_result 对导致 API 拒绝。
    """

    rounds: list[list[dict[str, Any]]] = []
    cur: list[dict[str, Any]] = []
    for msg in rest:
        if msg.get("role") == "tool":
            cur.append(msg)
        else:
            if cur:
                rounds.append(cur)
            cur = [msg]
    if cur:
        rounds.append(cur)
    return rounds


async def _maybe_summarize(
    provider: Any,
    messages: list[dict[str, Any]],
    settings: AgentSettings,
    last_summary: str = "",
    claims: list[dict[str, Any]] | None = None,
    coverage_done: int = 0,
    coverage_target: int = 0,
    forced_keep_rounds: int | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """惰性压缩：token 估算触发（或溢出强制），尾部追加式执行。

    返回 (new_messages, new_summary)。new_summary 为空串表示未触发压缩。

    执行方式： - 历史消息不可变；摘要消息追加在截断点处，成为新前缀的起点 - 头部硬截断被压缩轮次（system 提示保留） - tool result
    指针化仅在被压轮次内执行 - 近 message_window 轮原文保留（forced_keep_rounds 用于溢出降档，逐级减半）
    """

    estimated = _estimate_tokens(messages)
    forced = forced_keep_rounds is not None
    if not forced and estimated <= settings.summary_trigger:
        return messages, ""
    system_msgs = [m for m in messages if m.get("role") == "system"]
    # 尾部追加式：system 之外的首条若为旧摘要消息也随头部一并截断
    rest = [m for m in messages if m.get("role") != "system"]
    rounds = _group_rounds(rest)
    keep_rounds = (
        settings.message_window
        if forced_keep_rounds is None
        else min(forced_keep_rounds, settings.message_window)
    )
    if len(rounds) <= keep_rounds:
        if not forced:
            return messages, ""
        keep_rounds = max(len(rounds) - 1, 0)  # 强制时至少压掉最旧一轮
    to_summarize = [m for r in rounds[:-keep_rounds] for m in r] if keep_rounds else rest
    keep = [m for r in rounds[len(rounds) - keep_rounds :] for m in r] if keep_rounds else []
    pruned = _prune_tool_outputs(to_summarize)
    summary_text = await _summarize(
        provider, pruned, last_summary, claims or [], coverage_done, coverage_target
    )
    # 摘要消息在截断点处（被压轮次之后、保留轮次之前），构成新前缀的起点。
    # role=user 而非 system：llamacpp/Qwen 等本地引擎的 chat 模板要求 system
    # 消息唯一且在开头（中间 system 触发 Jinja raise），DeepSeek 等云端 API
    # 虽容忍，但统一 user 承载（带 [之前的任务摘要] 前缀）对所有后端兼容。
    summary_msg = {
        "role": "user",
        "content": (
            f"[之前的任务摘要]\n{summary_text}\n\n"
            "⚠ 你的部分历史已压缩为摘要。如果尚未用 notebook 记录关键分析结论"
            "（已确认的漏洞、已排除的假设、关键 file:line），请立即记录——"
            "摘要无法替代 notebook 的持久记忆。"
        ),
    }
    # 摘要消息在截断点处（被压轮次之后、保留轮次之前），构成新前缀的起点
    return system_msgs + [summary_msg] + keep, summary_text


# read_file 防循环签名归一化的 cap 窗口（行数），与 read_file 插件 preview_lines
# （各语言 configs 均为 200）对齐：end_line 按 [start, start+199] 截断——签名忠实
# 刻画 hard-cap 语义下实际返回的内容区间。
_READ_RANGE_WINDOW = 200


def _norm_path(p: str) -> str:
    """规范化路径用于重复检测：去 ./、统一斜杠、lower，避免 LLM 路径变体绕过硬拦。"""
    try:
        norm = os.path.normpath(p).replace("\\", "/").rstrip("/")
        return norm.lower()
    except Exception:
        return p.lower()


def _explored_signature(name: str, args: dict[str, Any]) -> str:
    if name == "read_file":
        # 精确区间签名：签名 = [start, min(end, start+cap-1)]，与 read_file hard-cap
        # 返回语义严格对齐——无范围/恰好全窗口/超大 end 三种 调用实际返回相同内容，签名也相同。同区间重读=重复（防循环），跨区间
        # （分页/定点续读）=新内容；防「分片刷区间变相通读」由路径级硬顶兜底。
        path = _norm_path(args.get("path", ""))
        start = args.get("start_line")
        try:
            start = max(1, int(start)) if start is not None else 1
        except (TypeError, ValueError):
            start = 1
        end = args.get("end_line")
        try:
            end = int(end) if end is not None else start + _READ_RANGE_WINDOW - 1
        except (TypeError, ValueError):
            end = start + _READ_RANGE_WINDOW - 1
        end = min(max(end, start), start + _READ_RANGE_WINDOW - 1)
        return f"read_file({path},{start}-{end})"
    if name == "codebase_memory":
        return f"codebase_memory.{args.get('tool', '')}"
    if name == "run_shell":
        return f"run_shell({args.get('command', '')})"
    if name == "skill_loader":
        return f"skill_loader({args.get('skill_name', '')})"
    if name == "write_file":
        return f"write_file({args.get('path', '')})"
    return name


def _stringify_tool_output(output: dict[str, Any]) -> str:
    text = json.dumps(output, ensure_ascii=False)
    return text[:12000]


def _make_plan_node(
    provider: Any,
    tools: list[dict[str, object]],
    settings: AgentSettings,
    coverage_target: int = 0,
    step_reminder: tuple[int, str | Callable[[dict[str, Any]], str | None]] | None = None,
):
    # 前缀缓存根基：同一 run 内 tools 列表与顺序字节级不变、 system prompt 为常量——任何动态内容进入二者都会静默毁掉全部前缀缓存。

    async def plan(state: AgentState) -> dict[str, Any]:
        # 预算判定用成本加权口径（hit×0.1 + miss + completion）——预算管成本；summary_trigger
        # 独立承担上下文健康职责，两者解耦。
        cost_total = state.get("cost_used", 0) + state.get("subagent_cost_used", 0)
        if cost_total >= settings.token_budget:
            return {
                "messages": state.get("messages", []),
                "pending_tool_calls": [],
                "finished": True,
                "step": state.get("step", 0),
                "token_used": state.get("token_used", 0),
                "subagent_token_used": state.get("subagent_token_used", 0),
                "terminated_reason": "token_budget",
            }
        # claim 熔断闸门：record_* 连续被拒达终止阈值（示例 注入后仍失败）→ 终止本 run 走兜底，保住剩余预算。
        if state.get("claim_reject_streak", 0) >= _CLAIM_REJECT_ABORT_AT:
            return {
                "messages": state.get("messages", []),
                "pending_tool_calls": [],
                "finished": True,
                "step": state.get("step", 0),
                "token_used": state.get("token_used", 0),
                "terminated_reason": "claim_rejected",
            }
        if (
            settings.no_progress_threshold is not None
            and state.get("no_progress", 0) >= settings.no_progress_threshold
        ):
            return {
                "messages": state.get("messages", []),
                "pending_tool_calls": [],
                "finished": True,
                "step": state.get("step", 0),
                "token_used": state.get("token_used", 0),
                "terminated_reason": "no_progress",
            }
        messages = list(state.get("messages", []))
        last_summary = state.get("last_summary", "")
        warnings = dict(state.get("warning_counts", {}))

        def _allow_warning(kind: str) -> bool:
            """同类动态警告频控：超限后不再注入，纯烧 prompt。"""

            count = warnings.get(kind, 0)
            if count >= settings.max_repeat_warnings:
                return False
            warnings[kind] = count + 1
            return True

        # ── 溢出兜底：降档重试最多 2 次 ──
        compaction_attempts = 0
        result: dict[str, Any] = {}
        while True:
            messages, new_summary = await _maybe_summarize(
                provider,
                messages,
                settings,
                last_summary=last_summary,
                claims=state.get("claims", []),
                coverage_done=state.get("coverage_done", 0),
                coverage_target=coverage_target,
            )
            if new_summary:
                last_summary = new_summary

            # 步数临期提醒：到达阈值步数仍无 claim 时催促立即提交， 避免 reviewer 耗尽步数后裁决整体丢失。频控复用
            # _allow_warning。callable 形态：动态按 state 计算提醒文本（如 danger_areas 派发缺口督促），由
            # callable 决定返回 None（不注入）。
            if step_reminder is not None and state.get("step", 0) >= step_reminder[0]:
                payload = step_reminder[1]
                if callable(payload):
                    if _allow_warning("step_dynamic_reminder"):
                        dynamic_text = payload(state)
                        if dynamic_text:
                            messages = messages + [
                                {
                                    "role": "user",
                                    "content": f"[系统提醒] {dynamic_text}",
                                }
                            ]
                elif not state.get("claims") and _allow_warning("step_deadline_reminder"):
                    messages = messages + [
                        # 运行时注入的提醒一律 user+[系统提醒] 前缀：本地引擎 chat
                        # 模板禁止中间 system 消息（Jinja raise），云端 API 同样兼容。
                        {"role": "user", "content": f"[系统提醒] {payload}"}
                    ]

            # notebook 强制提醒：连续 N 步未写 notebook 时注入 system message
            steps_since_nb = state.get("steps_since_notebook", 0)
            if steps_since_nb >= 10 and _allow_warning("notebook_reminder"):
                messages = messages + [
                    {
                        "role": "user",
                        "content": (
                            f"[系统提醒] 你已连续 {steps_since_nb} 步未记录 notebook。"
                            "请先用 notebook add 记录"
                            "当前所有分析结论（已检查的 sink/端点、已确认/排除的假设、关键 file:line），"
                            "然后继续探索。notebook 是你的持久记忆——不记录的话摘要压缩后结论会丢失。"
                        ),
                    }
                ]

            # 端点覆盖率催促：阶段二清单未判定完时每轮提醒，强制 agent 逐端点 Deep Verdict
            cov_done = state.get("coverage_done", 0)
            if (
                coverage_target
                and cov_done < coverage_target
                and _allow_warning("coverage_reminder")
            ):
                messages = messages + [
                    {
                        "role": "user",
                        "content": (
                            f"[系统提醒] 端点覆盖率：已判定 {cov_done}/{coverage_target} 个端点"
                            "（notebook add 的 content 含 EP 前缀才算）。"
                            f"还有 {coverage_target - cov_done} 个端点未判定，请继续逐个 "
                            "read_file 读端点函数体 + notebook add 记 `EP<N> verdict=...`。"
                        ),
                    }
                ]

            # 重复操作检测：read_file 重复读 + dispatch_subagent 重复派同目录
            explored = state.get("explored", [])
            op_counts: dict[str, int] = {}
            for sig in explored:
                if isinstance(sig, str) and (
                    sig.startswith("read_file(") or sig.startswith("dispatch_subagent(")
                ):
                    op_counts[sig] = op_counts.get(sig, 0) + 1
            repeats = sorted(((s, c) for s, c in op_counts.items() if c >= 2), key=lambda x: -x[1])[
                :6
            ]
            if repeats and _allow_warning("repeat_warning"):
                parts = []
                for s, c in repeats:
                    inner = s[s.find("(") + 1 : -1] if "(" in s and s.endswith(")") else s
                    path_part, _, range_part = inner.partition(",")
                    name = Path(path_part).name if path_part else s
                    if range_part:
                        name = f"{name}[{range_part}]"
                    kind = "重复读" if s.startswith("read_file") else "重复派同目录"
                    parts.append(f"{name}(×{c},{kind})")
                repeat_str = ", ".join(parts)
                messages = messages + [
                    {
                        "role": "user",
                        "content": (
                            f"[系统提醒] ⚠ 检测到重复操作：{repeat_str}。你在原地打转浪费 token——"
                            "已读文件用 notebook search 回顾，已派目录的子 agent 结果在之前的 tool 返回里。"
                            "去覆盖**新的、未探索的**区域，不要重复。"
                        ),
                    }
                ]

            # 推理模型可能因 reasoning 占满 max_tokens 而产出空响应；重试最多 3 次。provider 是同步 SDK
            # 客户端，直接调用会阻塞事件循环——同轮多个子 run 的 gather 名存实亡。丢线程池解放事件循环，HTTP 等待期间 GIL 释放，真并发生效。
            tool_calls: list[dict[str, Any]] | None = None
            for _ in range(3):
                try:
                    node_cap = _node_time_cap_seconds(state)
                    if node_cap is not None and node_cap <= 0:
                        return _deadline_graceful_finish(state, messages, warnings)
                    capped = node_cap is not None
                    llm_started = time.monotonic()
                    llm_call = asyncio.to_thread(
                        provider.complete_with_tools,
                        messages,
                        tools,
                        settings.max_tokens_per_step,
                    )
                    if capped:
                        try:
                            result = await asyncio.wait_for(llm_call, timeout=node_cap)
                        except TimeoutError:
                            # 区分我们的 cap 还是 SDK 自身超时：cap 触发耗时必≈cap。
                            if time.monotonic() - llm_started < node_cap - 1.0:
                                raise
                            # 单次 LLM 等待跨过软期限（含 429 退避重试风暴）：
                            # 不再重试，直接优雅收尾（已有 claims 由 handler 提交）。
                            return _deadline_graceful_finish(state, messages, warnings)
                    else:
                        result = await llm_call
                except ContextOverflowError:
                    # 被动兜底：强制压缩降档（keep 轮减半）后重试；累计 ≤2 次
                    if compaction_attempts >= 2:
                        return {
                            "messages": messages,
                            "pending_tool_calls": [],
                            "finished": True,
                            "step": state.get("step", 0) + 1,
                            "token_used": state.get("token_used", 0),
                            "terminated_reason": "context_overflow",
                            "warning_counts": warnings,
                        }
                    compaction_attempts += 1
                    forced = max(settings.message_window // (2**compaction_attempts), 1)
                    messages, new_summary = await _maybe_summarize(
                        provider,
                        messages,
                        settings,
                        last_summary=last_summary,
                        claims=state.get("claims", []),
                        coverage_done=state.get("coverage_done", 0),
                        coverage_target=coverage_target,
                        forced_keep_rounds=forced,
                    )
                    if new_summary:
                        last_summary = new_summary
                    break  # 跳出空响应重试，回到外层 while 重新组装
                else:
                    tool_calls = result.get("tool_calls")
                    content = ((result.get("message") or {}).get("content") or "").strip()
                    if tool_calls or content:
                        break
            else:
                continue  # for-else：空响应重试耗尽仍未跳出 → 回到外层 while（不可能路径，防御性）

            if "message" in result or tool_calls:
                break  # 成功获得响应，退出外层 while

        assistant_msg = dict(result.get("message") or {"role": "assistant", "content": ""})
        if tool_calls:
            assistant_msg["tool_calls"] = [
                {"id": tc["id"], "type": "function", "function": tc["function"]}
                for tc in tool_calls
            ]
        new_messages = messages + [assistant_msg]
        usage = result.get("usage") or {}
        token_used = state.get("token_used", 0) + int(usage.get("total_tokens") or 0)
        # 缓存记账：hit/miss 分解累计，仅可见性——预算按成本加权口径；兼容 DeepSeek（prompt_cache_hit/miss_tokens）与
        # Responses（cached_tokens）双方言
        hit_delta, miss_delta = extract_cache_usage(usage)
        cache_hit = state.get("cache_hit_tokens", 0) + int(hit_delta or 0)
        cache_miss = state.get("cache_miss_tokens", 0) + int(miss_delta or 0)
        # 成本加权累计：预算闸门的唯一判定口径
        cost_used = state.get("cost_used", 0) + _cost_weighted_delta(usage, hit_delta, miss_delta)
        update: dict[str, Any] = {
            "messages": new_messages,
            "pending_tool_calls": tool_calls or [],
            "finished": not bool(tool_calls),
            "step": state.get("step", 0) + 1,
            "token_used": token_used,
            "cost_used": cost_used,
            "cache_hit_tokens": cache_hit,
            "cache_miss_tokens": cache_miss,
            "warning_counts": warnings,
        }
        if last_summary != state.get("last_summary", ""):
            update["last_summary"] = last_summary
        return update

    return plan


def _make_act_node(
    plugins: Any,
    plugin_map: dict[str, Any],
    working_path: Path,
    stage_id: str,
    settings: AgentSettings,
    claim_collector: ClaimCollector,
    coverage_prefix: str = "",
    enable_subagent: bool = False,
    subagent_token_budget: int = 600_000,
    subagent_max_steps: int = 60,
    subagent_system_prompt: str = _SUBAGENT_SYSTEM_PROMPT,
    subagent_max_concurrency: int = 1,
    provider: Any = None,
    tools: list[dict[str, object]] | None = None,
    claim_capacity: int | None = None,
    subagent_budget_tiers: list[dict[str, int]] | None = None,
    contract_required_dirs: list[str] | None = None,
):
    async def act(state: AgentState) -> dict[str, Any]:
        messages = list(state.get("messages", []))
        claims = list(state.get("claims", []))
        explored = list(state.get("explored", []))
        dispatched_dirs = list(state.get("dispatched_dirs", []))
        subagent_cache = dict(state.get("subagent_cache", {}))
        pending = state.get("pending_tool_calls", [])
        new_claims = 0
        tools_succeeded = 0
        explored_before = set(explored)
        novel_tools = 0
        rf_hard_limit = 2 if enable_subagent else 4
        # 主严子宽与 rf_hard_limit 同例：主 12 / 子 12。
        rf_path_limit = 12 if enable_subagent else 12
        # claim 熔断计数：record_* 连续被拒累计，成功 claim 清零
        claim_reject_streak = state.get("claim_reject_streak", 0)

        remaining_calls: list[dict[str, Any]] = []
        contract_state: dict[str, Any] | None = state.get("contract")
        contract_attempts = state.get("contract_attempts", 0)
        for call in pending:
            fn = call.get("function", {})
            if fn.get("name", "") == "record_contract":
                contract_attempts += 1
                try:
                    raw_args = fn.get("arguments", "{}")
                    args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                    contract = RecordContractArgs.model_validate(args)
                    # 第 3 次起放行（宽容防死循环：record_contract 不走 claim 熔断）。
                    if contract_state is None and contract_attempts <= 2:
                        coverage_error = _validate_contract_coverage(
                            contract, working_path, contract_required_dirs
                        )
                        if coverage_error:
                            raise ValueError(coverage_error)
                    contract_state = dict(contract.model_dump())
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call.get("id", ""),
                            "content": (
                                "✅ 契约已记录，将自动注入后续所有子 agent。"
                                "可继续 dispatch_subagent。"
                            ),
                        }
                    )
                    tools_succeeded += 1
                    novel_tools += 1
                except Exception as exc:
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call.get("id", ""),
                            "content": f"契约参数校验失败: {exc}",
                        }
                    )
                continue
            remaining_calls.append(call)
        pending = remaining_calls

        dispatch_calls: list[dict[str, Any]] = []
        other_calls: list[dict[str, Any]] = []
        for call in pending:
            name = call.get("function", {}).get("name", "")
            if name == "dispatch_subagent":
                dispatch_calls.append(call)
            else:
                other_calls.append(call)
        # ── Phase 1: dispatch 硬拦检查 + 参数准备（顺序，快） ──
        sub_tools = [t for t in (tools or []) if t.get("name") != "dispatch_subagent"]
        sub_plugin_map = {k: v for k, v in plugin_map.items() if k != "dispatch_subagent"}
        arch_summary = state.get("last_summary", "")
        main_read_files: list[str] = []
        _seen_main_reads: set[str] = set()
        for s in explored:
            if isinstance(s, str) and s.startswith("read_file("):
                # 签名格式 read_file(path,lo-hi)：注入子 agent 的「已读文件」取 path 部分
                path_part = s[len("read_file(") : -1].split(",", 1)[0]
                if path_part and path_part not in _seen_main_reads:
                    _seen_main_reads.add(path_part)
                    main_read_files.append(path_part)
        batch_dir_counts: dict[str, int] = {}
        dispatch_params: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for call in dispatch_calls:
            fn = call.get("function", {})
            raw_args = fn.get("arguments", "{}")
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except json.JSONDecodeError as exc:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id", ""),
                        "content": f"arguments 解析失败: {exc}",
                    }
                )
                explored.append("dispatch_subagent(bad_args)")
                continue
            if not enable_subagent or provider is None or tools is None:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id", ""),
                        "content": "dispatch_subagent 未启用",
                    }
                )
                explored.append("dispatch_subagent(disabled)")
                continue
            try:
                sub_args = DispatchSubagentArgs.model_validate(args)
            except Exception as exc:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id", ""),
                        "content": f"参数校验失败: {exc}",
                    }
                )
                explored.append("dispatch_subagent(bad_args)")
                continue
            dispatch_dir = _norm_path(sub_args.focus_path)
            prev_dispatch = dispatched_dirs.count(dispatch_dir) + batch_dir_counts.get(
                dispatch_dir, 0
            )
            batch_dir_counts[dispatch_dir] = batch_dir_counts.get(dispatch_dir, 0) + 1
            if prev_dispatch >= 3:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id", ""),
                        "content": f"⛔ {sub_args.focus_path} 已派 {prev_dispatch} 次子 agent，拒绝再派（防循环）。去探索新的未覆盖区域。",
                    }
                )
                dispatched_dirs.append(dispatch_dir)
                tools_succeeded += 1
                continue
            # 构造子 agent 初始消息
            sub_initial = (
                f"专注审计目录 `{sub_args.focus_path}` 的安全问题。任务：{sub_args.task}。"
            )
            if contract_state:
                key_files = "\n".join(f"  - {f}" for f in contract_state.get("key_files", [])[:25])
                danger_areas = "\n".join(
                    f"  - {d}" for d in contract_state.get("danger_areas", [])[:25]
                )
                sub_initial += (
                    "\n\n【主 agent 审计契约（直接信任，不要重读架构文件推导）】\n"
                    f"- 认证模型: {contract_state.get('auth_model', '')}\n"
                    f"- 路由注册: {contract_state.get('route_registration', '')}\n"
                    f"- 危险区域:\n{danger_areas or '  (none)'}\n"
                    f"- 关键文件结论:\n{key_files or '  (none)'}"
                )
            elif arch_summary:
                sub_initial += (
                    "\n\n【主 agent 架构理解（直接信任，不要重读架构文件推导）】\n"
                    + arch_summary[:2000]
                )
            if main_read_files:
                sub_initial += (
                    "\n\n【主 agent 已读文件（你不需要重读这些来理解架构）】\n"
                    + "\n".join(f"  - {f}" for f in main_read_files[:20])
                )
            sub_initial += "\n\n在该目录内 read_file/search_code/trace_path 探索，发现漏洞 record_finding，结论 notebook 记录。"
            # task_id 恢复
            resume_msgs: list[dict[str, Any]] | None = None
            effective_task_id = sub_args.task_id or call.get("id", "")
            if sub_args.task_id and sub_args.task_id in subagent_cache:
                resume_msgs = subagent_cache[sub_args.task_id]
            dispatch_params.append(
                (
                    call,
                    {
                        "sub_args": sub_args,
                        "dispatch_dir": dispatch_dir,
                        "prev_dispatch": prev_dispatch,
                        "sub_initial": sub_initial,
                        "resume_msgs": resume_msgs,
                        "effective_task_id": effective_task_id,
                    },
                )
            )

        # ── Phase 2: 并行执行子 agent── 并发上限来自 settings（YAML）：同轮多调用并发执行，超上限排队不拒绝。墙钟软期限 armed
        # 时聚合等待加 cap：超时则取消未完成者、保留已完成者 的 claims/结论（Phase 3 照常处理），控制权交回 router 优雅终止—— 禁止单个
        # act 节点跨过软期限直至编译层硬取消。
        sub_results: list[AgentResult | None] = []
        if dispatch_params:
            semaphore = asyncio.Semaphore(subagent_max_concurrency)

            async def _run_one(params: dict[str, Any]) -> AgentResult | None:
                async with semaphore:
                    sub_budget = subagent_token_budget
                    if subagent_budget_tiers:
                        n_files = _count_source_files(working_path, params["sub_args"].focus_path)
                        for tier in subagent_budget_tiers:
                            sub_budget = tier["token_budget"]
                            if tier["max_files"] and n_files <= tier["max_files"]:
                                break
                    sub_settings = settings.model_copy(
                        update={
                            "max_steps": subagent_max_steps,
                            "token_budget": sub_budget,
                        }
                    )
                    try:
                        return await run_react_agent(
                            provider=provider,
                            tools=sub_tools,
                            settings=sub_settings,
                            system_prompt=subagent_system_prompt,
                            initial_user_message=params["sub_initial"],
                            plugins=plugins,
                            plugin_map=sub_plugin_map,
                            working_path=working_path,
                            stage_id=stage_id,
                            claim_collector=claim_collector,
                            enable_subagent=False,
                            initial_messages=params["resume_msgs"],
                        )
                    except Exception:
                        return None

            sub_tasks = [asyncio.ensure_future(_run_one(p)) for _, p in dispatch_params]
            node_cap = _node_time_cap_seconds(state)
            if node_cap is None:
                sub_results = await asyncio.gather(*sub_tasks)
            elif node_cap <= 0:
                for task in sub_tasks:
                    task.cancel()
                await asyncio.gather(*sub_tasks, return_exceptions=True)
                sub_results = [None] * len(sub_tasks)
            else:
                done_tasks, pending_tasks = await asyncio.wait(sub_tasks, timeout=node_cap)
                for task in pending_tasks:
                    task.cancel()
                if pending_tasks:
                    await asyncio.gather(*pending_tasks, return_exceptions=True)
                for task in sub_tasks:
                    if task in done_tasks and not task.cancelled():
                        try:
                            sub_results.append(task.result())
                        except Exception:
                            sub_results.append(None)
                    else:
                        sub_results.append(None)

        subagent_token_total = state.get("subagent_token_used", 0)
        subagent_cost_total = state.get("subagent_cost_used", 0)
        sub_cache_hit = state.get("cache_hit_tokens", 0)
        sub_cache_miss = state.get("cache_miss_tokens", 0)
        for (call, params), sub_result in zip(
            dispatch_params, sub_results if dispatch_params else []
        ):
            sub_args = params["sub_args"]
            dispatch_dir = params["dispatch_dir"]
            prev_dispatch = params["prev_dispatch"]
            tid = params["effective_task_id"]
            if sub_result is None:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id", ""),
                        "content": f"子 agent 执行失败（目录 {sub_args.focus_path}）",
                    }
                )
                dispatched_dirs.append(dispatch_dir)
                continue
            # 缓存子 agent messages（task_id 恢复用）
            subagent_cache[tid] = sub_result.messages
            # 双层预算聚合：子 run 的 total（含其自己的子消耗，虽禁递归仍防御性累计）
            subagent_token_total += sub_result.total_token_used
            subagent_cost_total += sub_result.total_cost_used
            sub_cache_hit += sub_result.cache_hit_tokens
            sub_cache_miss += sub_result.cache_miss_tokens
            # 合并 claims
            for claim in sub_result.claims:
                claims.append(claim)
                new_claims += 1
            # 结构化结论回收：优先 last_summary，回退最后一条 assistant 消息
            sub_conclusion = sub_result.last_summary
            if not sub_conclusion:
                for m in reversed(sub_result.messages):
                    if m.get("role") == "assistant" and (m.get("content") or "").strip():
                        sub_conclusion = (m.get("content") or "")[:1500]
                        break
            tool_output = {
                "task_id": tid,
                "findings_count": len(sub_result.claims),
                "findings": [
                    {
                        "id": c.get("id"),
                        "type": c.get("type"),
                        "file": c.get("file"),
                        "line": c.get("line"),
                    }
                    for c in sub_result.claims
                ],
                "conclusion": sub_conclusion or "(无结论)",
                "subagent_token_used": sub_result.token_used,
                "subagent_steps": sub_result.step,
                "subagent_terminated_reason": sub_result.terminated_reason,
            }
            if prev_dispatch >= 1:
                tool_output["warning"] = (
                    f"⚠ 你已对 {sub_args.focus_path} 派过 {prev_dispatch} 次（含本次 {prev_dispatch + 1}）。"
                    "不要重复派同目录。"
                )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call.get("id", ""),
                    "content": json.dumps(tool_output, ensure_ascii=False)[:3000],
                }
            )
            dispatched_dirs.append(dispatch_dir)
            tools_succeeded += 1
            # dispatch 本身按签名参与进展判定
            sig = f"dispatch_subagent({dispatch_dir})"
            if sig not in explored_before:
                novel_tools += 1

        # ── Phase 4: 顺序处理其他工具调用 ──
        # 墙钟软期限 armed 时逐调用加 cap（长工具如 codebase_memory 可达
        # 3600s，远超期限 margin）：超时按工具失败记录并继续下一条；期限
        # 耗尽则剩余调用逐条补"未执行"回执（保消息完整性）后交回 router。
        for call_index, call in enumerate(other_calls):
            node_cap = _node_time_cap_seconds(state)
            if node_cap is not None and node_cap <= 0:
                for rest in other_calls[call_index:]:
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": (rest.get("id", "") or ""),
                            "content": (
                                "墙钟软期限已到：该工具调用未执行。请基于已有结果收尾，不再派新活。"
                            ),
                        }
                    )
                break
            fn = call.get("function", {})
            name = fn.get("name", "")
            raw_args = fn.get("arguments", "{}")
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except json.JSONDecodeError as exc:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id", ""),
                        "content": f"arguments 解析失败: {exc}",
                    }
                )
                explored.append(f"{name}(bad_args)")
                continue
            plugin = plugin_map.get(name)
            if plugin is None:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id", ""),
                        "content": f"未知工具: {name}",
                    }
                )
                explored.append(f"{name}(unknown)")
                continue
            explored.append(_explored_signature(name, args))
            # 发现配额：累计 claims 达 claim_capacity 后拒绝一切 record 类 claim 工具调用——runtime
            # 不感知具体工具名，容量约束 对全部 claim 工具统一生效（build/poc 等单 claim 阶段不设置）。
            if (
                claim_capacity is not None
                and name.startswith("record_")
                and len(claims) >= claim_capacity
            ):
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id", ""),
                        "content": (
                            f"⛔ 发现配额已满（claim_capacity={claim_capacity}），"
                            "拒绝新的 claim——只保留高置信发现。请停止提交新发现，"
                            "转而核实现有发现的证据完整性，或直接结束任务。"
                        ),
                    }
                )
                continue
            # read_file 硬拦：两级——同精确区间 ≥rf_hard_limit（防循环），或同文件跨区间累计
            # ≥rf_path_limit（防分片刷区间变相通读）
            if name == "read_file":
                sig_rf = _explored_signature(name, args)
                rf_count = explored.count(sig_rf)
                if rf_count >= rf_hard_limit:
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call.get("id", ""),
                            "content": (
                                f"⛔ 此文件的该行号区间已读 {rf_count} 次，拒绝重读（防循环）。"
                                "读同文件的其他区间不受此限制（传 start_line 续读/定点读）；"
                                "回顾已读内容用 notebook search，深挖目录派 dispatch_subagent。"
                            ),
                        }
                    )
                    continue
                path_part = _norm_path(args.get("path", ""))
                path_count = sum(
                    1
                    for s in explored
                    if isinstance(s, str) and s.startswith(f"read_file({path_part},")
                )
                if path_count >= rf_path_limit:
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call.get("id", ""),
                            "content": (
                                f"⛔ 此文件你已跨区间累计读 {path_count} 次，达到路径级硬顶"
                                f"（{rf_path_limit}），拒绝再读。回顾已读内容用 notebook"
                                " search；改用 search_code 定位关键行，聚焦最有价值的区间，"
                                "或派 dispatch_subagent 深挖。"
                            ),
                        }
                    )
                    continue
            try:
                capped = node_cap is not None
                tool_started = time.monotonic()
                tool_coro = plugins.run_tool(
                    stage_id=stage_id,
                    plugin=plugin,
                    working_path=working_path,
                    args=args,
                )
                if capped:
                    try:
                        execution = await asyncio.wait_for(tool_coro, timeout=node_cap)
                    except TimeoutError:
                        # 区分我们的 cap 还是工具自身超时：cap 触发耗时必≈cap；
                        # 工具自身超时原样抛给通用失败路径（现行为不变）。
                        if time.monotonic() - tool_started < node_cap - 1.0:
                            raise
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call.get("id", ""),
                                "content": (
                                    f"工具执行超时（墙钟软期限剩余不足 {node_cap:.0f}s，"
                                    "已取消）：请基于已有结果收尾，不再重派该工具。"
                                ),
                            }
                        )
                        continue
                else:
                    execution = await tool_coro
            except Exception as exc:
                summary = _summarize_validation_error(exc)
                err_content = f"工具执行失败({type(exc).__name__})"
                if summary:
                    err_content += f"【{summary}】"
                err_content += f": {exc}"
                # claim 熔断计数：record_* 连续被拒在第 3 次
                # 注入正确结构示例（PluginDefinition.claim_example）；达终止阈值 由 plan 节点闸门终结（act→plan
                # 无条件边，终止判定统一在 plan）。
                if name.startswith("record_"):
                    claim_reject_streak += 1
                    if claim_reject_streak >= _CLAIM_REJECT_EXAMPLE_AT:
                        example = _claim_example_for(plugins, name)
                        if example:
                            err_content += (
                                f"\n\n⛔ 这已是你连续第 {claim_reject_streak} 次 claim 被拒。"
                                "对照下面的正确调用结构逐字段检查（尤其是嵌套参数"
                                "必须直接传 JSON 对象/数组，不能传字符串）：\n" + example
                            )
                messages.append(
                    {"role": "tool", "tool_call_id": call.get("id", ""), "content": err_content}
                )
                continue
            tools_succeeded += 1
            if _explored_signature(name, args) not in explored_before:
                novel_tools += 1
            output = execution.output
            claim = claim_collector(name, output)
            if claim is not None:
                claims.append(claim)
                new_claims += 1
                # claim 成功即解除熔断计数
                claim_reject_streak = 0
            tool_content = _stringify_tool_output(output)
            if name == "read_file":
                # 硬拦才是区间级（同区间重复才算打转）+ 路径级硬顶。
                path_part = _norm_path(args.get("path", ""))
                prev_count = (
                    sum(
                        1
                        for s in explored
                        if isinstance(s, str) and s.startswith(f"read_file({path_part},")
                    )
                    - 1
                )
                if prev_count >= 1:
                    tool_content += (
                        f"\n\n⚠ 此文件你已累计读 {prev_count + 1} 次（跨区间，路径级硬顶"
                        f" {rf_path_limit} 次）。同区间重读会被硬拦——回顾用 notebook"
                        " search，要深挖此目录派 dispatch_subagent。"
                    )
            messages.append(
                {"role": "tool", "tool_call_id": call.get("id", ""), "content": tool_content}
            )
        # no_progress：新 claim 或新签名工具成功才算进展—— 重复读/重复派同目录/重复同命令是打转，不再计入进展。
        has_progress = new_claims > 0 or novel_tools > 0
        no_progress = 0 if has_progress else state.get("no_progress", 0) + 1
        used_notebook = any(
            call.get("function", {}).get("name", "") == "notebook" for call in pending
        )
        steps_since_nb = 0 if used_notebook else state.get("steps_since_notebook", 0) + 1
        cov_done = state.get("coverage_done", 0)
        if coverage_prefix:
            for call in pending:
                fn = call.get("function", {})
                if fn.get("name", "") == "notebook":
                    try:
                        a = json.loads(fn.get("arguments", "{}"))
                    except Exception:
                        a = {}
                    if a.get("action") == "add" and coverage_prefix in (a.get("content") or ""):
                        cov_done += 1
        # 尾部追加 system 消息，不改写历史（前缀缓存保真）。
        single_dispatch_streak = state.get("single_dispatch_streak", 0)
        if enable_subagent:
            if len(dispatch_params) == 1:
                single_dispatch_streak += 1
            elif len(dispatch_params) > 1:
                single_dispatch_streak = 0
            if single_dispatch_streak >= _SINGLE_DISPATCH_NUDGE_AT and dispatch_params:
                messages = messages + [
                    {
                        "role": "user",
                        "content": (
                            f"[系统提醒] ⚠ 你已连续 {single_dispatch_streak} 轮单发 dispatch_subagent"
                            f"（子 agent 并发上限 {subagent_max_concurrency} 路，你在串行浪费时长）。"
                            "把待审计的目录整理成一批，在**一条消息中同时发出多个**"
                            " dispatch_subagent 调用并行探索——这是并发执行的唯一方式。"
                        ),
                    }
                ]
        # 连续 N 轮「用了 search_code 且从未伴随图工具」时注入一次纠偏并重置 计数（不重复轰炸）；本轮用了图工具或没搜代码即视为健康，重置。
        grep_chain_streak = state.get("grep_chain_streak", 0)
        if "trace_path" in plugin_map or "codebase_memory" in plugin_map:
            call_names = {c.get("function", {}).get("name", "") for c in pending} | {
                c.get("function", {}).get("name", "") for c in dispatch_calls
            }
            used_search = "search_code" in call_names
            used_graph = bool(call_names & {"trace_path", "codebase_memory"})
            if used_search and not used_graph:
                grep_chain_streak += 1
            else:
                grep_chain_streak = 0
            if grep_chain_streak >= _GREP_CHAIN_NUDGE_AT:
                messages = messages + [
                    {
                        "role": "user",
                        "content": (
                            f"[系统提醒] ⚠ 你已连续 {grep_chain_streak} 轮只用 search_code/"
                            "grep 定位代码、从未用图工具。追调用链/谁调用了谁/source→sink "
                            "请改用 trace_path（一次返回整条链路）——逐跳 grep 拼链路"
                            "多花 5~10 倍 token 且容易漏间接调用。定位到 file:line 后"
                            "再用 read_file 定范围精读。"
                        ),
                    }
                ]
                grep_chain_streak = 0
        return {
            "messages": messages,
            "claims": claims,
            "explored": explored,
            "dispatched_dirs": dispatched_dirs,
            "subagent_cache": subagent_cache,
            "pending_tool_calls": [],
            "no_progress": no_progress,
            "steps_since_notebook": steps_since_nb,
            "coverage_done": cov_done,
            "subagent_token_used": subagent_token_total,
            "subagent_cost_used": subagent_cost_total,
            "cache_hit_tokens": sub_cache_hit,
            "cache_miss_tokens": sub_cache_miss,
            "contract": contract_state,
            "claim_reject_streak": claim_reject_streak,
            "single_dispatch_streak": single_dispatch_streak,
            "grep_chain_streak": grep_chain_streak,
            "contract_attempts": contract_attempts,
        }

    return act


def _claim_example_for(plugins: Any, name: str) -> str:
    """取 claim 工具的正确调用结构示例（PluginDefinition.claim_example）。"""

    try:
        definition = plugins.registry.resolve(name)
    except Exception:
        return ""
    return getattr(definition, "claim_example", None) or ""


# 源码后缀集合：danger_areas 覆盖校验与子 agent 预算分级的文件计数口径。
_SOURCE_SUFFIXES = {
    ".go",
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".java",
    ".php",
    ".rb",
    ".kt",
    ".rs",
    ".cs",
    ".cc",
    ".cpp",
    ".c",
    ".h",
    ".pyx",
}

# danger_areas 覆盖校验忽略的一级目录（非源码承载）。
_CONTRACT_IGNORED_DIRS = {
    ".git",
    ".github",
    "docs",
    "doc",
    "test",
    "tests",
    "testutils",
    "examples",
    "example",
    "benchmarks",
    "scripts",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "bin",
    ".venv",
    "media",
    "assets",
}


def _summarize_validation_error(exc: Exception) -> str:
    """把 pydantic ValidationError 压缩成模型可执行的置顶摘要。

    摘要只分两类——缺字段 / 类型或值错误，字段名全量列出。
    """

    errors = getattr(exc, "errors", None)
    if not callable(errors):
        return ""
    missing: list[str] = []
    bad: list[str] = []
    for item in errors():
        loc = ".".join(str(part) for part in item.get("loc", ()))
        if not loc:
            continue
        if item.get("type") == "missing":
            missing.append(loc)
        else:
            bad.append(f"{loc}({item.get('type', '')})")
    parts: list[str] = []
    if missing:
        parts.append("缺少必填字段: " + ", ".join(missing))
    if bad:
        parts.append("类型或值错误: " + ", ".join(bad))
    return "；".join(parts)


def _top_source_dirs(working_path: Path) -> list[str]:
    """工作副本一级源码目录清单。"""

    result: list[str] = []
    try:
        for child in sorted(working_path.iterdir()):
            if not child.is_dir() or child.name.startswith("."):
                continue
            if child.name.lower() in _CONTRACT_IGNORED_DIRS:
                continue
            has_source = any(
                f.suffix.lower() in _SOURCE_SUFFIXES for f in child.rglob("*") if f.is_file()
            )
            if has_source:
                result.append(child.name)
    except OSError:
        return []
    return result


def _dir_covered_by(area: str, dispatched: list[str]) -> bool:
    """目录是否被已派发清单覆盖（本体/祖先/后代任一命中即算，复用 gap 判定语义）。"""

    return any(
        d == area or d.startswith(area + "/") or area.startswith(d + "/") for d in dispatched
    )


def coverage_gaps(required_dirs: list[str] | None, state: dict[str, Any]) -> list[str]:
    """强制覆盖目录中既未派发、也未在契约 danger_areas 提及（含排除条目）的缺口。"""

    if not required_dirs:
        return []
    dispatched = [str(d) for d in state.get("dispatched_dirs") or []]
    contract = state.get("contract") or {}
    mentioned = " ".join(str(a) for a in contract.get("danger_areas") or []).lower()
    gaps: list[str] = []
    for area in required_dirs:
        a = str(area).strip().strip("/").lower()
        if not a:
            continue
        if _dir_covered_by(a, dispatched) or a in mentioned:
            continue
        gaps.append(str(area).strip().strip("/"))
    return gaps


def _validate_contract_coverage(
    contract: RecordContractArgs,
    working_path: Path,
    extra_required_dirs: list[str] | None = None,
) -> str:
    """danger_areas 完备性校验：一级源码目录全部被 提及或排除；启用目录风险地图时，强制二级目录（handler 探测的 top-N sink
        密集目录）同样必须提及——派发意图或排除理由二选一。

        返回空串=通过；非空=拒绝原因（含未覆盖目录清单）。只约束首次提交
    （contract_attempts==0），重提交放行——宽容防死循环（record_contract 不走 claim 熔断）。
    """

    problems: list[str] = []
    top_dirs = _top_source_dirs(working_path)
    if top_dirs:
        mentioned = " ".join(contract.danger_areas).lower()
        uncovered = [d for d in top_dirs if d.lower() not in mentioned]
        # 已覆盖过半即放行（不强求全量——微型辅助目录可合并进相邻表述）。
        if uncovered and len(uncovered) >= max(1, len(top_dirs) - len(top_dirs) // 2):
            listing = "\n".join(f"  - {d}/" for d in uncovered)
            problems.append(
                f"契约被拒（danger_areas 完备性 后续优化）：以下一级源码目录"
                f"未在 danger_areas 中提及：\n{listing}\n"
                "请把它们补进 danger_areas——确有风险的写审计理由，确认无风险的"
                "以「目录: 排除理由」形式显式排除（如 'build/: 仅构建脚本，无运行时入口'）。"
            )
    if extra_required_dirs:
        state_stub = {"dispatched_dirs": [], "contract": contract.model_dump()}
        gaps = coverage_gaps(extra_required_dirs, state_stub)
        if gaps:
            listing = "\n".join(f"  - {g}/" for g in gaps)
            problems.append(
                f"契约被拒（二级强制目录）：初始消息【二级目录风险地图】"
                f"中标 ★ 的目录未在 danger_areas 中提及：\n{listing}\n"
                "确有风险的写审计理由并随后 dispatch_subagent 派发；确认无风险的"
                "以「目录: 排除理由」显式排除（如 'packages/xxx: 仅类型定义'）。"
            )
    return "\n".join(problems)


def _count_source_files(working_path: Path, focus_path: str) -> int:
    """统计 focus_path 内源码文件数。"""

    try:
        base = (working_path / focus_path).resolve()
        base.relative_to(working_path.resolve())
    except (OSError, ValueError):
        return 0
    count = 0
    try:
        for f in base.rglob("*"):
            if f.is_file() and f.suffix.lower() in _SOURCE_SUFFIXES:
                count += 1
                if count >= 10_000:
                    break
    except OSError:
        return count
    return count


def _deadline_hit(state: AgentState) -> bool:
    """墙钟软期限是否已到（未配置恒 False）。"""

    deadline = state.get("_deadline_at")
    return isinstance(deadline, (int, float)) and time.monotonic() >= deadline


# ── 墙钟软期限的节点级执行上限 ── router 只在节点间评估 deadline；单个 plan/act 节点内的长等待（dispatch_subagent
# 聚合、长工具调用、LLM 429 重试风暴）会跨过软期限 直至编译层硬取消。本上限保证：软期限 armed 时任一节点必在期限前把控制权交回 router， 由 router
# 按 time_budget 优雅终止、handler 照常提交已有 claims。模块常数——保险丝而非行为变量。
_NODE_DEADLINE_MARGIN_SECONDS = 120.0


def _node_time_cap_seconds(state: AgentState) -> float | None:
    """本节点剩余可等待秒数（None=未启用软期限，保持现行行为）。

    返回 remaining - margin；耗尽返回 0.0（调用方不再派新活、直接回 router）。margin 为 router 评估 +
    checkpoint 落盘 + handler 收尾预留。
    """

    deadline = state.get("_deadline_at")
    if not isinstance(deadline, (int, float)):
        return None
    return max(0.0, deadline - time.monotonic() - _NODE_DEADLINE_MARGIN_SECONDS)


def _deadline_graceful_finish(
    state: AgentState, messages: list[dict[str, Any]], warnings: dict[str, int]
) -> dict[str, Any]:
    """软期限耗尽时 plan 节点的优雅收尾（不再发新 LLM 请求）。

    router 下一轮判定 time_budget；terminated_reason 此处显式置位保底。
    """

    return {
        "messages": messages,
        "pending_tool_calls": [],
        "finished": True,
        "step": state.get("step", 0) + 1,
        "token_used": state.get("token_used", 0),
        "terminated_reason": "time_budget",
        "warning_counts": warnings,
    }


def _make_router(
    settings: AgentSettings,
    submit_gate: bool = False,
    coverage_gate_dirs: list[str] | None = None,
):
    # 资源纪律类终止（token_budget / no_progress /
    # claim_rejected）不进门——续跑只会对抗预算/纪律闸门。覆盖门只挂自主收工（finished），不挂 max_steps/time_budget——
    # 资源终止后强制续跑会对抗资源纪律（与结束门的宽容边界不同： 结束门是防丢产物的保险丝）。
    def _gate_or_end(state: AgentState, finished: bool) -> str:
        if (
            coverage_gate_dirs
            and finished
            and (state.get("_coverage_gate_used") or 0) < _COVERAGE_GATE_MAX_USES
        ):
            gaps = coverage_gaps(coverage_gate_dirs, state)
            if gaps:
                return "coverage_gate"
        if submit_gate and not state.get("_submit_gate_used") and not state.get("claims"):
            return "submit_gate"
        return END

    def router(state: AgentState) -> str:
        ceiling = state.get("_step_ceiling")
        effective_max = ceiling if isinstance(ceiling, int) else settings.max_steps
        if state.get("finished"):
            return _gate_or_end(state, finished=True)
        if state.get("step", 0) >= effective_max:
            return _gate_or_end(state, finished=False)
        # 墙钟软期限：到点即优雅终止（产出保留），绝不拖到编译层硬取消。
        if _deadline_hit(state):
            return _gate_or_end(state, finished=False)
        cost_total = state.get("cost_used", 0) + state.get("subagent_cost_used", 0)
        if cost_total >= settings.token_budget:
            return END
        if (
            settings.no_progress_threshold is not None
            and state.get("no_progress", 0) >= settings.no_progress_threshold
        ):
            return END
        if not state.get("pending_tool_calls"):
            return END
        return "act"

    return router


def _terminated_reason(state: AgentState, settings: AgentSettings) -> str:
    # plan 节点显式置位的终止原因优先（token_budget 闸门 / context_overflow 兜底耗尽）
    explicit = state.get("terminated_reason")
    if explicit:
        return explicit
    if state.get("finished"):
        return "agent_finished"
    if state.get("step", 0) >= settings.max_steps:
        return "max_steps"
    # 墙钟软期限判定先于 token 预算（时间到即收尾，与终止原因正交）。
    if _deadline_hit(state):
        return "time_budget"
    cost_total = state.get("cost_used", 0) + state.get("subagent_cost_used", 0)
    if cost_total >= settings.token_budget:
        return "token_budget"
    if (
        settings.no_progress_threshold is not None
        and state.get("no_progress", 0) >= settings.no_progress_threshold
    ):
        return "no_progress"
    return "unknown"


_SUBMIT_GATE_EXTRA_STEPS = 4
_SUBMIT_GATE_GRACE_SECONDS = 300


def _make_submit_gate_node(gate_text: str, settings: AgentSettings):
    """构造结束门节点：注入强制提交消息并放行一小段续跑预算。

    仅处理三类可挽回终止（router 侧已判定）：清 finished/terminated_reason、 步数上限覆写 +4 步、墙钟到期则续命 300
    秒——保证续跑轮不被同一终止 条件立即再杀。token_budget / no_progress / claim_rejected 不设门。
    """

    async def submit_gate(state: AgentState) -> dict[str, Any]:
        deadline = state.get("_deadline_at")
        new_deadline = deadline
        # 续命条件与节点 cap 对齐：剩余不足 margin 即视同到期（plan 会提前
        # margin 收尾，此时 deadline 尚未真正过去；不续命则门后续跑被同一
        # cap 立即再杀，门被空烧）。
        if isinstance(deadline, (int, float)) and (
            time.monotonic() >= deadline - _NODE_DEADLINE_MARGIN_SECONDS
        ):
            new_deadline = time.monotonic() + _SUBMIT_GATE_GRACE_SECONDS
        return {
            "messages": [
                *state.get("messages", []),
                {
                    "role": "user",
                    # 运行时注入一律 user+[系统提醒] 前缀（本地引擎模板限制）
                    "content": f"[系统强制·结束门] {gate_text}",
                },
            ],
            "finished": False,
            "terminated_reason": "",
            "_submit_gate_used": True,
            "_step_ceiling": settings.max_steps + _SUBMIT_GATE_EXTRA_STEPS,
            "_deadline_at": new_deadline,
        }

    return submit_gate


_COVERAGE_GATE_EXTRA_STEPS = 6
_COVERAGE_GATE_GRACE_SECONDS = 600
_COVERAGE_GATE_MAX_USES = 2


def _make_coverage_gate_node(coverage_gate_dirs: list[str], settings: AgentSettings):
    """构造收工覆盖门节点：强制目录有缺口时拒绝自主收工。

    注入强制补扫消息并放行一小段续跑预算（步数上限单调递增 +6、墙钟到期 续命 600 秒）；每 run 至多触发 _COVERAGE_GATE_MAX_USES
    次——次数耗尽后 放行并保留缺口（诚实降级，不阻塞 Stage 完成）。与结束门互不抢占配额： 覆盖门优先触发，覆盖补齐后零 claim 仍可进结束门。
    """

    async def coverage_gate(state: AgentState) -> dict[str, Any]:
        gaps = coverage_gaps(coverage_gate_dirs, state)
        listing = "、".join(gaps[:10]) + ("…" if len(gaps) > 10 else "")
        deadline = state.get("_deadline_at")
        new_deadline = deadline
        # 续命条件与节点 cap 对齐（同结束门：剩余不足 margin 即视同到期）。
        if isinstance(deadline, (int, float)) and (
            time.monotonic() >= deadline - _NODE_DEADLINE_MARGIN_SECONDS
        ):
            new_deadline = time.monotonic() + _COVERAGE_GATE_GRACE_SECONDS
        prev_ceiling = state.get("_step_ceiling")
        base = prev_ceiling if isinstance(prev_ceiling, int) else settings.max_steps
        return {
            "messages": [
                *state.get("messages", []),
                {
                    "role": "user",
                    "content": (
                        f"[系统强制·覆盖门] 初始消息【二级目录风险地图】标 ★ 的以下目录"
                        f"既未被 dispatch_subagent 派发，也未在契约 danger_areas 中提及或"
                        f"显式排除：{listing}。请立即逐目录处理——确有风险的派 "
                        f"dispatch_subagent 并行审计；确认无风险的以「目录: 排除理由」"
                        f"补进契约后重新 record_contract。不得声明完成。"
                    ),
                },
            ],
            "finished": False,
            "terminated_reason": "",
            "_coverage_gate_used": (state.get("_coverage_gate_used") or 0) + 1,
            "_step_ceiling": base + _COVERAGE_GATE_EXTRA_STEPS,
            "_deadline_at": new_deadline,
        }

    return coverage_gate


async def run_react_agent(
    *,
    provider: Any,
    tools: list[dict[str, object]],
    settings: AgentSettings,
    system_prompt: str,
    initial_user_message: str,
    plugins: Any,
    plugin_map: dict[str, Any],
    working_path: Path,
    stage_id: str,
    claim_collector: ClaimCollector,
    coverage_prefix: str = "",
    coverage_target: int = 0,
    enable_subagent: bool = False,
    subagent_token_budget: int = 600_000,
    subagent_max_steps: int = 60,
    subagent_system_prompt: str = _SUBAGENT_SYSTEM_PROMPT,
    subagent_max_concurrency: int = 1,
    subagent_budget_tiers: list[dict[str, int]] | None = None,
    initial_messages: list[dict[str, Any]] | None = None,
    enable_contract: bool = False,
    claim_capacity: int | None = None,
    step_reminder: tuple[int, str | Callable[[dict[str, Any]], str | None]] | None = None,
    submit_gate_text: str | None = None,
    # 同一清单也进契约完备性校验。
    coverage_gate_dirs: list[str] | None = None,
    checkpoint_writer: Callable[[dict[str, Any]], None] | None = None,
    resume_state: dict[str, Any] | None = None,
    resume_notice: str | None = None,
) -> AgentResult:
    """编译并执行 ReAct Subgraph（plan→act→loop→finish）；返回 claims 与终止统计。

    system_prompt 与 initial_user_message 由调用方提供；claim_collector 由调用方注册，
    用于把特定工具（record_*）的输出累积为 claim 产物。其余循环逻辑（摘要、终止、
    空响应重试、工具失败反馈）全部通用。initial_messages：如提供，用它替代 [system, user] 构造的 初始消息列表，使子 agent
    能从上次的消息历史继续。enable_contract：暴露 record_contract 工具，主 agent 提交的架构契约 注入后续子 agent
    初始消息。checkpoint_writer / resume_state / resume_notice： 提供 checkpoint_writer
    时，plan/act 每步把完整状态快照交给它原子落盘；提供 resume_state 时用它替代全新初始状态（从崩溃处继续），resume_notice 作为
    user 消息追加在恢复历史尾部（build/poc 的"现场已重建"自愈提示）。
    """

    effective_tools = list(tools)
    if enable_contract:
        effective_tools.append(_RECORD_CONTRACT_SCHEMA)
    if enable_subagent:
        effective_tools.append(_DISPATCH_SUBAGENT_SCHEMA)
    # 墙钟软期限：运行开始时取单调钟绝对期限，注入初始 state 供 router/
    # 终止原因判定（None=不启用）。
    deadline_at = (
        time.monotonic() + settings.wall_clock_seconds
        if settings.wall_clock_seconds is not None
        else None
    )
    graph = StateGraph(AgentState)
    plan_node = _make_plan_node(
        provider,
        effective_tools,
        settings,
        coverage_target,
        step_reminder=step_reminder,
    )
    act_node = _make_act_node(
        plugins,
        plugin_map,
        working_path,
        stage_id,
        settings,
        claim_collector,
        coverage_prefix,
        enable_subagent=enable_subagent,
        subagent_token_budget=subagent_token_budget,
        subagent_max_steps=subagent_max_steps,
        subagent_system_prompt=subagent_system_prompt,
        subagent_max_concurrency=subagent_max_concurrency,
        provider=provider,
        tools=effective_tools,
        claim_capacity=claim_capacity,
        subagent_budget_tiers=subagent_budget_tiers,
        contract_required_dirs=coverage_gate_dirs,
    )
    if checkpoint_writer is not None:
        # 快照点设在 plan 后与 act 后——plan 崩溃（LLM 超时）恢复到上一 act 快照重试该次调用；act 崩溃恢复到上一 plan 快照免重调
        # LLM。
        async def plan_with_checkpoint(state: AgentState) -> dict[str, Any]:
            updates = await plan_node(state)
            checkpoint_writer({**state, **updates})
            return updates

        async def act_with_checkpoint(state: AgentState) -> dict[str, Any]:
            updates = await act_node(state)
            checkpoint_writer({**state, **updates})
            return updates

        graph.add_node("plan", plan_with_checkpoint)
        graph.add_node("act", act_with_checkpoint)
    else:
        graph.add_node("plan", plan_node)
        graph.add_node("act", act_node)
    graph.add_edge(START, "plan")
    route_map: dict[str, str] = {"act": "act", END: END}
    if coverage_gate_dirs:
        cov_node = _make_coverage_gate_node(coverage_gate_dirs, settings)
        if checkpoint_writer is not None:

            async def cov_gate_with_checkpoint(state: AgentState) -> dict[str, Any]:
                updates = await cov_node(state)
                checkpoint_writer({**state, **updates})
                return updates

            graph.add_node("coverage_gate", cov_gate_with_checkpoint)
        else:
            graph.add_node("coverage_gate", cov_node)
        graph.add_edge("coverage_gate", "plan")
        route_map["coverage_gate"] = "coverage_gate"
    if submit_gate_text is not None:
        gate_node = _make_submit_gate_node(submit_gate_text, settings)
        if checkpoint_writer is not None:

            async def gate_with_checkpoint(state: AgentState) -> dict[str, Any]:
                updates = await gate_node(state)
                checkpoint_writer({**state, **updates})
                return updates

            graph.add_node("submit_gate", gate_with_checkpoint)
        else:
            graph.add_node("submit_gate", gate_node)
        graph.add_edge("submit_gate", "plan")
        route_map["submit_gate"] = "submit_gate"
    graph.add_conditional_edges(
        "plan",
        _make_router(
            settings,
            submit_gate=submit_gate_text is not None,
            coverage_gate_dirs=coverage_gate_dirs,
        ),
        route_map,
    )
    graph.add_edge("act", "plan")
    compiled = graph.compile()

    if resume_state is not None:
        # resume_notice 以 user 消息追加在历史尾部（llamacpp 兼容：不引入中间 system）。
        init_state: dict[str, Any] = dict(resume_state)
        if resume_notice:
            init_state["messages"] = [
                *init_state.get("messages", []),
                {"role": "user", "content": resume_notice},
            ]
        init_state.setdefault("finished", False)
        init_state.setdefault("_coverage_gate_used", 0)
        # Resume 重启本 attempt：墙钟期限按当前时间重排（旧快照无此键或
        # 已过期的时间戳一律不沿用）。
        init_state["_deadline_at"] = deadline_at
        agent_state = await compiled.ainvoke(init_state)
    else:
        init_msgs = (
            initial_messages
            if initial_messages is not None
            else [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": initial_user_message},
            ]
        )
        agent_state = await compiled.ainvoke(
            {
                "messages": init_msgs,
                "claims": [],
                "explored": [],
                "dispatched_dirs": [],
                "step": 0,
                "token_used": 0,
                "no_progress": 0,
                "finished": False,
                "pending_tool_calls": [],
                "steps_since_notebook": 0,
                "coverage_done": 0,
                "last_summary": "",
                "subagent_cache": {},
                "subagent_token_used": 0,
                "cache_hit_tokens": 0,
                "cache_miss_tokens": 0,
                "warning_counts": {},
                "contract": None,
                "terminated_reason": "",
                "cost_used": 0,
                "subagent_cost_used": 0,
                "claim_reject_streak": 0,
                "single_dispatch_streak": 0,
                "grep_chain_streak": 0,
                "contract_attempts": 0,
                "_deadline_at": deadline_at,
                "_submit_gate_used": False,
                "_step_ceiling": None,
                "_coverage_gate_used": 0,
            }
        )
    return AgentResult(
        messages=agent_state.get("messages", []),
        claims=agent_state.get("claims", []),
        step=agent_state.get("step", 0),
        token_used=agent_state.get("token_used", 0),
        terminated_reason=_terminated_reason(agent_state, settings),
        last_summary=agent_state.get("last_summary", ""),
        subagent_token_used=agent_state.get("subagent_token_used", 0),
        cache_hit_tokens=agent_state.get("cache_hit_tokens", 0),
        cache_miss_tokens=agent_state.get("cache_miss_tokens", 0),
        cost_used=agent_state.get("cost_used", 0),
        subagent_cost_used=agent_state.get("subagent_cost_used", 0),
        contract=agent_state.get("contract"),
        submit_gate_used=bool(agent_state.get("_submit_gate_used")),
        coverage_gate_used=int(agent_state.get("_coverage_gate_used") or 0),
    )
