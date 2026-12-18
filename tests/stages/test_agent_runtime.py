"""用 FakeProvider 驱动 run_react_agent，验证： - 双层预算：子 agent 消耗计入总预算并触发终止 -
进展纠偏：重复签名工具不算进展，no_progress 正确累计 - 警告频控：同类动态警告注入达上限后不再注入 -
惰性压缩：低于阈值零压缩（前缀字节稳定）；溢出错误降档重试 - 契约：record_contract 拦截 + 子 agent 初始消息注入
"""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from vulnscan.llm.base import ContextOverflowError
from vulnscan.stages.agent_runtime import (
    _NODE_DEADLINE_MARGIN_SECONDS,
    _node_time_cap_seconds,
    AgentSettings,
    RecordContractArgs,
    _DISPATCH_SUBAGENT_SCHEMA,
    _RECORD_CONTRACT_SCHEMA,
    _explored_signature,
    _maybe_summarize,
    run_react_agent,
)


def _settings(**overrides: Any) -> AgentSettings:
    base: dict[str, Any] = {
        "model_id": "m",
        "max_steps": 30,
        "token_budget": 1_000_000,
        "no_progress_threshold": 3,
        "message_window": 4,
        "summary_trigger": 50_000,
        "max_tokens_per_step": 1024,
        "max_repeat_warnings": 2,
    }
    base.update(overrides)
    return AgentSettings.model_validate(base)


class FakeProvider:
    """按脚本回放响应；可注入 ContextOverflowError 与 usage 字段。"""

    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.requests: list[dict[str, Any]] = []

    def complete_with_tools(self, messages, tools, max_tokens=None):
        self.requests.append({"messages": json.loads(json.dumps(messages)), "tools": tools})
        if not self.responses:
            raise AssertionError("FakeProvider 响应耗尽")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def complete(self, messages):
        return {
            "content": "## 审计目标\n- t\n## 待验证线索\n- (none)\n"
            "## 已排除假设\n- (none)\n## 关键文件\n- (none)\n## 下一步\n1. (none)"
        }


def _tool_call(call_id: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": call_id,
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


def _resp(call_id: str, name: str, arguments: dict[str, Any], usage: dict | None = None):
    return {
        "message": {"role": "assistant", "content": "", "reasoning_content": None},
        "tool_calls": [_tool_call(call_id, name, arguments)],
        "usage": usage or {"total_tokens": 100},
    }


def _finish(usage: dict | None = None):
    return {
        "message": {"role": "assistant", "content": "done", "reasoning_content": None},
        "tool_calls": None,
        "usage": usage or {"total_tokens": 100},
    }


class _Recorder:
    def start_stage(self, *_a):
        return "t"

    def complete_stage(self, *_a, **_k):
        return None

    def fail_stage(self, *_a):
        return None


def _plugins(plugin_map: dict[str, Any] | None = None) -> tuple[Any, dict[str, Any]]:
    """最小 PluginExecutor 替身：工具调用返回固定输出。"""

    outputs = {
        "read_file": {"content": "x" * 50, "truncated": False},
        "notebook": {"recorded": True},
        "search_code": {"results": []},
    }

    async def run_tool(*, stage_id, plugin, working_path, args):
        return SimpleNamespace(output=outputs.get(plugin.id, {"ok": True}))

    registry = SimpleNamespace(
        resolve=lambda pid: SimpleNamespace(
            kind="agent_tool",
            args_model=None,
            tool_description=None,
        )
    )
    default_map = {name: SimpleNamespace(id=name) for name in outputs}
    return SimpleNamespace(run_tool=run_tool, registry=registry), {
        **default_map,
        **(plugin_map or {}),
    }


def _run(
    provider,
    settings,
    *,
    enable_subagent=False,
    enable_contract=False,
    system_prompt="sys",
    initial="go",
    working_path=None,
):
    plugins, plugin_map = _plugins()
    return run_react_agent(
        provider=provider,
        tools=[{"name": "read_file", "parameters": {}}, {"name": "notebook", "parameters": {}}],
        settings=settings,
        system_prompt=system_prompt,
        initial_user_message=initial,
        plugins=plugins,
        plugin_map=plugin_map,
        working_path=working_path if working_path is not None else Path("."),
        stage_id="t",
        claim_collector=lambda name, output: None,
        enable_subagent=enable_subagent,
        enable_contract=enable_contract,
    )


# ── 双层预算：子 agent 消耗计入总预算 ────────────────────────────────────────


def test_dual_layer_budget_terminates_on_subagent_usage() -> None:
    # 主 agent dispatch 一个子 agent；子 agent 烧 900K，主 agent 自己 100K。
    # 子 run 由 FakeProvider 脚本驱动（读文件后结束）。
    sub_finish = {
        "message": {"role": "assistant", "content": "sub done", "reasoning_content": None},
        "tool_calls": None,
        "usage": {"total_tokens": 900_000},
    }
    dispatch = _resp(
        "c1",
        "dispatch_subagent",
        {"task": "审计 auth", "focus_path": "src"},
    )
    provider = FakeProvider([dispatch, sub_finish])  # 子 run 结束即超预算，主 run 无需 finish
    settings = _settings(token_budget=500_000)  # 总预算 500K < 900K 子消耗

    result = asyncio.run(_run(provider, settings, enable_subagent=True))

    # 阶段一 run：dispatch 后 act 聚合子消耗 → router 终止（token_budget）
    assert result.terminated_reason == "token_budget"
    assert result.subagent_token_used >= 900_000
    assert result.total_token_used == result.token_used + result.subagent_token_used


def test_cache_hit_miss_aggregated_into_result() -> None:
    usage = {
        "total_tokens": 100,
        "prompt_cache_hit_tokens": 70,
        "prompt_cache_miss_tokens": 30,
    }
    provider = FakeProvider([_resp("c1", "read_file", {"path": "a.py"}, usage), _finish(usage)])
    result = asyncio.run(_run(provider, _settings()))

    assert result.cache_hit_tokens == 140  # 两次调用累计
    assert result.cache_miss_tokens == 60


# ── 成本加权预算：hit×0.1 + miss + completion，预算判定唯一口径 ──


def test_cost_weighted_budget_allows_high_cache_hit_run() -> None:
    # 每步 hit=400K/miss=10K/completion=5K：全量 415K×3=1.245M > 1M（旧口径会
    # 终止），cost 口径 (40K+10K+5K)×3=165K < 1M → 正常跑完，agent_finished。
    usage = {
        "total_tokens": 415_000,
        "completion_tokens": 5_000,
        "prompt_cache_hit_tokens": 400_000,
        "prompt_cache_miss_tokens": 10_000,
    }
    responses = [
        _resp("c1", "read_file", {"path": "a.py"}, usage),
        _resp("c2", "read_file", {"path": "b.py"}, usage),
        _resp("c3", "read_file", {"path": "c.py"}, usage),
        _finish(usage),
    ]
    provider = FakeProvider(responses)

    result = asyncio.run(_run(provider, _settings(max_steps=5)))

    assert result.terminated_reason == "agent_finished"
    assert result.token_used == 415_000 * 4  # 全量口径仅可见性
    assert result.cost_used == 55_000 * 4  # (400K×0.1 + 10K + 5K) × 4


def test_cost_weighted_budget_terminates_on_real_cost() -> None:
    # 全命中缓存也救不了真实成本：miss=450K/步 → cost 514K×2 = 1.028M > 1M 终止。
    usage = {
        "total_tokens": 1_000_000,
        "completion_tokens": 10_000,
        "prompt_cache_hit_tokens": 540_000,
        "prompt_cache_miss_tokens": 450_000,
    }
    responses = [
        _resp("c1", "read_file", {"path": "a.py"}, usage),
        _resp("c2", "read_file", {"path": "b.py"}, usage),
    ]
    provider = FakeProvider(responses)

    result = asyncio.run(_run(provider, _settings(max_steps=10)))

    assert result.terminated_reason == "token_budget"


def test_cost_weight_missing_cache_usage_falls_back_to_total() -> None:
    # 无缓存方言（双方言都不匹配）→ cost 退回 total 全价，闸门不因计量缺失放行
    provider = FakeProvider(
        [
            _resp("c1", "read_file", {"path": "a.py"}, {"total_tokens": 5_000}),
            _finish({"total_tokens": 5_000}),
        ]
    )
    result = asyncio.run(_run(provider, _settings()))

    assert result.cost_used == 10_000
    assert result.token_used == 10_000


# ── claim 熔断：连续被拒注入结构示例，仍失败终止 ─────────


class _FailingRecordPlugin:
    """run_tool 对 record_finding 恒抛异常（模拟 str-vs-dict 校验死循环）。"""

    calls: int = 0

    async def run_tool(self, *, stage_id, plugin, working_path, args):
        if plugin.id == "record_finding":
            type(self).calls += 1
            raise ValueError("record_finding 被拒：测试注入的校验错误")
        return SimpleNamespace(output={"ok": True})


def _failing_plugins(claim_example: str | None = None):
    registry = SimpleNamespace(
        resolve=lambda pid: SimpleNamespace(
            kind="agent_tool",
            args_model=None,
            tool_description=None,
            claim_example=claim_example,
        )
    )
    plugin_map = {
        "record_finding": SimpleNamespace(id="record_finding"),
        "read_file": SimpleNamespace(id="read_file"),
    }
    return SimpleNamespace(run_tool=_FailingRecordPlugin().run_tool, registry=registry), plugin_map


def test_claim_reject_injects_example_then_terminates() -> None:
    # 3 次被拒：第 3 次错误消息附 claim_example；第 4 次被拒 → 终止 claim_rejected
    def claim_call(cid: str) -> dict[str, Any]:
        return _resp(cid, "record_finding", {"id": "af-1"})

    responses = [claim_call(c) for c in ["c1", "c2", "c3", "c4"]]
    provider = FakeProvider(responses)
    plugins, plugin_map = _failing_plugins(claim_example="EXAMPLE_MARK 正确结构")
    settings = _settings(max_steps=10, no_progress_threshold=None)

    result = asyncio.run(
        run_react_agent(
            provider=provider,
            tools=[{"name": "record_finding", "parameters": {}}],
            settings=settings,
            system_prompt="sys",
            initial_user_message="go",
            plugins=plugins,
            plugin_map=plugin_map,
            working_path=Path("."),
            stage_id="t",
            claim_collector=lambda name, output: None,
        )
    )

    assert result.terminated_reason == "claim_rejected"
    # 第 3 次失败后的消息（出现在第 4 个请求的上下文里）含结构示例
    fourth_request_tools = [
        m
        for m in provider.requests[3]["messages"]
        if m.get("role") == "tool" and "EXAMPLE_MARK" in (m.get("content") or "")
    ]
    assert fourth_request_tools, "第 3 次被拒后应注入 claim_example 结构示例"


def test_claim_success_resets_reject_streak() -> None:
    # 有状态替身：前 2 次 record_finding 失败，第 3 次成功，随后 2 次失败又
    # 1 次成功——任何时刻连续被拒都 < 4，run 不因熔断终止。
    state = {"fail_switch": True}

    async def run_tool(*, stage_id, plugin, working_path, args):
        if plugin.id == "record_finding":
            if state["fail_switch"]:
                raise ValueError("record_finding 被拒")
            return SimpleNamespace(output={"recorded": True, "result": {"id": "af-1"}})
        return SimpleNamespace(output={"ok": True})

    # 脚本：fail, fail, ok, fail, fail, ok, finish
    responses = [
        _resp(c, "record_finding", {"id": "af-1"}) for c in ["c1", "c2", "c3", "c4", "c5", "c6"]
    ]
    script_switches = [True, True, False, True, True, False]
    provider = FakeProvider(responses + [_finish()])
    registry = SimpleNamespace(
        resolve=lambda pid: SimpleNamespace(
            kind="agent_tool", args_model=None, tool_description=None, claim_example=None
        )
    )
    plugin_map = {"record_finding": SimpleNamespace(id="record_finding")}

    # 用包装 provider 在每次请求前推进 fail_switch
    class _SwitchingProvider(FakeProvider):
        def complete_with_tools(self, messages, tools, max_tokens=None):
            idx = len(self.requests)  # append 前的请求数 = 当前是第几次（0 基）
            if idx < len(script_switches):
                state["fail_switch"] = script_switches[idx]
            return super().complete_with_tools(messages, tools, max_tokens)

    switching = _SwitchingProvider(responses + [_finish()])
    switching.requests = provider.requests
    result = asyncio.run(
        run_react_agent(
            provider=switching,
            tools=[{"name": "record_finding", "parameters": {}}],
            settings=_settings(max_steps=10, no_progress_threshold=None),
            system_prompt="sys",
            initial_user_message="go",
            plugins=SimpleNamespace(run_tool=run_tool, registry=registry),
            plugin_map=plugin_map,
            working_path=Path("."),
            stage_id="t",
            claim_collector=lambda name, output: (
                output.get("result") if name == "record_finding" else None
            ),
        )
    )

    assert result.terminated_reason == "agent_finished"
    assert len(result.claims) == 2  # 两次成功 claim，熔断计数两次清零


# ── 进展纠偏：重复签名不算进展 ──────────────────────────────────────────────


def test_repeated_tool_signature_does_not_count_as_progress() -> None:
    # 主 agent 连续 4 次读同一文件（硬拦前 2 次成功）：第 2 次起签名已存在 → 不算进展
    responses = [
        _resp("c1", "read_file", {"path": "a.py"}),
        _resp("c2", "read_file", {"path": "a.py"}),
        _resp("c3", "read_file", {"path": "a.py"}),
        _finish(),
    ]
    provider = FakeProvider(responses)
    settings = _settings(no_progress_threshold=2)

    result = asyncio.run(_run(provider, settings))

    # 第 1 次读 = 新签名（进展）；第 2 次读 = 重复签名（不进展）→ no_progress=1；
    # 第 3 次被硬拦（rf_hard_limit=2，仍不算新签名）→ no_progress=2 达阈值终止
    assert result.terminated_reason == "no_progress"


def test_novel_tool_resets_progress() -> None:
    responses = [
        _resp("c1", "read_file", {"path": "a.py"}),  # 新签名 → 进展
        _resp("c2", "read_file", {"path": "a.py"}),  # 重复签名 → no_progress=1
        _resp("c3", "search_code", {"pattern": "x"}),  # 新签名 → 重置
        _resp("c4", "read_file", {"path": "a.py"}),  # 硬拦/重复 → no_progress=1
        _finish(),
    ]
    provider = FakeProvider(responses)
    settings = _settings(no_progress_threshold=2)

    result = asyncio.run(_run(provider, settings))

    assert result.terminated_reason == "agent_finished"


# ── 精确区间防循环：同区间=重复，跨区间=新内容，路径级硬顶兜底 ────────────────


def test_read_file_signature_exact_range_normalization() -> None:
    # 签名按精确区间 + cap 截断归一化：无范围 ≡ 显式 1-200 ≡ 超大 end（三者实际返回相同内容，签名相同）；相邻不同区间（1-100 vs
    # 101-200）是新签名。
    assert (
        _explored_signature("read_file", {"path": "./A.py"})
        == _explored_signature("read_file", {"path": "a.py", "start_line": 1, "end_line": 200})
        == _explored_signature("read_file", {"path": "a.py", "start_line": 1, "end_line": 9999})
    )
    assert _explored_signature(
        "read_file", {"path": "a.py", "start_line": 1, "end_line": 100}
    ) != _explored_signature("read_file", {"path": "a.py", "start_line": 101, "end_line": 200})


def test_distinct_ranges_of_same_file_count_as_progress() -> None:
    # 同文件 4 个不同区间连读：不硬拦、不计 no_progress（分页/定点续读是合法进展）。
    # 旧实现（仅按 path 计数）下 c2 起全是重复签名 → no_progress=2 终止。
    responses = [
        _resp("c1", "read_file", {"path": "a.py"}),
        _resp("c2", "read_file", {"path": "a.py", "start_line": 201}),
        _resp("c3", "read_file", {"path": "a.py", "start_line": 401}),
        _resp("c4", "read_file", {"path": "a.py", "start_line": 601}),
        _finish(),
    ]
    provider = FakeProvider(responses)
    settings = _settings(no_progress_threshold=2)

    result = asyncio.run(_run(provider, settings))

    assert result.terminated_reason == "agent_finished"


def test_path_level_hard_cap_blocks_range_farming() -> None:
    # 精确区间签名的补偿门：主 agent 同文件连读 13 个互不重叠区间—— 每个区间都是新签名（不触发同区间防循环），但跨区间累计达 rf_path_limit=12
    # 后第 12、13 次被路径级硬顶拦截。
    ranges = [(1 + i * 50, 50 + i * 50) for i in range(13)]
    responses = [
        _resp(f"c{i}", "read_file", {"path": "a.py", "start_line": s, "end_line": e})
        for i, (s, e) in enumerate(ranges, 1)
    ] + [_finish()]
    provider = FakeProvider(responses)
    settings = _settings(no_progress_threshold=None)

    result = asyncio.run(_run(provider, settings, enable_subagent=True))

    assert result.terminated_reason == "agent_finished"
    blocked = [
        m
        for m in result.messages
        if m.get("role") == "tool" and "拒绝再读" in str(m.get("content", ""))
    ]
    assert len(blocked) == 2  # 第 12、13 次被拦，前 11 次放行


# ── 警告频控：同类警告达上限后不再注入 ──────────────────────────────────────


def test_repeat_warning_rate_limited() -> None:
    # 构造重复读场景使 repeat_warning 触发；max_repeat_warnings=1 后不再注入
    def read(cid: str, path: str) -> dict[str, Any]:
        return _resp(cid, "read_file", {"path": path})

    responses = [
        read("c1", "a.py"),
        read("c2", "a.py"),  # 触发重复（explored 中 a.py ×2）
        read("c3", "a.py"),  # 硬拦；此时 repeat_warning 已注入过
        _finish(),
    ]
    provider = FakeProvider(responses)

    asyncio.run(_run(provider, _settings()))

    warning_requests = [
        r
        for r in provider.requests
        if any(
            m.get("role") == "user" and "检测到重复操作" in (m.get("content") or "")
            for m in r["messages"]
        )
    ]
    # max_repeat_warnings=2：最多 2 个请求带该警告
    assert len(warning_requests) <= 2


# ── 惰性压缩：低于阈值零压缩（前缀字节稳定）─────────────────────────────────


def test_no_compaction_below_trigger_keeps_prefix_identical() -> None:
    # 消息远小于 summary_trigger → 每步请求的前缀（除尾部新消息）字节级一致
    read_a = _resp("c1", "read_file", {"path": "a.py"})
    read_b = _resp("c2", "read_file", {"path": "b.py"})
    finish = _finish()
    provider = FakeProvider([read_a, read_b, finish])

    asyncio.run(_run(provider, _settings(summary_trigger=1_000_000)))

    assert len(provider.requests) == 3
    # 请求 i+1 的消息列表必须以请求 i 的消息列表为前缀（追加式）
    for prev, curr in zip(provider.requests, provider.requests[1:]):
        prev_msgs, curr_msgs = prev["messages"], curr["messages"]
        assert len(curr_msgs) >= len(prev_msgs)
        assert curr_msgs[: len(prev_msgs)] == prev_msgs


def test_compaction_appends_summary_after_truncation_point() -> None:
    # 强制压缩：摘要消息出现在被压轮次之后、保留轮次之前（而非 system 之后）
    provider = FakeProvider([])

    def msg(role: str, content: str, **kw: Any) -> dict[str, Any]:
        return {"role": role, "content": content, **kw}

    rounds: list[dict[str, Any]] = [
        msg("user", "start"),
        msg("assistant", "", tool_calls=[_tool_call("t1", "read_file", {"path": "a"})]),
        msg("tool", "content-a", tool_call_id="t1"),
        msg("assistant", "", tool_calls=[_tool_call("t2", "read_file", {"path": "b"})]),
        msg("tool", "content-b", tool_call_id="t2"),
        msg("assistant", "", tool_calls=[_tool_call("t3", "read_file", {"path": "c"})]),
        msg("tool", "content-c", tool_call_id="t3"),
    ]
    new_messages, summary = asyncio.run(
        _maybe_summarize(
            provider,
            [msg("system", "sys")] + rounds,
            _settings(message_window=1),
            forced_keep_rounds=1,
        )
    )

    assert summary  # 强制触发必有摘要
    # 布局：system(原始) → 摘要 → 保留轮；不修改任何既有消息内容
    assert new_messages[0]["role"] == "system"
    assert "[之前的任务摘要]" in new_messages[1]["content"]
    kept = new_messages[-2:]
    assert kept[0]["content"] == ""  # 保留轮的 assistant（tool_calls 消息）
    # 头部旧轮次被截断（content-a 不再出现于消息列表）
    assert all("content-a" not in (m.get("content") or "") for m in new_messages)


def test_context_overflow_triggers_forced_compaction_retry() -> None:
    # 第 1 次调用抛溢出 → 强制降档压缩 → 重试成功 → 工具执行 → finish
    ok = _resp("c1", "read_file", {"path": "a.py"})
    provider = FakeProvider(
        [ContextOverflowError("maximum context length exceeded"), ok, _finish()]
    )

    result = asyncio.run(_run(provider, _settings(message_window=4)))

    assert result.terminated_reason == "agent_finished"
    # 溢出后的请求应含压缩摘要（降档触发）
    assert any(
        "[之前的任务摘要]" in (m.get("content") or "")
        for r in provider.requests
        for m in r["messages"]
    )


def test_context_overflow_exhaustion_terminates() -> None:
    overflow = ContextOverflowError("400 maximum context length")
    provider = FakeProvider([overflow, overflow, overflow, overflow, overflow])

    result = asyncio.run(_run(provider, _settings()))

    assert result.terminated_reason == "context_overflow"


# ── 契约：record_contract 拦截 + 子 agent 注入 ──────────────────────────────


def test_record_contract_captured_and_injected_into_subagent() -> None:
    contract_call = _resp(
        "c0",
        "record_contract",
        {
            "auth_model": "session cookie + role check",
            "route_registration": "Express app.js",
            "key_files": ["app.js: 路由挂载"],
            "danger_areas": ["src/upload: 文件上传"],
            "project_type": "Web 应用（Express）",
            "assets": "用户上传文件与 session",
            "entry_points": "HTTP 路由（app.js 挂载）",
            "trust_boundaries": "匿名访客与已登录低权用户",
            "attack_surface": "上传处理与文件名归一化",
            "execution_boundaries": "无执行引擎",
        },
    )
    dispatch = _resp("c1", "dispatch_subagent", {"task": "审计", "focus_path": "src/upload"})
    sub_finish = {
        "message": {"role": "assistant", "content": "sub done", "reasoning_content": None},
        "tool_calls": None,
        "usage": {"total_tokens": 1000},
    }
    finish = _finish()
    provider = FakeProvider([contract_call, dispatch, sub_finish, finish])

    with tempfile.TemporaryDirectory() as td:
        asyncio.run(
            _run(
                provider,
                _settings(),
                enable_subagent=True,
                enable_contract=True,
                working_path=Path(td),
            )
        )

    # 验证契约消息被回执（act 拦截）
    tool_msgs = [m for r in provider.requests for m in r["messages"] if m.get("role") == "tool"]
    assert any("契约已记录" in (m.get("content") or "") for m in tool_msgs)
    # 验证子 agent 初始消息含契约内容（子 run 首请求的 user 消息）
    sub_first = None
    for r in provider.requests:
        sys0 = r["messages"][0] if r["messages"] else {}
        if "探索子 agent" in (sys0.get("content") or "") and len(r["messages"]) <= 2:
            sub_first = r
            break
    assert sub_first is not None
    user_msg = next(m for m in sub_first["messages"] if m.get("role") == "user")
    assert "审计契约" in user_msg["content"]
    assert "session cookie + role check" in user_msg["content"]


def test_record_contract_schema_matches_args_model() -> None:
    # tools schema 冻结性保障：schema 参数来自 RecordContractArgs
    assert _RECORD_CONTRACT_SCHEMA["parameters"] == RecordContractArgs.model_json_schema()
    assert _DISPATCH_SUBAGENT_SCHEMA["name"] == "dispatch_subagent"


# ── 工具 schema 与 system prompt 的字节冻结────────────


def test_tools_list_stable_across_requests_in_run() -> None:
    provider = FakeProvider([_resp("c1", "read_file", {"path": "a.py"}), _finish()])
    asyncio.run(_run(provider, _settings()))
    tools_signatures = [json.dumps(r["tools"], sort_keys=False) for r in provider.requests]
    assert len(set(tools_signatures)) == 1  # 所有请求 tools 字节级一致
    sys_prompts = [r["messages"][0]["content"] for r in provider.requests]
    assert len(set(sys_prompts)) == 1  # system prompt 常量


# ── 派发纠偏：连续单发 dispatch 注入催促 ──────────────────


def test_single_dispatch_nudge_injected_after_two_rounds() -> None:
    # 主 agent 连续两轮单发 dispatch（子 agent 由 FakeProvider 脚本立即结束）。
    # 消费序列：主plan#1(c1)→子#1(sub_finish)→主plan#2(c2)→子#2(sub_finish)→主(finish)。
    # 第 2 轮单发后，最后一次主请求的上下文应含催促 system 消息。
    sub_finish = {
        "message": {"role": "assistant", "content": "done", "reasoning_content": None},
        "tool_calls": None,
        "usage": {"total_tokens": 10},
    }
    provider = FakeProvider(
        [
            _resp("c1", "dispatch_subagent", {"task": "t1", "focus_path": "src/a"}),
            sub_finish,
            _resp("c2", "dispatch_subagent", {"task": "t2", "focus_path": "src/b"}),
            dict(sub_finish),
            _finish(),
        ]
    )

    asyncio.run(_run(provider, _settings(no_progress_threshold=None), enable_subagent=True))

    nudged = [
        r
        for r in provider.requests
        if any(
            m.get("role") == "user" and "单发 dispatch_subagent" in (m.get("content") or "")
            for m in r["messages"]
        )
    ]
    assert nudged, "连续 2 轮单发后应注入派发纠偏催促"


def test_parallel_dispatch_resets_streak_no_nudge() -> None:
    # 一条消息发 2 个 dispatch → streak 归零，不注入催促
    sub_finish = {
        "message": {"role": "assistant", "content": "done", "reasoning_content": None},
        "tool_calls": None,
        "usage": {"total_tokens": 10},
    }
    dual = {
        "message": {"role": "assistant", "content": "", "reasoning_content": None},
        "tool_calls": [
            {
                "id": "c1",
                "function": {
                    "name": "dispatch_subagent",
                    "arguments": json.dumps({"task": "t1", "focus_path": "src/a"}),
                },
            },
            {
                "id": "c2",
                "function": {
                    "name": "dispatch_subagent",
                    "arguments": json.dumps({"task": "t2", "focus_path": "src/b"}),
                },
            },
        ],
        "usage": {"total_tokens": 10},
    }
    provider = FakeProvider([dual, sub_finish, sub_finish, _finish()])

    asyncio.run(_run(provider, _settings(no_progress_threshold=None), enable_subagent=True))

    nudged = [
        r
        for r in provider.requests
        if any(
            m.get("role") == "user" and "单发 dispatch_subagent" in (m.get("content") or "")
            for m in r["messages"]
        )
    ]
    assert not nudged, "并行派发不应触发催促"


def test_render_threat_model_block_with_contract() -> None:
    """有契约时渲染四要素 + 认证模型 + 危险区域（截断 8 条）。"""

    from vulnscan.stages.agent_runtime import render_threat_model_block

    block = render_threat_model_block(
        {
            "project_type": "传输服务（CLI）",
            "assets": "接收方文件系统与 ~/.ssh",
            "entry_points": "协议消息（恶意 sender 全控）",
            "trust_boundaries": "恶意 sender / 恶意 receiver",
            "attack_surface": "接收路径防护与写入归一化",
            "auth_model": "PAKE 会话密钥",
            "danger_areas": [f"src/mod{i}: 原因{i}" for i in range(10)],
        }
    )
    assert "传输服务（CLI）" in block
    assert "恶意 sender" in block
    assert "PAKE" in block
    assert "mod7" in block and "mod8" not in block  # 截断至 8 条
    assert "唯一上下文来源" in block


def test_render_threat_model_block_missing_contract_explicit() -> None:
    """契约缺失时显式声明 + 库/框架威胁主体引导，不静默跳过。"""

    from vulnscan.stages.agent_runtime import render_threat_model_block

    block = render_threat_model_block(None)
    assert "未提交威胁建模契约" in block
    assert "上层调用者" in block
    assert render_threat_model_block({}) == block  # 空 dict 同缺失路径


# ── 墙钟软期限（autofind 超时优雅终止，产出保留）──────────────────────────


def test_wall_clock_deadline_terminates_gracefully() -> None:
    """墙钟到点 → router 终止 + terminated_reason=time_budget；未配置或 未到点不触发（soft deadline
    只影响收尾时机，不影响产出语义）。
    """

    import time as _time

    from langgraph.graph import END

    from vulnscan.stages.agent_runtime import (
        _make_router,
        _terminated_reason,
    )

    settings = _settings()
    expired = {
        "_deadline_at": _time.monotonic() - 1,
        "step": 3,
        "pending_tool_calls": [{"id": "c1"}],
    }
    assert _make_router(settings)(expired) == END
    assert _terminated_reason(expired, settings) == "time_budget"

    live = {
        "_deadline_at": _time.monotonic() + 3600,
        "step": 3,
        "pending_tool_calls": [{"id": "c1"}],
    }
    assert _make_router(settings)(live) == "act"
    assert _terminated_reason(live, settings) != "time_budget"

    # 未配置（键缺失）恒不触发——None 哨兵语义。
    unconfigured = {"step": 3, "pending_tool_calls": [{"id": "c1"}]}
    assert _make_router(settings)(unconfigured) == "act"
    assert _terminated_reason(unconfigured, settings) != "time_budget"


def test_wall_clock_run_injects_deadline_into_state(
    monkeypatch: Any,
) -> None:
    """run_react_agent 依据 settings.wall_clock_seconds 注入初始期限；未配置时为 None（resume
    快照重排到期时间）。
    """

    import time as _time

    from vulnscan.stages import agent_runtime

    captured: dict = {}

    class _SpyCompiled:
        async def ainvoke(self, state):
            captured.update(state)
            return {**state, "finished": True, "terminated_reason": ""}

    class _SpyGraph:
        def __init__(self, schema):
            pass

        def add_node(self, *a, **k):
            pass

        def add_edge(self, *a, **k):
            pass

        def add_conditional_edges(self, *a, **k):
            pass

        def compile(self):
            return _SpyCompiled()

    monkeypatch.setattr(agent_runtime, "StateGraph", _SpyGraph)
    provider = FakeProvider([])
    plugins, plugin_map = _plugins()
    settings = _settings(wall_clock_seconds=60)
    before = _time.monotonic()
    asyncio.run(
        run_react_agent(
            provider=provider,
            tools=[{"name": "read_file", "parameters": {}}],
            settings=settings,
            system_prompt="s",
            initial_user_message="u",
            plugins=plugins,
            plugin_map=plugin_map,
            working_path=Path("."),
            stage_id="t",
            claim_collector=lambda name, output: None,
        )
    )
    deadline = captured.get("_deadline_at")
    assert deadline is not None
    assert before + 60 <= deadline <= _time.monotonic() + 60


def _claim_plugins():
    """record_poc_result 返回 recorded 结构的 PluginExecutor 替身。"""

    async def run_tool(*, stage_id, plugin, working_path, args):
        if plugin.id == "record_poc_result":
            return SimpleNamespace(output={"recorded": True, "result": {"status": "confirmed"}})
        return SimpleNamespace(output={"ok": True})

    registry = SimpleNamespace(
        resolve=lambda pid: SimpleNamespace(
            kind="agent_tool", args_model=None, tool_description=None
        )
    )
    plugin_map = {
        "read_file": SimpleNamespace(id="read_file"),
        "record_poc_result": SimpleNamespace(id="record_poc_result"),
    }
    return SimpleNamespace(run_tool=run_tool, registry=registry), plugin_map


def _claim_collector(name, output):
    if name == "record_poc_result" and output.get("recorded"):
        return output["result"]
    return None


def _run_gate(provider, settings, **kwargs):
    plugins, plugin_map = _claim_plugins()
    return run_react_agent(
        provider=provider,
        tools=[
            {"name": "read_file", "parameters": {}},
            {"name": "record_poc_result", "parameters": {}},
        ],
        settings=settings,
        system_prompt="sys",
        initial_user_message="go",
        plugins=plugins,
        plugin_map=plugin_map,
        working_path=Path("."),
        stage_id="t",
        claim_collector=_claim_collector,
        submit_gate_text="立即提交 record_poc_result",
        **kwargs,
    )


def test_submit_gate_forces_submission_on_zero_claim_finish() -> None:
    """零 claim 的 agent_finished → 门注入强制消息，模型随即提交。"""

    provider = FakeProvider(
        [
            _finish(),  # 第一轮直接结束（零 claim）
            _resp("c2", "record_poc_result", {"status": "confirmed"}),  # 门后提交
            _finish(),
        ]
    )
    result = asyncio.run(_run_gate(provider, _settings()))
    assert result.submit_gate_used is True
    assert result.claims and result.claims[-1]["status"] == "confirmed"
    # 门消息确实注入了历史
    gate_msgs = [
        m
        for m in result.messages
        if isinstance(m.get("content"), str) and "[系统强制·结束门]" in m["content"]
    ]
    assert len(gate_msgs) == 1


def test_submit_gate_fires_only_once() -> None:
    """门后续跑仍零提交 → 不再二次进门，如实终止。"""

    provider = FakeProvider(
        [
            _finish(),  # 零 claim 结束 → 触发门
            _finish(),  # 门后仍不提交
        ]
    )
    result = asyncio.run(_run_gate(provider, _settings()))
    assert result.submit_gate_used is True
    assert result.claims == []
    assert result.terminated_reason == "agent_finished"
    gate_msgs = [
        m
        for m in result.messages
        if isinstance(m.get("content"), str) and "[系统强制·结束门]" in m["content"]
    ]
    assert len(gate_msgs) == 1  # 只进一次门


def test_submit_gate_skipped_when_claim_present() -> None:
    """已有 claim 的正常结束不进门。"""

    provider = FakeProvider(
        [
            _resp("c1", "record_poc_result", {"status": "confirmed"}),
            _finish(),
        ]
    )
    result = asyncio.run(_run_gate(provider, _settings()))
    assert result.submit_gate_used is False
    assert result.claims and result.claims[-1]["status"] == "confirmed"


def test_submit_gate_on_max_steps_exhaustion() -> None:
    """步数耗尽且零 claim → 门放行 +4 步宽限，模型完成提交。"""

    settings = _settings(max_steps=2)
    provider = FakeProvider(
        [
            _resp("c1", "read_file", {"path": "a.py"}),
            _resp("c2", "read_file", {"path": "b.py"}),
            # step=2 达 max_steps → 门；宽限 4 步内提交
            _resp("c3", "record_poc_result", {"status": "confirmed"}),
            _finish(),
        ]
    )
    result = asyncio.run(_run_gate(provider, settings))
    assert result.submit_gate_used is True
    assert result.claims and result.claims[-1]["status"] == "confirmed"


def test_no_submit_gate_without_config() -> None:
    """未启用门时零 claim 结束保持原行为（无注入）。"""

    plugins, plugin_map = _claim_plugins()
    provider = FakeProvider([_finish()])
    result = asyncio.run(
        run_react_agent(
            provider=provider,
            tools=[{"name": "read_file", "parameters": {}}],
            settings=_settings(),
            system_prompt="sys",
            initial_user_message="go",
            plugins=plugins,
            plugin_map=plugin_map,
            working_path=Path("."),
            stage_id="t",
            claim_collector=_claim_collector,
        )
    )
    assert result.submit_gate_used is False
    assert result.claims == []
    assert result.terminated_reason == "agent_finished"


# ── 墙钟软期限的节点级执行上限 ──────────────────────────────────────────────


class _SleepyProvider(FakeProvider):
    """支持 ("sleep", 秒) 条目：睡后返回 finish（cap 测试中会被提前取消）。"""

    def complete_with_tools(self, messages, tools, max_tokens=None):
        if (
            self.responses
            and isinstance(self.responses[0], tuple)
            and self.responses[0][0] == "sleep"
        ):
            _, secs = self.responses.pop(0)
            time.sleep(secs)
            return _finish()
        return super().complete_with_tools(messages, tools, max_tokens)


def test_node_time_cap_none_without_deadline() -> None:
    """未启用软期限 → None（保持现行无界行为）。"""
    assert _node_time_cap_seconds({}) is None
    assert _node_time_cap_seconds({"_deadline_at": None}) is None


def test_node_time_cap_reserves_margin() -> None:
    """armed 时返回 remaining - margin（router/落盘/收尾预留）。"""
    state = {"_deadline_at": time.monotonic() + 1000.0}
    cap = _node_time_cap_seconds(state)
    assert cap is not None
    assert abs(cap - (1000.0 - _NODE_DEADLINE_MARGIN_SECONDS)) < 5.0


def test_node_time_cap_floor_zero_when_exhausted() -> None:
    """期限已过 → 0.0（调用方不再派新活，直接回 router）。"""
    assert _node_time_cap_seconds({"_deadline_at": time.monotonic() - 10.0}) == 0.0


def test_plan_llm_hang_returns_on_soft_deadline() -> None:
    """plan 单次 LLM 等待跨过软期限 → 有界返回 time_budget，不拖到硬取消。

    注：asyncio.run 关闭时会排空 detached 的 to_thread 线程，故 elapsed≈sleep；真正的返回点用
    _deadline_graceful_finish 内部时间戳度量。
    """
    import vulnscan.stages.agent_runtime as ar

    finish_at: list[float] = []
    orig_gf = ar._deadline_graceful_finish

    def spy_gf(state, messages, warnings):
        finish_at.append(time.monotonic())
        return orig_gf(state, messages, warnings)

    ar._deadline_graceful_finish = spy_gf
    try:
        provider = _SleepyProvider([("sleep", 30)])
        settings = _settings(wall_clock_seconds=121)  # cap≈1s（margin 120）
        started = time.monotonic()
        result = asyncio.run(_run(provider, settings))
    finally:
        ar._deadline_graceful_finish = orig_gf
    assert result.terminated_reason == "time_budget"
    assert len(finish_at) == 1
    assert finish_at[0] - started < 10, (
        f"plan cap 未生效，内部返回耗时 {finish_at[0] - started:.1f}s"
    )


def _dispatch2(c1, a1, c2, a2):
    return {
        "message": {"role": "assistant", "content": "", "reasoning_content": None},
        "tool_calls": [
            _tool_call(c1, "dispatch_subagent", a1),
            _tool_call(c2, "dispatch_subagent", a2),
        ],
        "usage": {"total_tokens": 100},
    }


def test_dispatch_gather_cap_cancels_hanging_subagent() -> None:
    """dispatch 聚合等待加 cap：hanging 子 agent 被取消，已完成者保留。

    注：同 plan 测试，asyncio.run 会排空 detached 线程；gather 真正返回点 用 checkpoint 落盘时间戳（act 在
    gather 后写快照）度量。
    """
    sub_done = {
        "message": {"role": "assistant", "content": "sub done", "reasoning_content": None},
        "tool_calls": None,
        "usage": {"total_tokens": 100},
    }
    provider = _SleepyProvider(
        [
            _dispatch2(
                "c1",
                {"task": "审计 a", "focus_path": "src"},
                "c2",
                {"task": "审计 b", "focus_path": "lib"},
            ),
            sub_done,  # 先抢到的子 agent 快速结束（谁先抢到不确定，但必有一个快一个慢）
            ("sleep", 10),  # 后抢到的 hanging（cap 内被取消）
        ]
    )
    settings = _settings(wall_clock_seconds=121)  # cap≈1s
    writes: list[float] = []

    def ckpt(state):
        writes.append(time.monotonic())

    plugins, plugin_map = _plugins()
    started = time.monotonic()
    result = asyncio.run(
        run_react_agent(
            provider=provider,
            tools=[
                {"name": "read_file", "parameters": {}},
                {"name": "notebook", "parameters": {}},
            ],
            settings=settings,
            system_prompt="sys",
            initial_user_message="go",
            plugins=plugins,
            plugin_map=plugin_map,
            working_path=Path("."),
            stage_id="t",
            claim_collector=lambda name, output: None,
            enable_subagent=True,
            checkpoint_writer=ckpt,
        )
    )
    assert writes, "act 应在 gather 后写 checkpoint 快照"
    assert writes[-1] - started < 8, (
        f"dispatch cap 未生效，gather 返回耗时 {writes[-1] - started:.1f}s"
    )
    fail_msgs = [
        m
        for m in result.messages
        if m.get("role") == "tool" and "子 agent 执行失败" in (m.get("content") or "")
    ]
    assert len(fail_msgs) == 1  # hanging 的那路被取消
    ok_msgs = [
        m
        for m in result.messages
        if m.get("role") == "tool" and "sub done" in (m.get("content") or "")
    ]
    assert len(ok_msgs) == 1  # 先完成的那路结论保留


def test_submit_gate_fires_on_wall_clock_exhaustion() -> None:
    """墙钟耗尽且零 claim → 结束门放行续跑预算（+4 步/+300s），模型完成提交。"""
    provider = FakeProvider(
        [
            _resp("c1", "record_poc_result", {"status": "confirmed"}),  # 门后提交
            _finish(),
        ]
    )
    settings = _settings(wall_clock_seconds=1)
    result = asyncio.run(_run_gate(provider, settings))
    assert result.submit_gate_used is True
    assert result.claims and result.claims[-1]["status"] == "confirmed"
