"""autonomous_discovery ReAct Subgraph 测试：伪 provider 驱动 plan→act→finish。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from vulnscan.llm.scope import interaction_scope
from vulnscan.plugins.registry import build_plugin_registry
from vulnscan.plugins.runtime import PluginExecutor
from vulnscan.runner.config import PluginConfig
from vulnscan.runner.record import ExperimentRecord
from vulnscan.stages.autonomous_discovery import (
    AutonomousDiscoveryConfig,
    AutonomousDiscoverySettings,
    run_autonomous_discovery,
)
from vulnscan.workflow.registry import RetryConfig, StageContext


class _FakeProvider:
    """按预设序列返回 complete_with_tools 响应。"""

    def __init__(self, tool_responses: list[dict[str, Any]]) -> None:
        self.tool_responses = list(tool_responses)

    def complete_with_tools(self, messages, tools, max_tokens=None):  # noqa: ANN001
        return self.tool_responses.pop(0)

    def complete(self, messages):  # noqa: ANN001
        return {"content": "摘要：已探索入口与 sink。"}


class _FakeModels:
    def __init__(self, provider) -> None:
        self._provider = provider

    def get(self, model_id: str) -> Any:
        return self._provider


def _finding_arguments() -> str:
    return json.dumps(
        {
            "id": "af-1",
            "type": "rce",
            "file": "Exec.java",
            "line": 5,
            "severity": "high",
            "reachability_reasoning": "request.getParameter → Runtime.exec 无过滤",
            "code_snippets": [
                {"role": "source", "file": "Exec.java", "line": 1, "text": "getParameter"},
                {"role": "sink", "file": "Exec.java", "line": 5, "text": "exec"},
            ],
            "trace": [{"step": 1, "tool": "read_file", "summary": "read Exec.java"}],
            "confidence": 0.8,
            "violates_threat_model": False,
            "requires_non_default_config": False,
            "input_not_controllable": False,
            "implicit_protection": False,
            "exaggerated_impact": False,
            "strong_precondition": False,
        },
        ensure_ascii=False,
    )


def _config(max_steps: int = 10) -> AutonomousDiscoveryConfig:
    return AutonomousDiscoveryConfig(
        timeout_seconds=60,
        retry=RetryConfig(
            initial_interval_seconds=0,
            backoff_factor=1,
            max_interval_seconds=0,
            max_attempts=1,
            jitter=False,
        ),
        plugins=[PluginConfig(id="record_finding", enabled=True, config={})],
        settings=AutonomousDiscoverySettings(
            model_id="deepseek",
            max_steps=max_steps,
            token_budget=1_000_000,
            no_progress_threshold=99,
            message_window=5,
            summary_trigger=99,
            max_tokens_per_step=8192,
            subagent_max_concurrency=1,
            max_findings=20,
            directory_risk_top_dirs=20,
            prompt_profile="full",
        ),
    )


def _context(tmp_path: Path, provider) -> StageContext:
    registry = build_plugin_registry()
    record = ExperimentRecord.create(
        root=tmp_path / "record",
        raw_config="name: t",
        experiment_id="t",
        experiment_name="t",
        config_schema_version=3,
        baseline={"kind": "test_run", "clean": True},
        target={"kind": "test_run"},
    )
    executor = PluginExecutor(
        registry=registry,
        record=record,
        target_path=tmp_path,
        temporary_root=tmp_path,
        models=None,
    )
    return StageContext(
        experiment_id="t",
        experiment_config=None,  # run_autonomous_discovery 不使用
        target_path=tmp_path,
        temporary_root=tmp_path,
        record=record,
        models=_FakeModels(provider),
        plugins=executor,
    )


def test_claims_finding_then_finishes(tmp_path: Path) -> None:
    provider = _FakeProvider(
        [
            {  # 第 1 步：claim 一个 finding
                "message": {"role": "assistant", "content": "found one"},
                "tool_calls": [
                    {
                        "id": "c1",
                        "function": {
                            "name": "record_finding",
                            "arguments": _finding_arguments(),
                        },
                    }
                ],
                "usage": {"total_tokens": 100},
            },
            {  # 阶段一第 2 步：结束
                "message": {"role": "assistant", "content": "done"},
                "tool_calls": None,
                "usage": {"total_tokens": 50},
            },
            {  # 阶段二第 1 步：立即结束
                "message": {"role": "assistant", "content": "phase2 done"},
                "tool_calls": None,
                "usage": {"total_tokens": 50},
            },
            {  # 阶段二零 claim 收尾 → 结束门续跑一轮后结束
                "message": {"role": "assistant", "content": "phase2 gate done"},
                "tool_calls": None,
                "usage": {"total_tokens": 50},
            },
        ]
    )
    context = _context(tmp_path, provider)
    state = {"working_path": str(tmp_path), "runtime_resources": {}}

    with interaction_scope(stage_id="autofind"):
        result = asyncio.run(run_autonomous_discovery(state, context, _config()))

    assert result.output["schema"] == "autonomous_findings/v2"
    assert len(result.output["findings"]) == 1
    assert result.output["findings"][0]["type"] == "rce"
    assert result.output["agent"]["phase1_terminated_reason"] == "agent_finished"
    assert result.output["agent"]["phase2_terminated_reason"] == "agent_finished"
    assert "threat_model_contract" in result.updates
    assert result.metrics["finding_count"] == 1


def test_max_steps_terminates_with_partial_findings(tmp_path: Path) -> None:
    # max_steps=2：plan1→act1(claim)→plan2 时 step=2 达上限终止，act2 未执行。
    # findings 来自 act1，terminated_reason=max_steps。
    claim = {
        "message": {"role": "assistant", "content": "found"},
        "tool_calls": [
            {
                "id": "c1",
                "function": {
                    "name": "record_finding",
                    "arguments": _finding_arguments(),
                },
            }
        ],
        "usage": {"total_tokens": 10},
    }
    # 阶段一消费 claim×2（max_steps=2 终止），阶段二立即结束 + 结束门续跑一轮
    # （零 claim 收尾进门，多一次 LLM 往返）。
    finish = {
        "message": {"role": "assistant", "content": "done"},
        "tool_calls": None,
        "usage": {"total_tokens": 10},
    }
    provider = _FakeProvider([dict(claim), dict(claim), finish, dict(finish)])
    context = _context(tmp_path, provider)
    state = {"working_path": str(tmp_path), "runtime_resources": {}}

    with interaction_scope(stage_id="autofind"):
        result = asyncio.run(run_autonomous_discovery(state, context, _config(max_steps=2)))

    assert len(result.output["findings"]) == 1
    assert result.output["agent"]["phase1_terminated_reason"] == "max_steps"


def test_requires_working_path(tmp_path: Path) -> None:
    provider = _FakeProvider([])
    context = _context(tmp_path, provider)
    with interaction_scope(stage_id="autofind"):
        try:
            asyncio.run(run_autonomous_discovery({}, context, _config()))
        except ValueError as exc:
            assert "working_path" in str(exc)
        else:
            raise AssertionError("缺少 working_path 应抛 ValueError")


# ── 威胁模型受理范围：预扫描发现 + 免责段落抽取 + 注入 ──────────


def test_probe_threat_model_finds_security_md(tmp_path: Path) -> None:
    from vulnscan.stages.autonomous_discovery import _probe_threat_model

    (tmp_path / "SECURITY.md").write_text(
        "# Security\n\nOut of scope: direct SQL concatenation via "
        "Expressions.just() is the caller's responsibility.\n",
        encoding="utf-8",
    )
    present, text = asyncio.run(_probe_threat_model(tmp_path))
    assert present is True
    assert "caller's responsibility" in text
    assert "SECURITY.md" in text


def test_probe_threat_model_finds_threat_named_docs(tmp_path: Path) -> None:
    from vulnscan.stages.autonomous_discovery import _probe_threat_model

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "MyThreatNotes.md").write_text("免责：CLI 参数注入不在受理范围。", encoding="utf-8")
    present, text = asyncio.run(_probe_threat_model(tmp_path))
    assert present is True
    assert "不在受理范围" in text


def test_probe_threat_model_absent_defaults_full_scope(tmp_path: Path) -> None:
    from vulnscan.stages.autonomous_discovery import _probe_threat_model

    present, text = asyncio.run(_probe_threat_model(tmp_path))
    assert present is False
    assert text == ""


def test_probe_threat_model_large_doc_extracts_exempt_paragraphs(tmp_path: Path) -> None:
    from vulnscan.stages.autonomous_discovery import _extract_scope_text

    filler = "背景段落，与受理范围无关。\n\n" * 2000  # 远超 _MAX_SCOPE_TEXT
    content = filler + "Out of scope: 不受理直接拼接 SQL，by design。\n\n" + filler
    text = _extract_scope_text(content)
    assert "不受理直接拼接" in text
    assert len(text) <= 6000


def test_scope_block_renders_both_forms() -> None:
    from vulnscan.stages.autonomous_discovery import _scope_block

    absent = _scope_block(False, "")
    assert "默认全受理" in absent

    present = _scope_block(True, "### SECURITY.md\n免责内容 X")
    assert "不得 claim" in present
    assert "scope_reasoning" in present
    assert "免责内容 X" in present


def test_threat_model_block_injected_and_claim_accepted(tmp_path: Path) -> None:
    """预扫描发现免责文档时注入【威胁模型受理范围】块，但 claim 缺 scope_reasoning 不再拒收：探索期不做受理裁决， 缺失论证的 claim
    照常收存进 findings。
    """

    (tmp_path / "SECURITY.md").write_text(
        "Out of scope: Expressions.just SQL 拼接是调用方责任。", encoding="utf-8"
    )
    claim = {
        "message": {"role": "assistant", "content": ""},
        "tool_calls": [
            {
                "id": "c1",
                "function": {"name": "record_finding", "arguments": _finding_arguments()},
            }
        ],
        "usage": {"total_tokens": 10},
    }
    finish = {
        "message": {"role": "assistant", "content": "done"},
        "tool_calls": None,
        "usage": {"total_tokens": 10},
    }
    # phase1: [claim(受理), finish, 门续跑 finish]；phase2: [finish, 门续跑 finish]
    # （零 claim 收尾进结束门，两相位各多一次 LLM 往返）
    provider = _FakeProvider([claim, finish, dict(finish), dict(finish), dict(finish)])
    context = _context(tmp_path, provider)
    state = {"working_path": str(tmp_path), "runtime_resources": {}}

    with interaction_scope(stage_id="autofind"):
        result = asyncio.run(run_autonomous_discovery(state, context, _config(max_steps=3)))

    # 缺 scope_reasoning 的 claim 直接接收→ findings 收存 1 条
    assert len(result.output["findings"]) == 1
    assert result.output["findings"][0]["scope_reasoning"] is None


def test_score_endpoint_shadow_marker_bonus() -> None:
    """影子标记（debug/internal/test/…）命中端点行时计分 +2。"""

    from vulnscan.stages.autonomous_discovery import _score_endpoint

    plain = "router.get('/api/orders', listOrders)"
    shadow = "router.get('/api/debug/dump', dumpAll)"
    assert _score_endpoint(shadow) == _score_endpoint(plain) + 2
    # 词边界：deviceId/latest 等普通词不触发影子加分
    id_route = "router.get('/api/devices/:deviceId', getDevice)"
    assert _score_endpoint(id_route) == 1  # 仅 id 参数 +1，无影子分
    latest = "router.get('/api/latest', listLatest)"
    assert _score_endpoint(latest) == 0


def test_probe_quota_guard_zero_hits_is_a_lead(tmp_path: Path) -> None:
    """全库无限流关键词时注入 BL-QUOTA 差集提示（0 命中也是线索）。"""

    from vulnscan.stages.autonomous_discovery import _probe_quota_guard

    (tmp_path / "app.py").write_text(
        "def export_all():\n    return render('everything')\n", encoding="utf-8"
    )
    text = asyncio.run(_probe_quota_guard(tmp_path))
    assert "0 命中" in text
    assert "BL-QUOTA" in text
    assert "track_b_availability" in text


def test_probe_quota_guard_hits_report_coverage_diff(tmp_path: Path) -> None:
    """有限流实现时注入命中计数与覆盖差集指引。"""

    from vulnscan.stages.autonomous_discovery import _probe_quota_guard

    (tmp_path / "middleware.py").write_text(
        "class RateLimiter:\n    def check(self, key):\n        return True\n",
        encoding="utf-8",
    )
    text = asyncio.run(_probe_quota_guard(tmp_path))
    assert "命中 1 处" in text
    assert "覆盖差集" in text
    assert "middleware.py" in text


def test_phase_prompts_cover_availability_and_exposure_governance() -> None:
    """phase1 路由表含 availability 域；phase2 审计指引扩为五维（含暴露治理）。"""

    from vulnscan.stages.autonomous_discovery import _PHASE1_PROMPT, _PHASE2_PROMPT

    assert "track_b_availability" in _PHASE1_PROMPT
    assert "无界循环与递归" in _PHASE1_PROMPT
    assert "暴露治理" in _PHASE2_PROMPT
    assert "BL-SHADOW-FUNC" in _PHASE2_PROMPT


def test_initial_user_message_injects_quota_probe() -> None:
    """quota_probe 参数注入初始消息（与其他预扫描块同构）。"""

    from vulnscan.stages.autonomous_discovery import _initial_user_message

    msg = _initial_user_message(
        "提示",
        quota_probe="\n\n【限流/配额探测】全库未发现任何限流/配额实现"
        "（rate limit/throttle/quota/limiter 关键词 0 命中）——重操作端点"
        "（export/报告生成/AI 调用/邮件短信/批量任务）可标 BL-QUOTA 候选，"
        "方法论加载 track_b_availability。",
    )
    assert "限流/配额探测" in msg
    assert "BL-QUOTA" in msg


def test_endpoint_inventory_marks_shadow_routes(tmp_path: Path) -> None:
    """影子路由进端点清单并带 [影子?] 标注。"""

    from vulnscan.stages.autonomous_discovery import _build_endpoint_inventory

    (tmp_path / "routes.js").write_text(
        "router.get('/api/debug/dump', dumpAll);\nrouter.get('/api/users/:userId', getUser);\n",
        encoding="utf-8",
    )
    inventory = asyncio.run(_build_endpoint_inventory(tmp_path))
    assert inventory
    assert "exposure=" in inventory  # notebook 记录格式含第五维
    shadow_lines = [ln for ln in inventory.split("\n") if "debug/dump" in ln]
    assert shadow_lines and "[影子?]" in shadow_lines[0]
    plain_lines = [ln for ln in inventory.split("\n") if "api/users" in ln]
    assert plain_lines and "[影子?]" not in plain_lines[0]
