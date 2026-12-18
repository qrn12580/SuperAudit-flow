from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from vulnscan.stages.agent_runtime import (
    RecordContractArgs,
    _count_source_files,
    _summarize_validation_error,
    _top_source_dirs,
    _validate_contract_coverage,
)
from vulnscan.stages.autonomous_discovery import (
    SubagentBudgetTier,
    _danger_area_gap_reminder,
    _entry_enum_guidance,
)


def _mk_contract(danger_areas: list[str]) -> RecordContractArgs:
    return RecordContractArgs(
        auth_model="a",
        route_registration="r",
        key_files=["k: v"],
        danger_areas=danger_areas,
        project_type="Web 应用",
        assets="a",
        entry_points="e",
        trust_boundaries="t",
        attack_surface="s",
        execution_boundaries="无",
    )


class TestContractCoverage:
    def _workspace(self, root: Path) -> Path:
        for name, files in {
            "server": ["a.go", "b.go"],
            "internal": ["c.go"],
            "pkg": ["d.go"],
        }.items():
            d = root / name
            d.mkdir()
            for f in files:
                (d / f).write_text("package x\n")
        (root / "docs").mkdir()
        (root / "docs" / "x.md").write_text("doc")
        return root

    def test_uncovered_dirs_rejected_with_listing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = self._workspace(Path(td))
            contract = _mk_contract(["server: 路由入口"])
            error = _validate_contract_coverage(contract, ws)
            assert "internal" in error and "pkg" in error
            assert "排除理由" in error

    def test_fully_covered_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = self._workspace(Path(td))
            contract = _mk_contract(["server: a", "internal: b", "pkg: c"])
            assert _validate_contract_coverage(contract, ws) == ""

    def test_majority_covered_passes(self) -> None:
        # 3 目录覆盖 2（过半）即放行
        with tempfile.TemporaryDirectory() as td:
            ws = self._workspace(Path(td))
            contract = _mk_contract(["server: a", "internal: b"])
            assert _validate_contract_coverage(contract, ws) == ""

    def test_docs_and_tests_not_counted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = self._workspace(Path(td))
            assert set(_top_source_dirs(ws)) == {"internal", "pkg", "server"}


class TestValidationSummary:
    def test_missing_and_bad_fields_listed(self) -> None:
        from vulnscan.plugins.agent_tools.batch_shell import BatchShellArgs
        from pydantic import ValidationError

        try:
            BatchShellArgs.model_validate({"commands": [{"command": "ls", "args": "not-a-list"}]})
            raise AssertionError("应当校验失败")
        except ValidationError as exc:
            summary = _summarize_validation_error(exc)
            assert "类型或值错误" in summary
            assert "commands.0.args" in summary

    def test_missing_required_field_listed(self) -> None:
        from vulnscan.plugins.agent_tools.batch_shell import BatchShellArgs
        from pydantic import ValidationError

        try:
            BatchShellArgs.model_validate({})
            raise AssertionError("应当校验失败")
        except ValidationError as exc:
            summary = _summarize_validation_error(exc)
            assert "缺少必填字段" in summary
            assert "commands" in summary

    def test_non_validation_error_returns_empty(self) -> None:
        assert _summarize_validation_error(ValueError("x")) == ""


class TestBudgetTiers:
    def test_count_source_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "pkg" / "sub").mkdir(parents=True)
            (root / "pkg" / "sub" / "a.go").write_text("x")
            (root / "pkg" / "b.py").write_text("x")
            (root / "pkg" / "README.md").write_text("x")
            assert _count_source_files(root, "pkg") == 2
            assert _count_source_files(root, ".") == 2
            assert _count_source_files(root, "no-such") == 0

    def test_tier_schema(self) -> None:
        tier = SubagentBudgetTier(max_files=0, token_budget=1_200_000)
        assert tier.max_files == 0
        import pytest
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            SubagentBudgetTier(max_files=-1, token_budget=100)


class TestEnumAndGap:
    def test_enum_guidance_by_type(self) -> None:
        assert _entry_enum_guidance("CLI 工具").startswith("【CLI 工具")
        assert _entry_enum_guidance("框架或库").startswith("【库/框架")
        assert _entry_enum_guidance("传输服务（MQTT broker）").startswith("【传输服务")
        assert _entry_enum_guidance("Web 应用").startswith("【通用")

    def test_gap_reminder_lists_uncovered(self) -> None:
        state = {
            "contract": {"danger_areas": ["pkg/buildermgr: 环境注入", "server: 核心"]},
            "dispatched_dirs": ["server", "server/client.go"],
        }
        text = _danger_area_gap_reminder(state)
        assert text is not None and "pkg/buildermgr" in text

    def test_gap_reminder_none_when_covered(self) -> None:
        state = {
            "contract": {"danger_areas": ["server: 核心"]},
            "dispatched_dirs": ["server"],
        }
        assert _danger_area_gap_reminder(state) is None

    def test_gap_reminder_none_without_contract(self) -> None:
        assert _danger_area_gap_reminder({"contract": None, "dispatched_dirs": []}) is None


def _run_with_graph_tools(provider, responses_settings=None):
    """带 search_code + trace_path plugin_map 的最小 run（复用既有桩）。"""
    import sys

    sys.path.insert(0, "tests")
    from types import SimpleNamespace

    from stages.test_agent_runtime import (  # noqa: E402
        _plugins,
        _settings,
    )
    from vulnscan.stages.agent_runtime import run_react_agent

    plugins, plugin_map = _plugins(
        {
            "trace_path": SimpleNamespace(id="trace_path"),
            "codebase_memory": SimpleNamespace(id="codebase_memory"),
        }
    )
    return run_react_agent(
        provider=provider,
        tools=[
            {"name": "search_code", "parameters": {}},
            {"name": "trace_path", "parameters": {}},
        ],
        settings=responses_settings or _settings(),
        system_prompt="sys",
        initial_user_message="go",
        plugins=plugins,
        plugin_map=plugin_map,
        working_path=Path("."),
        stage_id="t",
        claim_collector=lambda name, output: None,
    )


def _nudge_messages(provider) -> list[str]:
    return [
        m.get("content", "")
        for r in provider.requests
        for m in r["messages"]
        if m.get("role") == "user" and "系统提醒" in (m.get("content") or "")
    ]


def test_grep_chain_nudge_injected() -> None:
    import sys

    sys.path.insert(0, "tests")
    from stages.test_agent_runtime import (  # noqa: E402
        FakeProvider,
        _finish,
        _resp,
        _settings,
    )

    rounds = [
        _resp("c1", "search_code", {"pattern": "a"}),
        _resp("c2", "search_code", {"pattern": "b"}),
        _resp("c3", "search_code", {"pattern": "c"}),
        _resp("c4", "search_code", {"pattern": "d"}),
        _finish(),
    ]
    provider = FakeProvider(rounds)
    # search_code 的探索签名相同，连续调用累计 no_progress——阈值放宽到
    # 10 保证第 4 轮注入后第 5 轮 plan 正常发请求（否则终止吞掉注入消息）。
    asyncio.run(_run_with_graph_tools(provider, _settings(no_progress_threshold=10)))
    reminders = [t for t in _nudge_messages(provider) if "trace_path" in t]
    assert reminders, "连续 4 轮 search_code 无图工具应注入工具纪律纠偏"


def test_grep_chain_reset_by_graph_tool() -> None:
    import sys

    sys.path.insert(0, "tests")
    from stages.test_agent_runtime import FakeProvider, _finish, _resp  # noqa: E402

    rounds = [
        _resp("c1", "search_code", {"pattern": "a"}),
        _resp("c2", "trace_path", {"function_name": "x"}),
        _resp("c3", "search_code", {"pattern": "b"}),
        _resp("c4", "trace_path", {"function_name": "y"}),
        _resp("c5", "search_code", {"pattern": "c"}),
        _resp("c6", "search_code", {"pattern": "d"}),
        _finish(),
    ]
    provider = FakeProvider(rounds)
    asyncio.run(_run_with_graph_tools(provider))
    assert not [t for t in _nudge_messages(provider) if "trace_path" in t], (
        "穿插图工具应重置计数，不注入纠偏"
    )
