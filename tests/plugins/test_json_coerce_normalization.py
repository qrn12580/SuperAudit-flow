"""修复 = schema 驱动整形（run_tool 公共入口）+ 字段级 coerce 扩展双保险。此处用真实失败样本的病态形态做回归钉死。"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.agent_tools._json_coerce import (
    coerce_json_array,
    coerce_json_object,
    normalize_args_against_schema,
)
from vulnscan.plugins.agent_tools.batch_shell import BatchShellArgs
from vulnscan.plugins.agent_tools.gen_evidence import _resolve_script
from vulnscan.plugins.agent_tools.record_finding import RecordFindingArgs
from vulnscan.plugins.agent_tools.record_poc_result import RecordPocResultArgs
from vulnscan.plugins.runtime import (
    PluginDefinition,
    PluginExecution,
    PluginExecutor,
    PluginRegistry,
)
from vulnscan.runner.config import PluginConfig
from vulnscan.runner.record import PluginAttempt


# ── 字段级 coerce 扩展 ──────────────────────────────────────────────────


class TestCoerceExtensions:
    def test_array_item_wrapper_list(self) -> None:
        assert coerce_json_array({"item": ["a", "b"]}) == ["a", "b"]

    def test_array_item_wrapper_scalar(self) -> None:
        assert coerce_json_array({"item": "aiohttp"}) == ["aiohttp"]

    def test_array_empty_string_to_empty_list(self) -> None:
        assert coerce_json_array("") == []
        assert coerce_json_array(None) == []

    def test_array_multi_key_dict_not_normalized(self) -> None:
        assert coerce_json_array({"CHANGES.rst": ""}) == {"CHANGES.rst": ""}

    def test_object_item_wrapper_unwrapped(self) -> None:
        inner = {"k": 1}
        assert coerce_json_object({"item": inner}) is inner

    def test_object_wrapper_with_non_dict_inner_kept(self) -> None:
        # object 字段的 {"item": "x"} 内层非 dict——不强行归一化
        assert coerce_json_object({"item": "x"}) == {"item": "x"}

    def test_json_string_parsing_unchanged(self) -> None:
        assert coerce_json_array('["a"]') == ["a"]
        assert coerce_json_object('{"a": 1}') == {"a": 1}


# ── schema 驱动整形 ─────────────────────────────────────────────────────


class TestNormalizeAgainstSchema:
    def test_record_poc_result_real_pathology(self) -> None:
        schema = RecordPocResultArgs.model_json_schema()
        args = {
            "source_finding_id": "c-1",
            "status": "confirmed",
            "exploit_script_path": "tasks/poc/x/exploit.py",
            "reasoning": "r",
            "evidence": {
                "trigger_output": "out",
                "success_markers": {"item": ["200 OK"]},
                "environment_state": "state",
                "screenshots": "",
            },
            "environment": {
                "software_versions": {"item": [{"component": "go", "version": "1.21"}]},
                "dependency_chain": {"item": ["a", "b"]},
                "reproduction_steps": {"item": ["step1"]},
            },
        }
        normalized, fixed = normalize_args_against_schema(args, schema)
        parsed = RecordPocResultArgs.model_validate(normalized)
        assert parsed.evidence is not None and parsed.evidence.success_markers == ["200 OK"]
        assert parsed.evidence.screenshots == []
        assert parsed.environment is not None
        assert parsed.environment.software_versions[0].component == "go"
        assert parsed.environment.reproduction_steps == ["step1"]
        assert fixed == 5

    def test_batch_shell_nested_wrapper(self) -> None:
        """嵌套 $ref 递归：commands[].args（BatchShellCommand.args）被包裹。"""
        schema = BatchShellArgs.model_json_schema()
        args = {
            "commands": [
                {"command": "rg", "args": {"item": "pattern"}},
                {"command": "ls", "args": {"items": ["a", "b"]}},
            ]
        }
        normalized, _ = normalize_args_against_schema(args, schema)
        parsed = BatchShellArgs.model_validate(normalized)
        assert parsed.commands[0].args == ["pattern"]
        assert parsed.commands[1].args == ["a", "b"]

    def test_legitimate_item_field_not_unwrapped(self) -> None:
        """类型感知：真有 item 字段的工具不被误伤。"""

        class HasItemField(BaseModel):
            model_config = ConfigDict(extra="forbid")

            item: str
            tags: list[str] = Field(default_factory=list)

        schema = HasItemField.model_json_schema()
        args = {"item": "keep-me", "tags": {"item": ["t"]}}
        normalized, fixed = normalize_args_against_schema(args, schema)
        parsed = HasItemField.model_validate(normalized)
        assert parsed.item == "keep-me"
        assert parsed.tags == ["t"]
        assert fixed == 1

    def test_optional_none_passthrough(self) -> None:
        """Optional 字段的 None 放行（anyOf null 分支），不整形。"""
        schema = RecordPocResultArgs.model_json_schema()
        args = {
            "source_finding_id": "c-1",
            "status": "inconclusive",
            "exploit_script_path": "p",
            "reasoning": "r",
            "evidence": None,
            "failure_reason": "fr",
        }
        normalized, fixed = normalize_args_against_schema(args, schema)
        parsed = RecordPocResultArgs.model_validate(normalized)
        assert parsed.evidence is None
        assert fixed == 0

    def test_clean_args_untouched(self) -> None:
        schema = BatchShellArgs.model_json_schema()
        args = {"commands": [{"command": "rg", "args": ["a"]}]}
        normalized, fixed = normalize_args_against_schema(args, schema)
        assert normalized == args
        assert fixed == 0

    def test_record_finding_six_dim_optional(self) -> None:
        args = {
            "id": "af-001",
            "type": "CRLF_INJECTION",
            "file": "aiohttp/multipart.py",
            "line": 85,
            "severity": "high",
            "reachability_reasoning": "part headers 拼接进 content-type 未过滤 CR/LF",
            "code_snippets": [
                {"role": "sink", "file": "aiohttp/multipart.py", "line": 85, "text": "..."}
            ],
            "trace": [{"step": 1, "tool": "read_file", "summary": "read multipart"}],
            "confidence": 0.85,
        }
        parsed = RecordFindingArgs.model_validate(args)
        assert parsed.violates_threat_model is None  # 未评估 ≠ 判定为否
        assert parsed.exaggerated_impact is None
        # 显式填写时照常接受
        full = {**args, "violates_threat_model": False, "input_not_controllable": False}
        assert RecordFindingArgs.model_validate(full).violates_threat_model is False


# ── run_tool 集成（带病态入参的完整链路） ───────────────────────────────


class _EchoConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    script_path: str


class _EchoArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tags: list[str] = Field(default_factory=list)


class TestRunToolNormalization:
    def _executor(self, tmp_path: Path) -> PluginExecutor:
        class _FakeRecord:
            def start_plugin(self, *, stage_id, plugin_id, plugin_kind, input_data):
                return PluginAttempt(
                    stage_id=stage_id,
                    plugin_id=plugin_id,
                    plugin_kind=plugin_kind,
                    number=1,
                    root=tmp_path,
                    started_at=datetime.now(UTC).isoformat(),
                )

            def complete_plugin(self, attempt, output, metrics) -> None: ...

            def fail_plugin(self, attempt, error) -> None: ...

        async def handler(context, config, args):
            return PluginExecution(output={"tags": args.tags}, updates={}, metrics={})

        registry = PluginRegistry()
        registry.register(
            PluginDefinition(
                id="echo",
                kind="agent_tool",
                config_model=_EchoConfig,
                handler=handler,
                args_model=_EchoArgs,
                tool_description="echo tags",
            )
        )
        return PluginExecutor(
            registry=registry,
            record=_FakeRecord(),  # type: ignore[arg-type]
            target_path=tmp_path,
            temporary_root=tmp_path,
            models=None,
        )

    def test_pathological_args_pass_through_run_tool(self, tmp_path: Path) -> None:
        executor = self._executor(tmp_path)
        plugin = PluginConfig(id="echo", enabled=True, config={"script_path": "x"})
        execution = asyncio.run(
            executor.run_tool(
                stage_id="s",
                plugin=plugin,
                working_path=tmp_path,
                args={"tags": {"item": ["a"]}},
            )
        )
        assert execution.output == {"tags": ["a"]}


# ── gen_evidence 脚本路径多基准解析 ─────────────────


class TestResolveScript:
    def test_absolute_path_direct(self, tmp_path: Path) -> None:
        script = tmp_path / "s.sh"
        script.write_text("#!/bin/sh\n")
        assert _resolve_script(str(script)) == script

    def test_relative_from_cwd(self, tmp_path: Path, monkeypatch) -> None:
        script = tmp_path / "rel.sh"
        script.write_text("#!/bin/sh\n")
        monkeypatch.chdir(tmp_path)
        assert _resolve_script("rel.sh") == script

    def test_fallback_to_package_root(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.chdir(tmp_path)
        resolved = _resolve_script("src/vulnscan/gen_evidence.sh")
        assert resolved.is_file()
        assert resolved.name == "gen_evidence.sh"

    def test_missing_everywhere_raises(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.chdir(tmp_path)
        import pytest

        with pytest.raises(FileNotFoundError):
            _resolve_script("no-such-script-xyz.sh")
