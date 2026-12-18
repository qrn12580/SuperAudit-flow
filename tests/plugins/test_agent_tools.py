"""agent_tool 插件单元测试：Config/Args 校验、沙箱边界、证据完整性。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from vulnscan.plugins.agent_tools.read_file import (
    ReadFileArgs,
    ReadFileConfig,
    run_read_file,
)
from vulnscan.plugins.agent_tools.search_code import (
    SearchCodeArgs,
    SearchCodeConfig,
    run_search_code,
)
from vulnscan.plugins.agent_tools.run_shell import (
    RunShellArgs,
    RunShellConfig,
    run_run_shell,
)
from vulnscan.plugins.agent_tools.record_finding import (
    CodeSnippet,
    RecordFindingArgs,
    RecordFindingConfig,
    TraceStep,
    run_record_finding,
)
from vulnscan.plugins.agent_tools.record_audit_verdict import (
    RecordAuditVerdictArgs,
    RecordAuditVerdictConfig,
    run_record_audit_verdict,
)
from vulnscan.plugins.agent_tools.write_file import (
    WriteFileArgs,
    WriteFileConfig,
    run_write_file,
)
from vulnscan.plugins.agent_tools.skill_loader import (
    SkillLoaderArgs,
    SkillLoaderConfig,
    run_skill_loader,
)
from vulnscan.plugins.agent_tools.codebase_memory import (
    CodebaseMemoryArgs,
    CodebaseMemoryConfig,
    run_codebase_memory,
)
from vulnscan.plugins.runtime import PluginContext


def _ctx(working_path: Path) -> PluginContext:
    return PluginContext(
        stage_id="autofind",
        target_path=working_path,
        working_path=working_path,
        temporary_root=working_path,
        attempt_root=working_path,
        models=None,
        input_data={},
    )


# ── read_file ──────────────────────────────────────────────────────────────


def test_read_file_reads_line_range(tmp_path: Path) -> None:
    (tmp_path / "foo.txt").write_text("line1\nline2\nline3\nline4\n", encoding="utf-8")
    result = asyncio.run(
        run_read_file(
            _ctx(tmp_path),
            ReadFileConfig(preview_lines=200),
            ReadFileArgs(path="foo.txt", start_line=2, end_line=3),
        )
    )
    assert result.output["content"] == "line2\nline3"
    assert result.output["total_lines"] == 4


def test_read_file_rejects_path_traversal(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="逃逸"):
        asyncio.run(
            run_read_file(
                _ctx(tmp_path),
                ReadFileConfig(preview_lines=200),
                ReadFileArgs(path="../../etc/passwd"),
            )
        )


def test_read_file_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        asyncio.run(
            run_read_file(
                _ctx(tmp_path), ReadFileConfig(preview_lines=200), ReadFileArgs(path="nope")
            )
        )


# ── run_shell ──────────────────────────────────────────────────────────────


def test_run_shell_executes_whitelisted(tmp_path: Path) -> None:
    result = asyncio.run(
        run_run_shell(
            _ctx(tmp_path),
            RunShellConfig(allowed_commands=["echo"], timeout_seconds=5),
            RunShellArgs(command="echo", args=["hello"]),
        )
    )
    assert result.output["exit_code"] == 0
    assert "hello" in result.output["stdout"]


def test_run_shell_rejects_non_whitelist(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="白名单"):
        asyncio.run(
            run_run_shell(
                _ctx(tmp_path),
                RunShellConfig(allowed_commands=["echo"], timeout_seconds=5),
                RunShellArgs(command="rm"),
            )
        )


def test_run_shell_tail_output_truncated_tighter(tmp_path: Path) -> None:
    """轮询命令（tail）输出按 4K 独立收紧：轮询只关心尾部。"""

    from vulnscan.plugins.agent_tools.run_shell import _MAX_POLL_STDOUT, _MAX_STDOUT

    big = tmp_path / "job.log"
    big.write_text("x" * 30000, encoding="utf-8")
    result = asyncio.run(
        run_run_shell(
            _ctx(tmp_path),
            RunShellConfig(allowed_commands=["tail"], timeout_seconds=10),
            RunShellArgs(command="tail", args=["-c", "30000", str(big)]),
        )
    )
    assert len(result.output["stdout"]) <= _MAX_POLL_STDOUT
    assert _MAX_POLL_STDOUT < _MAX_STDOUT


def test_run_shell_cat_output_keeps_wide_limit(tmp_path: Path) -> None:
    """非轮询前台命令维持 20K 截断——探索期需要完整输出。"""

    big = tmp_path / "big.txt"
    big.write_text("y" * 30000, encoding="utf-8")
    result = asyncio.run(
        run_run_shell(
            _ctx(tmp_path),
            RunShellConfig(allowed_commands=["cat"], timeout_seconds=10),
            RunShellArgs(command="cat", args=[str(big)]),
        )
    )
    assert len(result.output["stdout"]) == 20000


def test_run_shell_background_returns_job_and_writes_log(tmp_path: Path) -> None:
    result = asyncio.run(
        run_run_shell(
            _ctx(tmp_path),
            RunShellConfig(allowed_commands=["bash"], timeout_seconds=5),
            RunShellArgs(
                command="bash",
                args=["-c", "echo bg-start; sleep 0.3; echo bg-done"],
                background=True,
            ),
        )
    )
    output = result.output
    assert output["mode"] == "background"
    assert output["job_id"] and output["pid"]
    log_path = tmp_path / output["log_path"]
    # 启动即返回；稍后日志应含完整输出（脱离进程组的后台任务独立于本函数）
    import time

    for _ in range(40):
        if log_path.exists() and b"bg-done" in log_path.read_bytes():
            break
        time.sleep(0.05)
    content = log_path.read_text()
    assert "bg-start" in content
    assert "bg-done" in content


def test_run_shell_env_override(tmp_path: Path) -> None:
    result = asyncio.run(
        run_run_shell(
            _ctx(tmp_path),
            RunShellConfig(allowed_commands=["bash"], timeout_seconds=5),
            RunShellArgs(
                command="bash",
                args=["-c", "echo $ADR55_MARKER"],
                env={"ADR55_MARKER": "present"},
            ),
        )
    )
    assert result.output["exit_code"] == 0
    assert "present" in result.output["stdout"]


# ── write_file ─────────────────────────────────────────────────────────────


def test_write_file_respects_allowed_dirs(tmp_path: Path) -> None:
    (tmp_path / "out").mkdir()
    asyncio.run(
        run_write_file(
            _ctx(tmp_path),
            WriteFileConfig(allowed_write_dirs=["out"]),
            WriteFileArgs(path="out/a.txt", content="data"),
        )
    )
    assert (tmp_path / "out" / "a.txt").read_text(encoding="utf-8") == "data"


def test_write_file_rejects_outside_allowed(tmp_path: Path) -> None:
    (tmp_path / "out").mkdir()
    with pytest.raises(ValueError, match="允许目录"):
        asyncio.run(
            run_write_file(
                _ctx(tmp_path),
                WriteFileConfig(allowed_write_dirs=["out"]),
                WriteFileArgs(path="evil.txt", content="x"),
            )
        )


def test_write_file_rejects_empty_allowed_dirs(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="允许目录"):
        asyncio.run(
            run_write_file(
                _ctx(tmp_path),
                WriteFileConfig(allowed_write_dirs=[]),
                WriteFileArgs(path="a.txt", content="x"),
            )
        )


# ── skill_loader ───────────────────────────────────────────────────────────


def test_skill_loader_reads(tmp_path: Path) -> None:
    (tmp_path / "data_flow.md").write_text("methodology body", encoding="utf-8")
    result = asyncio.run(
        run_skill_loader(
            _ctx(tmp_path),
            SkillLoaderConfig(skill_dir=str(tmp_path)),
            SkillLoaderArgs(skill_name="data_flow"),
        )
    )
    assert result.output["content"] == "methodology body"


def test_skill_loader_rejects_traversal(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="逃逸"):
        asyncio.run(
            run_skill_loader(
                _ctx(tmp_path),
                SkillLoaderConfig(skill_dir=str(tmp_path)),
                SkillLoaderArgs(skill_name="../../secret"),
            )
        )


# ── codebase_memory ────────────────────────────────────────────────────────


def test_codebase_memory_rejects_write_tool(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="不支持工具"):
        asyncio.run(
            run_codebase_memory(
                _ctx(tmp_path),
                CodebaseMemoryConfig(
                    binary_path="/nonexistent", project_name="p", timeout_seconds=5
                ),
                CodebaseMemoryArgs(tool="index_repository"),
            )
        )


# ── record_finding ─────────────────────────────────────────────────────────


def _finding_args(
    *,
    roles: list[str] | None = None,
    trace_count: int = 1,
    **overrides: object,
) -> RecordFindingArgs:
    roles = roles if roles is not None else ["source", "sink"]
    snippets = [
        CodeSnippet(role=role, file="a.java", line=i, text="x")
        for i, role in enumerate(roles, start=1)
    ]
    defaults: dict[str, object] = {
        "id": "af-1",
        "type": "rce",
        "file": "a.java",
        "line": 9,
        "severity": "high",
        "reachability_reasoning": "request → exec",
        "code_snippets": snippets,
        "trace": [
            TraceStep(step=i, tool="read_file", summary="s") for i in range(1, trace_count + 1)
        ],
        "confidence": 0.8,
        "violates_threat_model": False,
        "requires_non_default_config": False,
        "input_not_controllable": False,
        "implicit_protection": False,
        "exaggerated_impact": False,
        "strong_precondition": False,
    }
    defaults.update(overrides)
    return RecordFindingArgs(**defaults)  # type: ignore[arg-type]


def test_record_finding_accepts_complete_evidence(tmp_path: Path) -> None:
    result = asyncio.run(run_record_finding(_ctx(tmp_path), RecordFindingConfig(), _finding_args()))
    assert result.output["recorded"] is True
    assert result.output["result"]["type"] == "rce"


def test_record_finding_accepts_non_dataflow_roles(tmp_path: Path) -> None:
    """访问控制等缺失型漏洞可使用 endpoint/expected_guard 等 role，不要求 source/sink。"""

    result = asyncio.run(
        run_record_finding(
            _ctx(tmp_path),
            RecordFindingConfig(),
            _finding_args(roles=["endpoint", "expected_guard"]),
        )
    )
    assert result.output["recorded"] is True


def test_record_finding_args_rejects_empty_trace(tmp_path: Path) -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        RecordFindingArgs(
            id="af-1",
            type="rce",
            file="a.java",
            line=9,
            severity="high",
            reachability_reasoning="r",
            code_snippets=[CodeSnippet(role="source", file="a", line=1, text="x")],
            trace=[],
        )


# ── 威胁模型受理范围：scope_reasoning 可选收存 ────────


def test_record_finding_accepts_missing_scope_reasoning(tmp_path: Path) -> None:
    """缺 scope_reasoning 直接接收——探索期不做受理范围裁决。"""

    args = _finding_args()
    assert args.scope_reasoning is None
    result = asyncio.run(run_record_finding(_ctx(tmp_path), RecordFindingConfig(), args))
    assert result.output["recorded"] is True
    assert result.output["result"]["scope_reasoning"] is None


def test_record_finding_scope_reasoning_accepted_and_recorded(tmp_path: Path) -> None:
    """附 scope_reasoning 的 claim 通过且进入 finding 产物（报告可审计）。"""

    args = RecordFindingArgs(
        **_finding_args().model_dump(exclude={"scope_reasoning"}),
        scope_reasoning="免责只覆盖直接拼接 API，本 finding 走渲染器内部路径",
    )
    result = asyncio.run(run_record_finding(_ctx(tmp_path), RecordFindingConfig(), args))
    assert result.output["recorded"] is True
    assert "渲染器内部路径" in result.output["result"]["scope_reasoning"]


# ── 宽容解析：str→JSON 自动解析 + 直白报错 ────────────────


def test_record_finding_coerces_stringified_arrays(tmp_path: Path) -> None:
    """code_snippets/trace 传 JSON 字符串（模型序列化习惯）时自动解析为 list。"""

    base = _finding_args()
    args = RecordFindingArgs.model_validate(
        {
            **base.model_dump(),
            "code_snippets": json.dumps(
                [s.model_dump() for s in base.code_snippets], ensure_ascii=False
            ),
            "trace": json.dumps([t.model_dump() for t in base.trace], ensure_ascii=False),
        }
    )
    assert [s.role for s in args.code_snippets] == ["source", "sink"]
    assert args.trace[0].tool == "read_file"
    result = asyncio.run(run_record_finding(_ctx(tmp_path), RecordFindingConfig(), args))
    assert result.output["recorded"] is True


# ── search_code ────────────────────────────────────────────────────────────

_CFG = SearchCodeConfig(timeout_seconds=15)


def test_search_code_regex_finds_matches(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text("const x = exec(input);\nconst y = 1;\n", encoding="utf-8")
    result = asyncio.run(
        run_search_code(
            _ctx(tmp_path),
            _CFG,
            SearchCodeArgs(pattern=r"exec\(", mode="regex"),
        )
    )
    assert result.output["returned"] == 1
    m = result.output["matches"][0]
    assert m["file"] == "a.js"
    assert m["line"] == 1
    assert "exec(input)" in m["content"]
    assert result.output["truncated"] is False


def test_search_code_fixed_mode_treats_pattern_as_literal(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text("foo(x)\nexec(bar)\n", encoding="utf-8")
    # 'exec(' 含正则元字符 '('，fixed 模式应按字面量匹配。
    result = asyncio.run(
        run_search_code(_ctx(tmp_path), _CFG, SearchCodeArgs(pattern="exec(", mode="fixed"))
    )
    assert result.output["returned"] == 1
    assert result.output["matches"][0]["line"] == 2


def test_search_code_case_insensitive(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("Password = 'x'\nPASSWORD = 'y'\n", encoding="utf-8")
    result = asyncio.run(
        run_search_code(
            _ctx(tmp_path),
            _CFG,
            SearchCodeArgs(pattern="password", case_insensitive=True),
        )
    )
    assert result.output["returned"] == 2


def test_search_code_include_filter(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text("exec(x)\n", encoding="utf-8")
    (tmp_path / "b.txt").write_text("exec(x)\n", encoding="utf-8")
    result = asyncio.run(
        run_search_code(
            _ctx(tmp_path),
            _CFG,
            SearchCodeArgs(pattern="exec", include=["*.js"]),
        )
    )
    files = {m["file"] for m in result.output["matches"]}
    assert files == {"a.js"}


def test_search_code_path_subdir(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.js").write_text("exec(x)\n", encoding="utf-8")
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "b.js").write_text("exec(x)\n", encoding="utf-8")
    result = asyncio.run(
        run_search_code(_ctx(tmp_path), _CFG, SearchCodeArgs(pattern="exec", path="src"))
    )
    files = {m["file"] for m in result.output["matches"]}
    assert files == {"src/a.js"}


def test_search_code_max_results_truncation(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text("hit\nhit\nhit\n", encoding="utf-8")
    result = asyncio.run(
        run_search_code(_ctx(tmp_path), _CFG, SearchCodeArgs(pattern="hit", max_results=2))
    )
    assert result.output["returned"] == 2
    assert result.output["truncated"] is True


def test_search_code_no_truncation_when_under_limit(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text("hit\nhit\n", encoding="utf-8")
    result = asyncio.run(
        run_search_code(_ctx(tmp_path), _CFG, SearchCodeArgs(pattern="hit", max_results=5))
    )
    assert result.output["returned"] == 2
    assert result.output["truncated"] is False


def test_search_code_no_matches_returns_empty(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text("nothing here\n", encoding="utf-8")
    result = asyncio.run(run_search_code(_ctx(tmp_path), _CFG, SearchCodeArgs(pattern="zzz")))
    assert result.output["matches"] == []
    assert result.output["returned"] == 0


def test_search_code_rejects_path_traversal(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="逃逸"):
        asyncio.run(
            run_search_code(
                _ctx(tmp_path),
                _CFG,
                SearchCodeArgs(pattern="x", path="../../etc"),
            )
        )


def test_search_code_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        asyncio.run(run_search_code(_ctx(tmp_path), _CFG, SearchCodeArgs(pattern="x", path="nope")))


def test_search_code_file_rel_paths_feed_read_file(tmp_path: Path) -> None:
    """search_code 返回的 file 应可直接作为 read_file 的 path 使用。"""
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "svc.js").write_text("line1\nexec(u)\nline3\n", encoding="utf-8")
    search = asyncio.run(run_search_code(_ctx(tmp_path), _CFG, SearchCodeArgs(pattern="exec")))
    hit = search.output["matches"][0]
    read = asyncio.run(
        run_read_file(
            _ctx(tmp_path),
            ReadFileConfig(preview_lines=200),
            ReadFileArgs(path=hit["file"]),
        )
    )
    assert "exec(u)" in read.output["content"]


# ── read_file hard-cap────────────────────────────────────────────


def test_read_file_hard_cap_truncates_large_file_without_range(tmp_path: Path) -> None:
    """无 start_line/end_line 且文件超 preview_lines → 截断 + next_start_line。"""
    content = "\n".join(f"line{i}" for i in range(1, 51))  # 50 行
    (tmp_path / "big.txt").write_text(content + "\n", encoding="utf-8")
    result = asyncio.run(
        run_read_file(
            _ctx(tmp_path),
            ReadFileConfig(preview_lines=10),
            ReadFileArgs(path="big.txt"),
        )
    )
    assert result.output["truncated"] is True
    assert result.output["end_line"] == 10
    assert result.output["next_start_line"] == 11
    assert result.output["total_lines"] == 50


def test_read_file_hard_cap_truncates_explicit_large_range(tmp_path: Path) -> None:
    """显式传大 end_line 仍被 hard-cap 拦截——不依赖 LLM 遵从。"""
    content = "\n".join(f"line{i}" for i in range(1, 51))
    (tmp_path / "big.txt").write_text(content + "\n", encoding="utf-8")
    result = asyncio.run(
        run_read_file(
            _ctx(tmp_path),
            ReadFileConfig(preview_lines=10),
            ReadFileArgs(path="big.txt", start_line=1, end_line=50),
        )
    )
    assert result.output["truncated"] is True
    assert result.output["end_line"] == 10
    assert result.output["next_start_line"] == 11


def test_read_file_hard_cap_allows_paging(tmp_path: Path) -> None:
    """截断后用 next_start_line 续读，能读到后续内容。"""
    content = "\n".join(f"line{i}" for i in range(1, 31))
    (tmp_path / "big.txt").write_text(content + "\n", encoding="utf-8")
    first = asyncio.run(
        run_read_file(
            _ctx(tmp_path),
            ReadFileConfig(preview_lines=10),
            ReadFileArgs(path="big.txt"),
        )
    )
    second = asyncio.run(
        run_read_file(
            _ctx(tmp_path),
            ReadFileConfig(preview_lines=10),
            ReadFileArgs(path="big.txt", start_line=first.output["next_start_line"]),
        )
    )
    assert "line11" in second.output["content"]
    assert second.output["start_line"] == 11
    assert second.output["end_line"] == 20


def test_read_file_small_file_not_truncated(tmp_path: Path) -> None:
    """文件不超过 preview_lines → 全返回，无 truncated 字段。"""
    (tmp_path / "small.txt").write_text("a\nb\nc\n", encoding="utf-8")
    result = asyncio.run(
        run_read_file(
            _ctx(tmp_path),
            ReadFileConfig(preview_lines=200),
            ReadFileArgs(path="small.txt"),
        )
    )
    assert "truncated" not in result.output
    assert result.output["end_line"] == 3


def test_read_file_explicit_small_range_honored(tmp_path: Path) -> None:
    """显式小范围（< preview_lines）完整返回，不受 hard-cap 影响。"""
    content = "\n".join(f"line{i}" for i in range(1, 51))
    (tmp_path / "big.txt").write_text(content + "\n", encoding="utf-8")
    result = asyncio.run(
        run_read_file(
            _ctx(tmp_path),
            ReadFileConfig(preview_lines=10),
            ReadFileArgs(path="big.txt", start_line=5, end_line=8),
        )
    )
    assert "truncated" not in result.output
    assert result.output["content"] == "line5\nline6\nline7\nline8"


def test_record_finding_allows_hard_exclusion_self_check_with_flag(tmp_path: Path) -> None:
    """六维①-④命中（如输入不可控）不再拒收：布尔原样封存， 供深审与科研记录消费——探索期信息最少，不做最重裁决。"""

    result = asyncio.run(
        run_record_finding(
            _ctx(tmp_path),
            RecordFindingConfig(),
            _finding_args(input_not_controllable=True),
        )
    )
    assert result.output["recorded"] is True
    assert result.output["result"]["self_check"]["input_not_controllable"] is True


def test_record_finding_allows_soft_exclusion_with_flag(tmp_path: Path) -> None:
    """⑤/⑥（危害夸大/强前提）同样原样封存。"""

    result = asyncio.run(
        run_record_finding(
            _ctx(tmp_path),
            RecordFindingConfig(),
            _finding_args(exaggerated_impact=True, confidence=0.4),
        )
    )
    assert result.output["recorded"] is True
    assert result.output["result"]["self_check"]["exaggerated_impact"] is True


def _audit_args(**overrides: object) -> dict:
    defaults: dict[str, object] = {
        "finding_id": "c-1",
        "verdict": "true_vulnerability",
        "confidence": 0.9,
        "reasoning": "链完整可达",
        "violates_threat_model": False,
        "requires_non_default_config": False,
        "input_not_controllable": False,
        "implicit_protection_breaks_chain": False,
        "exaggerated_impact": False,
        "strong_precondition": False,
        "default_config_reachable": True,
        "chain": [
            {"kind": "entry", "file": "A.java", "line": 1, "evidence": "req", "reachable": True},
            {"kind": "sink", "file": "B.java", "line": 2, "evidence": "exec", "reachable": True},
        ],
    }
    defaults.update(overrides)
    return defaults


def test_audit_verdict_accepts_coherent_true_vulnerability(tmp_path: Path) -> None:
    args = RecordAuditVerdictArgs.model_validate(_audit_args())
    result = asyncio.run(run_record_audit_verdict(_ctx(tmp_path), RecordAuditVerdictConfig(), args))
    out = result.output
    assert out["recorded"] is True
    assert out["result"]["verdict"] == "true_vulnerability"
    assert out["result"]["self_check_dimensions"]["violates_threat_model"] is False


def test_audit_verdict_accepts_true_with_dimension_hit(tmp_path: Path) -> None:

    args = RecordAuditVerdictArgs.model_validate(_audit_args(violates_threat_model=True))
    result = asyncio.run(run_record_audit_verdict(_ctx(tmp_path), RecordAuditVerdictConfig(), args))
    assert result.output["recorded"] is True
    assert result.output["result"]["verdict"] == "true_vulnerability"


def test_audit_verdict_accepts_true_with_non_default_config(tmp_path: Path) -> None:

    args = RecordAuditVerdictArgs.model_validate(
        _audit_args(requires_non_default_config=True, default_config_reachable=False)
    )
    assert args.verdict == "true_vulnerability"


def test_audit_verdict_rejects_not_exploitable_without_basis(tmp_path: Path) -> None:

    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="可指认依据"):
        RecordAuditVerdictArgs.model_validate(_audit_args(verdict="not_exploitable"))


def test_audit_verdict_accepts_not_exploitable_with_dimension_hit(
    tmp_path: Path,
) -> None:
    """not_exploitable + 六维命中 = 有据拒收，合法。"""

    args = RecordAuditVerdictArgs.model_validate(
        _audit_args(verdict="not_exploitable", input_not_controllable=True)
    )
    result = asyncio.run(run_record_audit_verdict(_ctx(tmp_path), RecordAuditVerdictConfig(), args))
    assert result.output["recorded"] is True


def test_audit_verdict_rejects_defect_without_basis(tmp_path: Path) -> None:
    """security_code_defect 同样需要可指认依据（六维命中或链断裂）。"""

    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="可指认依据"):
        RecordAuditVerdictArgs.model_validate(_audit_args(verdict="security_code_defect"))


def test_audit_verdict_accepts_defect_with_soft_exclusion(tmp_path: Path) -> None:
    args = RecordAuditVerdictArgs.model_validate(
        _audit_args(verdict="security_code_defect", exaggerated_impact=True)
    )
    result = asyncio.run(run_record_audit_verdict(_ctx(tmp_path), RecordAuditVerdictConfig(), args))
    assert result.output["recorded"] is True


def test_audit_verdict_rejects_true_with_malformed_chain(tmp_path: Path) -> None:
    """链结构约束保留：true_vulnerability 的 chain 必须以 entry 开头、sink 结尾。"""

    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="entry 开头"):
        RecordAuditVerdictArgs.model_validate(
            _audit_args(
                chain=[
                    {
                        "kind": "transfer",
                        "file": "T.java",
                        "line": 5,
                        "evidence": "prop",
                        "reachable": True,
                    },
                    {
                        "kind": "sink",
                        "file": "B.java",
                        "line": 2,
                        "evidence": "exec",
                        "reachable": True,
                    },
                ],
            )
        )


def test_audit_verdict_accepts_business_logic_guard_missing(tmp_path: Path) -> None:

    args = RecordAuditVerdictArgs.model_validate(
        _audit_args(
            chain=[
                {
                    "kind": "entry",
                    "file": "routes.ts",
                    "line": 10,
                    "evidence": "actor B request",
                    "reachable": True,
                    "resource_ref": {
                        "resource_type": "order",
                        "id_expr": "req.params.id",
                        "owner": "actor A",
                    },
                },
                {
                    "kind": "guard",
                    "file": "service.ts",
                    "line": 42,
                    "evidence": "load(id) 无 owner 校验",
                    "reachable": True,
                    "effective": "missing",
                    "invariant_ref": "INV-OWNER-READ",
                },
                {
                    "kind": "sink",
                    "file": "service.ts",
                    "line": 43,
                    "evidence": "return order",
                    "reachable": True,
                },
            ],
        )
    )
    result = asyncio.run(run_record_audit_verdict(_ctx(tmp_path), RecordAuditVerdictConfig(), args))
    out = result.output["result"]
    assert out["verdict"] == "true_vulnerability"
    guard = [n for n in out["chain"] if n["kind"] == "guard"][0]
    assert guard["effective"] == "missing"
    assert guard["invariant_ref"] == "INV-OWNER-READ"


def test_audit_verdict_rejects_guard_without_effective(tmp_path: Path) -> None:

    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="effective"):
        RecordAuditVerdictArgs.model_validate(
            _audit_args(
                chain=[
                    {
                        "kind": "entry",
                        "file": "A.java",
                        "line": 1,
                        "evidence": "req",
                        "reachable": True,
                    },
                    {
                        "kind": "guard",
                        "file": "G.java",
                        "line": 3,
                        "evidence": "check",
                        "reachable": True,
                    },
                    {
                        "kind": "sink",
                        "file": "B.java",
                        "line": 2,
                        "evidence": "exec",
                        "reachable": True,
                    },
                ],
            )
        )


def test_audit_verdict_race_requires_resource_ref(tmp_path: Path) -> None:

    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="resource_ref"):
        RecordAuditVerdictArgs.model_validate(
            _audit_args(
                chain=[
                    {
                        "kind": "entry",
                        "file": "A.java",
                        "line": 1,
                        "evidence": "redeem",
                        "reachable": True,
                    },
                    {
                        "kind": "guard",
                        "file": "G.java",
                        "line": 3,
                        "evidence": "check balance",
                        "reachable": True,
                        "effective": "missing",
                    },
                    {
                        "kind": "sink",
                        "file": "B.java",
                        "line": 2,
                        "evidence": "debit",
                        "reachable": True,
                    },
                ],
                interleaving_window={"window_evidence": "check 与 debit 间无锁"},
            )
        )


def test_agent_tool_schema_injects_whitelist_into_description() -> None:
    """run_shell/batch_shell 的 description 动态拼入阶段白名单。

    静态描述举例 ls/find/git/file/wc 曾与 poc 白名单不一致，诱导 agent 调用 被拒命令（croc 实验 poc 阶段 ls 被拒
    14 次）。注入后描述必须如实反映 该阶段 YAML 的 allowed_commands。
    """

    from vulnscan.plugins.registry import build_plugin_registry
    from vulnscan.plugins.runtime import agent_tool_schema

    registry = build_plugin_registry()
    definition = registry.resolve("run_shell")

    schema = agent_tool_schema(
        definition, {"allowed_commands": ["python", "ls", "pwd", "wc"], "timeout_seconds": 180}
    )
    desc = schema["description"]
    assert isinstance(desc, str)
    assert "python" in desc and "ls" in desc and "pwd" in desc and "wc" in desc

    # 未传 config（如旧调用路径）时描述保持静态原文，不拼白名单
    plain = agent_tool_schema(definition)
    assert "本阶段实际白名单" not in plain["description"]

    # 非 shell 类插件不受影响
    read_def = registry.resolve("read_file")
    read_schema = agent_tool_schema(read_def, {"preview_lines": 200})
    assert "本阶段实际白名单" not in read_schema["description"]
