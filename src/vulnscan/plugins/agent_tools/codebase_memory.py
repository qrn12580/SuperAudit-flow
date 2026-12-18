"""codebase_memory agent_tool：经 CLI 查询 codebase-memory-mcp 知识图谱。

15 个查询工具收敛为一个插件，Args 的 ``tool`` 字段分发到对应 CLI 子命令。零新依赖：仅用标准库 subprocess。
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.runtime import PluginContext, PluginExecution

# codebase-memory-mcp 支持的只读查询子命令（index/delete 在 prepare 由 indexer 负责）。
SUPPORTED_TOOLS: frozenset[str] = frozenset(
    {
        "search_graph",
        "trace_path",
        "detect_changes",
        "query_graph",
        "get_graph_schema",
        "get_code_snippet",
        "get_architecture",
        "search_code",
        "list_projects",
        "index_status",
    }
)

_MAX_RESULT = 60000


class CodebaseMemoryConfig(BaseModel):
    """部署参数：二进制路径、project 名与单次查询超时。"""

    model_config = ConfigDict(extra="forbid")

    binary_path: str
    project_name: str
    timeout_seconds: int = Field(gt=0)


class CodebaseMemoryArgs(BaseModel):
    """LLM 调用入参：查询工具名与参数对象。"""

    model_config = ConfigDict(extra="forbid")

    tool: str
    params: dict[str, Any] = Field(default_factory=dict)


async def run_codebase_memory(
    _context: PluginContext, config: CodebaseMemoryConfig, args: CodebaseMemoryArgs
) -> PluginExecution:
    """subprocess 调 '<binary> cli <tool> <json>'，解析 stdout JSON。

    自动注入 project_name（LLM 未显式传时）；非只读工具或缺二进制必抛异常。
    """

    if args.tool not in SUPPORTED_TOOLS:
        raise ValueError(
            f"codebase_memory 不支持工具 {args.tool!r}；仅只读查询，"
            f"索引由 prepare 的 codebase_memory_indexer 负责"
        )
    binary = os.path.expanduser(config.binary_path)
    params = dict(args.params)
    params.setdefault("project", config.project_name)
    payload = json.dumps(params, ensure_ascii=False)
    try:
        process = await asyncio.create_subprocess_exec(
            binary,
            "cli",
            "--json",
            args.tool,
            payload,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        raise RuntimeError(f"codebase-memory-mcp 启动失败: {exc}") from exc
    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            process.communicate(), timeout=config.timeout_seconds
        )
    except TimeoutError:
        process.kill()
        await process.communicate()
        raise RuntimeError(f"codebase-memory-mcp 查询超时({config.timeout_seconds}s)")
    except asyncio.CancelledError:
        process.kill()
        await process.communicate()
        raise
    stdout = stdout_b.decode(errors="replace")
    stderr = stderr_b.decode(errors="replace")
    code = process.returncode or 0
    if code != 0:
        raise RuntimeError(
            f"codebase-memory-mcp {args.tool} 退出码 {code}: {stderr.strip()[:1000]}"
        )
    try:
        data = json.loads(stdout) if stdout.strip() else {}
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"codebase-memory-mcp 返回非 JSON: {exc}") from exc
    if isinstance(data, dict) and data.get("isError"):
        raise RuntimeError(f"codebase-memory-mcp {args.tool} 返回错误: {str(data)[:500]}")
    # cbm --json 返回 MCP content 格式（{content:[{type:text,text:...}], structuredContent}），
    # 提取 text 作为架构/查询结果描述文本（cbm 已不再返回结构化 JSON 字段）。
    text = ""
    content = data.get("content") if isinstance(data, dict) else None
    if isinstance(content, list) and content and isinstance(content[0], dict):
        text = content[0].get("text", "")
    elif isinstance(data.get("structuredContent"), dict):
        text = data["structuredContent"].get("text", "")
    result = {"text": text}
    output = {
        "tool": args.tool,
        "params": params,
        "result": result,
    }
    return PluginExecution(
        output=output, updates={}, metrics={"exit_code": code, "result_len": len(stdout)}
    )
