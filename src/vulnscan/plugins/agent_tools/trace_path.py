"""trace_path agent_tool：独立的 source→sink 调用链追踪工具。

从 codebase_memory 拆出，给 LLM 一个专属工具（function_name 是显式必填参数， 不再埋在 codebase_memory 的泛型
params 里），提升 trace_path 采纳度。调 codebase-memory-mcp 的 trace_path 子命令，返回调用链 + 参数流 +
风险分级。
"""

from __future__ import annotations

import json
import os
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.runtime import PluginContext, PluginExecution

_MAX_RESULT = 60000


class TracePathConfig(BaseModel):
    """部署参数：二进制路径、project 名与查询超时（与 codebase_memory 共享）。"""

    model_config = ConfigDict(extra="forbid")

    binary_path: str
    project_name: str
    timeout_seconds: int = Field(gt=0)


class TracePathArgs(BaseModel):
    """LLM 调用入参：函数名（必填）+ 追踪模式。

    function_name 从 rg/grep 的 file:line 附近读出（函数定义行的方法名/函数名）。
    """

    model_config = ConfigDict(extra="forbid")

    function_name: str
    mode: Literal["data_flow", "calls", "cross_service"] = "data_flow"
    direction: Literal["callers", "callees", "both"] = "both"
    depth: int = Field(default=5, ge=1, le=20)
    risk_labels: bool = True


async def run_trace_path(
    _context: PluginContext, config: TracePathConfig, args: TracePathArgs
) -> PluginExecution:
    """调 '<binary> cli --json trace_path --function-name ... --project ...'，解析 MCP
    content。
    """

    binary = os.path.expanduser(config.binary_path)
    payload = json.dumps(
        {
            "function-name": args.function_name,
            "project": config.project_name,
            "mode": args.mode,
            "direction": args.direction,
            "depth": args.depth,
            "risk-labels": args.risk_labels,
        },
        ensure_ascii=False,
    )
    try:
        import asyncio

        process = await asyncio.create_subprocess_exec(
            binary,
            "cli",
            "--json",
            "trace_path",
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
        raise RuntimeError(f"trace_path 查询超时({config.timeout_seconds}s)")
    except asyncio.CancelledError:
        process.kill()
        await process.communicate()
        raise
    stdout = stdout_b.decode(errors="replace")
    code = process.returncode or 0
    if code != 0:
        stderr_text = stderr_b.decode(errors="replace")
        raise RuntimeError(f"trace_path 退出码 {code}: {stderr_text.strip()[:800]}")
    try:
        data = json.loads(stdout) if stdout.strip() else {}
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"trace_path 返回非 JSON: {exc}") from exc
    if isinstance(data, dict) and data.get("isError"):
        raise RuntimeError(f"trace_path 返回错误: {str(data)[:500]}")
    text = ""
    content = data.get("content") if isinstance(data, dict) else None
    if isinstance(content, list) and content and isinstance(content[0], dict):
        text = content[0].get("text", "")
    elif isinstance(data.get("structuredContent"), dict):
        text = data["structuredContent"].get("text", "")
    result = {
        "function_name": args.function_name,
        "mode": args.mode,
        "direction": args.direction,
        "text": text[:_MAX_RESULT],
    }
    return PluginExecution(
        output=result,
        updates={},
        metrics={"text_len": len(text)},
    )
