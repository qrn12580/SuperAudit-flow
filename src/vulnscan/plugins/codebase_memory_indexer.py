"""codebase_memory_indexer tool 插件：prepare 阶段建立 codebase-memory-mcp 索引。

subprocess 调 codebase-memory-mcp 的 CLI index_repository，用 ``--name`` 指定固定 project
name（使查询端的 codebase_memory agent_tool 能用一致的 project name）。索引持久化到 cbm
全局缓存（~/.cache/codebase-memory-mcp/），属可重建大型资产， 不进入 Experiment Record。
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.runtime import PluginContext, PluginExecution


class CodebaseMemoryIndexerConfig(BaseModel):
    """索引器部署参数：二进制路径、固定 project name 与超时。"""

    model_config = ConfigDict(extra="forbid")

    binary_path: str
    project_name: str
    timeout_seconds: int = Field(gt=0)


async def run_codebase_memory_indexer(
    context: PluginContext, raw_config: BaseModel
) -> PluginExecution:
    """建立索引；通过 ``--name`` 固定 project name，解析 stdout JSON 验证成功。

    cbm 把结构化结果写到 stdout（纯 JSON），日志/hint 到 stderr。索引持久化到 cbm 全局缓存而非 repo 内的
    ``.codebase-memory/``（后者需 ``--persistence``）， 故不检查该目录，改为校验 stdout 的
    ``status=="indexed"``。
    """

    config = CodebaseMemoryIndexerConfig.model_validate(raw_config)
    binary = os.path.expanduser(config.binary_path)
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        raise RuntimeError(f"codebase-memory-mcp 二进制不可用: {binary}")
    command = [
        binary,
        "cli",
        "index_repository",
        "--repo-path",
        str(context.working_path),
        "--name",
        config.project_name,
    ]
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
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
        raise RuntimeError(f"索引超时({config.timeout_seconds}s)")
    except asyncio.CancelledError:
        process.kill()
        await process.communicate()
        raise
    stdout = stdout_b.decode(errors="replace")
    stderr = stderr_b.decode(errors="replace")
    code = process.returncode or 0
    if code != 0:
        raise RuntimeError(f"索引失败 退出码 {code}: {stderr.strip()[:1000]}")
    try:
        result: dict[str, Any] = json.loads(stdout) if stdout.strip() else {}
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"索引 stdout 非 JSON: {exc}; stdout={stdout[:300]}") from exc
    if result.get("status") != "indexed":
        raise RuntimeError(f"索引未完成 status={result.get('status')!r}: {stdout[:500]}")
    output: dict[str, Any] = {
        "indexed": True,
        "project": result.get("project", config.project_name),
        "nodes": result.get("nodes"),
        "edges": result.get("edges"),
    }
    return PluginExecution(
        output=output,
        updates={"codebase_memory_project": config.project_name},
        metrics={
            "exit_code": code,
            "nodes": int(result.get("nodes") or 0),
            "edges": int(result.get("edges") or 0),
        },
    )
