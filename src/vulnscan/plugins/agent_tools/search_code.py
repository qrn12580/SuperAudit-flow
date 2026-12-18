"""search_code agent_tool：结构化内容搜索，返回 file:line:content 命中列表。

解决 agent 经 run_shell 跑 grep 后需自行解析纯文本输出的问题。本工具内部调用 grep -rn，返回结构化 [{file, line,
content}]，让 LLM 可直接拿 file+line 调 read_file（按行读片段）或 trace_path（追调用链），消除解析步骤与
file:line 丢失风险。用 grep（而非 rg）因其更通用、总在 PATH 中（同 _probe_sink_distribution 的约定）。
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.runtime import PluginContext, PluginExecution

# 单行命中内容截断阈值，防止压缩/巨型行撑爆 agent context window。
_MAX_CONTENT = 500


class SearchCodeConfig(BaseModel):
    """部署参数：单次搜索超时。"""

    model_config = ConfigDict(extra="forbid")

    timeout_seconds: int = Field(gt=0)


class SearchCodeArgs(BaseModel):
    """LLM 调用入参：模式 + 范围限定 + 结果上限。"""

    model_config = ConfigDict(extra="forbid")

    pattern: str
    path: str | None = None
    include: list[str] | None = None
    mode: Literal["regex", "fixed"] = "regex"
    case_insensitive: bool = False
    max_results: int = Field(default=50, ge=1, le=500)


async def run_search_code(
    context: PluginContext, config: SearchCodeConfig, args: SearchCodeArgs
) -> PluginExecution:
    """grep -rn 结构化搜索；路径逃逸/缺路径/超时/grep 真错误必抛异常。

    grep 退出码：0=有命中，1=无命中（非错误，返回空 matches），>1=真错误。用 -m {max_results+1} 让 grep 在拿到上限+1
    条后停止，据此精确判定是否截断。
    """

    base = Path(context.working_path)
    # 解析搜索根：缺省为工作副本根，否则校验不逃逸。
    if args.path:
        search_root = (base / args.path).resolve()
        try:
            search_root.relative_to(base)
        except ValueError as exc:
            raise ValueError(f"search_code 路径逃逸 working_path: {args.path}") from exc
        if not search_root.exists():
            raise FileNotFoundError(f"搜索路径不存在: {args.path}")
    else:
        search_root = base

    # 构造 grep 参数：-rn 递归带行号，-I 跳过二进制，--color=never 去 ANSI。
    grep_args: list[str] = ["-rn", "-I", "--color=never"]
    if args.case_insensitive:
        grep_args.append("-i")
    grep_args.append("-F" if args.mode == "fixed" else "-E")
    for glob in args.include or []:
        grep_args.append(f"--include={glob}")
    # -m 让 grep 在 max_results+1 条后停止，精确判定截断（取到 +1 说明还有更多）。
    grep_args.extend(["-m", str(args.max_results + 1)])
    # -e 显式标记模式，兼容以 '-' 开头的 pattern。
    grep_args.extend(["-e", args.pattern])
    grep_args.append(str(search_root))

    try:
        process = await asyncio.create_subprocess_exec(
            "grep",
            *grep_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        raise RuntimeError(f"grep 启动失败: {exc}") from exc
    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            process.communicate(), timeout=config.timeout_seconds
        )
    except TimeoutError:
        process.kill()
        await process.communicate()
        raise RuntimeError(f"search_code 搜索超时({config.timeout_seconds}s)")
    except asyncio.CancelledError:
        process.kill()
        await process.communicate()
        raise

    code = process.returncode or 0
    # grep 退出码 1 = 无命中，不是错误。
    if code > 1:
        stderr = stderr_b.decode(errors="replace")
        raise RuntimeError(f"grep 退出码 {code}: {stderr.strip()[:800]}")

    stdout = stdout_b.decode(errors="replace")
    raw_lines = [ln for ln in stdout.split("\n") if ln.strip()]
    truncated = len(raw_lines) > args.max_results
    display = raw_lines[: args.max_results]

    matches: list[dict] = []
    base_resolved = base.resolve()
    for raw in display:
        # grep -rn 输出：<file>:<line>:<content>；文件名/内容可含冒号，故只切前两段。
        parts = raw.split(":", 2)
        if len(parts) < 3:
            continue
        file_str, line_str, content = parts
        try:
            line_no = int(line_str)
        except ValueError:
            continue
        # 归一化为相对工作副本的路径，方便直接喂给 read_file。
        try:
            file_rel = str(Path(file_str).resolve().relative_to(base_resolved))
        except ValueError:
            file_rel = file_str
        if len(content) > _MAX_CONTENT:
            content = content[:_MAX_CONTENT] + "…"
        matches.append({"file": file_rel, "line": line_no, "content": content})

    output = {
        "pattern": args.pattern,
        "mode": args.mode,
        "path": args.path,
        "include": args.include,
        "case_insensitive": args.case_insensitive,
        "matches": matches,
        "returned": len(matches),
        "truncated": truncated,
    }
    return PluginExecution(
        output=output,
        updates={},
        metrics={
            "exit_code": code,
            "matches_returned": len(matches),
            "truncated": int(truncated),
        },
    )
