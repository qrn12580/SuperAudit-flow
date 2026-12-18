"""read_file agent_tool：读取工作副本内文件片段。"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.runtime import PluginContext, PluginExecution


class ReadFileConfig(BaseModel):
    """部署参数：单次读取的硬上限行数。

    无论 LLM 是否传 start_line/end_line，单次最多返回 preview_lines 行。超出则截断并返回 next_start_line，由
    LLM 分页续读；这是结构性 token 兜底， 不依赖 LLM 自觉传范围——根因恰是 LLM 不遵从 prompt 指引。
    """

    model_config = ConfigDict(extra="forbid")

    preview_lines: int = Field(gt=0)


class ReadFileArgs(BaseModel):
    """LLM 调用入参：文件相对路径与可选行号区间。"""

    model_config = ConfigDict(extra="forbid")

    path: str
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)


async def run_read_file(
    _context: PluginContext, _config: ReadFileConfig, args: ReadFileArgs
) -> PluginExecution:
    """读取 working_path 内文件；路径逃逸或文件缺失必抛异常。

    hard-cap：实际返回行数 = min(请求范围, preview_lines)。超出时 truncated=true， 返回
    next_start_line 供 LLM 分页续读。文件不超过 preview_lines 则全返回（无摩擦）。
    """

    base = Path(_context.working_path)
    target = (base / args.path).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"read_file 路径逃逸 working_path: {args.path}") from exc
    if not target.is_file():
        raise FileNotFoundError(f"文件不存在: {args.path}")
    text = target.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    total = len(lines)
    # start_line 缺省为 1（1-based）；requested_end 是请求的最后一行（1-based，含）。
    start = max(0, min((args.start_line or 1) - 1, total))
    requested_end = args.end_line if args.end_line is not None else total
    requested_end = max(start + 1, min(requested_end, total))
    # hard-cap：单次最多 preview_lines 行，无论 end_line 传多大。
    actual_end = min(requested_end, start + _config.preview_lines)
    snippet = "\n".join(lines[start:actual_end])
    truncated = actual_end < requested_end
    output: dict = {
        "path": args.path,
        "start_line": start + 1,
        "end_line": actual_end,
        "total_lines": total,
        "content": snippet,
    }
    if truncated:
        output["truncated"] = True
        output["next_start_line"] = actual_end + 1
        output["hint"] = (
            f"文件共 {total} 行，已返回第 {start + 1}-{actual_end} 行（上限 "
            f"{_config.preview_lines} 行/次）。续读请传 start_line={actual_end + 1}；"
            f"定位具体行号请用 search_code。"
        )
    return PluginExecution(output=output, updates={}, metrics={"line_count": actual_end - start})
