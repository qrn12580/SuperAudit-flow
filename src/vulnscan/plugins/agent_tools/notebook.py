"""notebook agent_tool：agent 工作记忆，记录已探索区域、已确认/排除的假设、漏洞证据链。

对应 opencode 的 ctx_index + ctx_search。解决两个问题： 1. message window 摘要会丢失旧探索细节 → notebook
持久化到文件，跨步骤不丢。2. 避免重复读同一文件 → 记录已检查的 sink/已排除的假设，后续可搜。

存储：working_path/.agent-notebook.json（工具自管理，不经 write_file 沙箱）。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.runtime import PluginContext, PluginExecution

_NOTEBOOK_FILE = ".agent-notebook.json"
_MAX_RESULTS = 50
_MAX_CONTENT = 2000


class NotebookConfig(BaseModel):
    """notebook 无部署参数，仍显式提供空 config。"""

    model_config = ConfigDict(extra="forbid")


class NotebookArgs(BaseModel):
    """LLM 调用入参：增/搜/列/清。"""

    model_config = ConfigDict(extra="forbid")

    action: Literal["add", "search", "list", "clear"]
    key: str | None = None
    content: str | None = None
    tags: list[str] = Field(default_factory=list)


def _load(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save(path: Path, notes: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(notes, ensure_ascii=False, indent=2), encoding="utf-8")


async def run_notebook(
    _context: PluginContext, _config: NotebookConfig, args: NotebookArgs
) -> PluginExecution:
    """在工作副本下持久化笔记，支持增/搜/列/清。"""

    path = _context.working_path / _NOTEBOOK_FILE
    notes = _load(path)

    if args.action == "add":
        if not args.key or not args.content:
            raise ValueError("notebook add 需要 key 和 content")
        entry = {
            "key": args.key,
            "content": args.content[:_MAX_CONTENT],
            "tags": args.tags,
        }
        notes.append(entry)
        _save(path, notes)
        return PluginExecution(
            output={"action": "add", "entry": entry, "total": len(notes)},
            updates={},
            metrics={"total": len(notes)},
        )

    if args.action == "search":
        query = (args.key or "").lower()
        if not query:
            raise ValueError("notebook search 需要 key 作为搜索词")
        matched = [
            n
            for n in notes
            if query in n.get("key", "").lower()
            or query in n.get("content", "").lower()
            or any(query in t.lower() for t in n.get("tags", []))
        ]
        return PluginExecution(
            output={
                "action": "search",
                "query": args.key,
                "results": matched[:_MAX_RESULTS],
                "total_matched": len(matched),
            },
            updates={},
            metrics={"matched": len(matched)},
        )

    if args.action == "list":
        return PluginExecution(
            output={
                "action": "list",
                "results": notes[-_MAX_RESULTS:],
                "total": len(notes),
            },
            updates={},
            metrics={"total": len(notes)},
        )

    # clear
    cleared = len(notes)
    _save(path, [])
    return PluginExecution(
        output={"action": "clear", "cleared": cleared},
        updates={},
        metrics={"cleared": cleared},
    )
