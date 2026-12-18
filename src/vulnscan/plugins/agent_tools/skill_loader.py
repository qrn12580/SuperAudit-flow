"""skill_loader agent_tool：按需读取安全审计方法论 skill 文本。"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict

from vulnscan.plugins.runtime import PluginContext, PluginExecution

_MAX_SKILL = 50000


class SkillLoaderConfig(BaseModel):
    """部署参数：方法论 skill 所在目录。"""

    model_config = ConfigDict(extra="forbid")

    skill_dir: str


class SkillLoaderArgs(BaseModel):
    """LLM 调用入参：要加载的 skill 名称（不含扩展名）。"""

    model_config = ConfigDict(extra="forbid")

    skill_name: str


async def run_skill_loader(
    _context: PluginContext, config: SkillLoaderConfig, args: SkillLoaderArgs
) -> PluginExecution:
    """读取 skill_dir/<skill_name>.md；路径逃逸或缺失必抛异常。"""

    skill_dir = Path(config.skill_dir).resolve()
    candidate = skill_dir / f"{args.skill_name}.md"
    try:
        resolved = candidate.resolve()
        resolved.relative_to(skill_dir)
    except ValueError as exc:
        raise ValueError(f"skill_name 路径逃逸: {args.skill_name}") from exc
    if not resolved.is_file():
        raise FileNotFoundError(f"skill 不存在: {args.skill_name}")
    content = resolved.read_text(encoding="utf-8", errors="replace")
    output = {"skill_name": args.skill_name, "content": content[:_MAX_SKILL]}
    return PluginExecution(output=output, updates={}, metrics={"length": len(content)})
