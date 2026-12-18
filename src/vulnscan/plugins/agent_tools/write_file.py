"""write_file agent_tool：向工作副本内限定目录写文件。默认应在 yaml 中禁用。

沙箱边界由本插件的 ``allowed_write_dirs``（相对 working_path 的允许目录列表） 控制；空列表等价于禁写。路径逃逸或越界必抛异常。
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict

from vulnscan.plugins.runtime import PluginContext, PluginExecution


class WriteFileConfig(BaseModel):
    """部署参数：允许写入的相对目录列表；空=禁写。"""

    model_config = ConfigDict(extra="forbid")

    allowed_write_dirs: list[str]


class WriteFileArgs(BaseModel):
    """LLM 调用入参：目标相对路径与内容。"""

    model_config = ConfigDict(extra="forbid")

    path: str
    content: str


def _within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


async def run_write_file(
    context: PluginContext, config: WriteFileConfig, args: WriteFileArgs
) -> PluginExecution:
    """仅当目标落在 allowed_write_dirs 之一时写入；否则抛异常。"""

    base = Path(context.working_path)
    target = (base / args.path).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"write_file 路径逃逸 working_path: {args.path}") from exc
    allowed = [(base / d).resolve() for d in config.allowed_write_dirs]
    if not any(_within(target, d) for d in allowed):
        raise ValueError(
            f"write_file 目标不在允许目录内: {args.path}; "
            f"allowed_write_dirs={config.allowed_write_dirs}"
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(args.content, encoding="utf-8")
    output = {"path": args.path, "bytes_written": len(args.content.encode("utf-8"))}
    return PluginExecution(output=output, updates={}, metrics={"bytes": len(args.content)})
