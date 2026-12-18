"""gen_evidence agent_tool：把验证命令及其真实输出渲染为终端风格证据截图。

包装 src/vulnscan/gen_evidence.sh：命令在指定工作目录真实执行，stdout+stderr 原样渲染进 HTML 后由 headless
Chrome 截图。作为独立 agent_tool 而非塞进 run_shell 白名单的原因：脚本接受任意内层命令，白名单只能审计外层一条 bash
调用，等于任意执行后门；此处每次调用的完整命令序列进入 Plugin Attempt 记录，全程可审计。
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.runtime import PluginContext, PluginExecution


class GenEvidenceConfig(BaseModel):
    """部署参数：脚本路径与单次生成超时，必须显式写入 YAML。"""

    model_config = ConfigDict(extra="forbid")

    script_path: str
    timeout_seconds: int = Field(gt=0)


class EvidenceCommand(BaseModel):
    """单条证据命令；cwd 相对工作副本，缺省为副本根。"""

    model_config = ConfigDict(extra="forbid")

    command: str
    cwd: str | None = None


class GenEvidenceArgs(BaseModel):
    """LLM 调用入参：标题、输出路径（相对工作副本）与有序命令序列。"""

    model_config = ConfigDict(extra="forbid")

    title: str
    output_path: str
    commands: list[EvidenceCommand] = Field(min_length=1)


def _resolve_script(raw: str) -> Path:
    """解析 gen_evidence.sh 脚本路径。

    修复为多基准 依次解析：CWD → 仓库根 → vulnscan 包根；全部不存在仍抛 FileNotFoundError（不静默
    fallback）。绝对路径直用。YAML 中的相对路径值保持零改动。
    """

    candidate = Path(raw)
    if candidate.is_absolute():
        return candidate
    # 本文件位于 src/vulnscan/plugins/agent_tools/：parents[2]=vulnscan 包根、
    # parents[4]=仓库根（uv editable 安装下 __file__ 指向源码树）。
    package_root = Path(__file__).resolve().parents[2]
    repo_root = Path(__file__).resolve().parents[4]
    for base in (Path.cwd(), repo_root, package_root):
        resolved = base / candidate
        if resolved.is_file():
            return resolved
    # 兜底：包根 + 文件名（兼容把 script_path 写成包内其他相对形态的配置）。
    by_name = package_root / candidate.name
    if by_name.is_file():
        return by_name
    raise FileNotFoundError(f"gen_evidence 脚本不存在: {raw}（已尝试 CWD/仓库根/包根）")


def _resolve_within(base: Path, relative: str) -> Path:
    """路径解析并强制落在工作副本内；逃逸即抛异常。"""

    target = (base / relative).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"路径逃逸 working_path: {relative}") from exc
    return target


async def run_gen_evidence(
    context: PluginContext, config: GenEvidenceConfig, args: GenEvidenceArgs
) -> PluginExecution:
    """组装命令行调用 gen_evidence.sh，产出 PNG 证据截图。

    输出目录自动创建；脚本不存在、超时、chrome 缺失或截图失败都抛异常， 由 Plugin Executor 记录后反馈给 agent。
    """

    working = Path(context.working_path).resolve()
    # 路径安全先行于脚本存在性检查，避免泄露部署细节前就放行非法路径。
    output_target = _resolve_within(working, args.output_path)
    for item in args.commands:
        if item.cwd is not None:
            _resolve_within(working, item.cwd)
    script = _resolve_script(config.script_path)
    if not script.is_file():
        raise FileNotFoundError(f"gen_evidence 脚本不存在: {config.script_path}")
    output_target.parent.mkdir(parents=True, exist_ok=True)

    command_line: list[str] = [str(script), "-o", str(output_target), "-t", args.title]
    current_dir: str | None = None
    for item in args.commands:
        if item.cwd is not None and item.cwd != current_dir:
            cwd_target = _resolve_within(working, item.cwd)
            command_line.extend(["-d", str(cwd_target)])
            current_dir = item.cwd
        command_line.extend(["-c", item.command])

    process = await asyncio.create_subprocess_exec(
        *command_line,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        cwd=str(working),
    )
    try:
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=config.timeout_seconds)
    except asyncio.TimeoutError as exc:
        process.kill()
        raise TimeoutError(f"gen_evidence 超时（{config.timeout_seconds}s）: {args.title}") from exc
    if process.returncode != 0 or not output_target.is_file():
        detail = (stdout or b"").decode("utf-8", errors="replace")[-2000:]
        raise RuntimeError(f"gen_evidence 失败（exit={process.returncode}）: {detail}")
    return PluginExecution(
        output={
            "output_path": args.output_path,
            "size_bytes": output_target.stat().st_size,
            "command_count": len(args.commands),
        },
        updates={},
        metrics={"evidence_count": 1},
    )
