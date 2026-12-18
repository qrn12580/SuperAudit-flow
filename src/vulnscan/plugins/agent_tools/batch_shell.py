"""batch_shell agent_tool：一次批量执行多个白名单命令，聚合输出。

对应 opencode 的 ctx_batch_execute。agent 用一个 tool_call 同时跑多个 rg/ls/grep， 节省 ReAct 轮次（1
次 tool_call 执行 N 个命令 vs N 次 run_shell）。每条命令复用 run_shell 的白名单校验与 shlex 兼容。
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.agent_tools.run_shell import (
    RunShellConfig,
    RunShellArgs,
    run_run_shell,
)
from vulnscan.plugins.runtime import PluginContext, PluginExecution


class BatchShellConfig(BaseModel):
    """部署参数：白名单与单次超时（与 run_shell 共享）。"""

    model_config = ConfigDict(extra="forbid")

    allowed_commands: list[str]
    timeout_seconds: int = Field(gt=0)


class BatchShellCommand(BaseModel):
    """单条命令。"""

    model_config = ConfigDict(extra="forbid")

    command: str
    args: list[str] = Field(default_factory=list)


class BatchShellArgs(BaseModel):
    """LLM 调用入参：1-10 条命令。"""

    model_config = ConfigDict(extra="forbid")

    commands: list[BatchShellCommand] = Field(min_length=1, max_length=10)


async def run_batch_shell(
    context: PluginContext, config: BatchShellConfig, args: BatchShellArgs
) -> PluginExecution:
    """逐条执行（复用 run_run_shell 的白名单 + shlex + 超时），聚合结果。"""

    shell_config = RunShellConfig(
        allowed_commands=config.allowed_commands,
        timeout_seconds=config.timeout_seconds,
    )
    results: list[dict] = []
    for cmd in args.commands:
        try:
            shell_args = RunShellArgs(command=cmd.command, args=cmd.args)
            execution = await run_run_shell(context, shell_config, shell_args)
            results.append(
                {
                    "command": cmd.command,
                    "args": cmd.args,
                    "ok": True,
                    "exit_code": execution.output.get("exit_code"),
                    "stdout": execution.output.get("stdout", "")[:8000],
                    "stderr": execution.output.get("stderr", "")[:3000],
                }
            )
        except Exception as exc:
            results.append(
                {
                    "command": cmd.command,
                    "args": cmd.args,
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}"[:500],
                }
            )
    succeeded = sum(1 for r in results if r.get("ok"))
    output = {
        "results": results,
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
    }
    return PluginExecution(
        output=output,
        updates={},
        metrics={"count": len(results), "succeeded": succeeded},
    )
