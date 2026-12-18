"""run_shell agent_tool：在工作副本内执行白名单命令（支持后台长任务）。"""

from __future__ import annotations

import asyncio
import os
import shlex
import uuid
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.runtime import PluginContext, PluginExecution

# stdout/stderr 截断阈值，防止撑爆 agent context window。
_MAX_STDOUT = 20000
_MAX_STDERR = 8000

# 轮询类命令（tail，读后台任务日志）的独立收紧阈值： 轮询只关心尾部进度与构建工具完成标记，前中部日志无价值。
_MAX_POLL_STDOUT = 4000

# 后台任务日志目录（相对 working_path）；容器挂载项目根后容器内同路径可见。
_JOBS_RELPATH = Path("tasks") / "jobs"


class RunShellConfig(BaseModel):
    """部署参数：命令白名单与单次执行超时。"""

    model_config = ConfigDict(extra="forbid")

    allowed_commands: list[str]
    timeout_seconds: int = Field(gt=0)


class RunShellArgs(BaseModel):
    """LLM 调用入参：命令名、参数列表、环境变量覆写与后台模式开关。

    background=true 用于预计超过 timeout 的长构建（JVM 冷编译等）： 命令经 nohup 脱离进程组启动、stdout/stderr
    重定向到 tasks/jobs/<job_id>.log， 立即返回 job_id/pid/log_path；之后用 tail/cat 轮询日志判断进度与结果。
    """

    model_config = ConfigDict(extra="forbid")

    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    background: bool = False


def _resolve_command(config: RunShellConfig, args: RunShellArgs) -> list[str]:
    """解析并校验命令白名单，返回完整 argv。"""

    lexed = shlex.split(args.command) if args.command else []
    if lexed:
        actual_command = lexed[0]
        leading_args = lexed[1:]
    else:
        actual_command = args.command
        leading_args = []
    if actual_command not in config.allowed_commands:
        raise ValueError(f"run_shell 命令 {actual_command!r} 不在白名单: {config.allowed_commands}")
    return [actual_command, *leading_args, *args.args]


def _merged_env(overrides: dict[str, str]) -> dict[str, str]:
    environment = dict(os.environ)
    environment.update(overrides)
    return environment


async def _run_background(
    context: PluginContext, config: RunShellConfig, args: RunShellArgs, command: list[str]
) -> PluginExecution:
    """后台启动长任务：nohup + 独立会话 + 日志重定向，立即返回定位信息。

    timeout 只约束启动动作本身（秒级）；任务生命周期由 agent 轮询日志管理。
    """

    jobs_dir = context.working_path / _JOBS_RELPATH
    jobs_dir.mkdir(parents=True, exist_ok=True)
    job_id = uuid.uuid4().hex[:12]
    log_path = jobs_dir / f"{job_id}.log"
    try:
        log_handle = log_path.open("wb")
    except OSError as exc:
        raise RuntimeError(f"无法创建后台任务日志: {log_path} ({exc})") from exc
    try:
        process = await asyncio.create_subprocess_exec(
            "nohup",
            *command,
            stdout=log_handle,
            stderr=asyncio.subprocess.STDOUT,
            cwd=str(context.working_path),
            env=_merged_env(args.env),
            start_new_session=True,
        )
    except OSError as exc:
        log_handle.close()
        raise RuntimeError(f"后台命令启动失败: {exc}") from exc
    finally:
        log_handle.close()
    output = {
        "command": command[0],
        "args": command[1:],
        "mode": "background",
        "job_id": job_id,
        "pid": process.pid,
        "log_path": str(_JOBS_RELPATH / log_path.name),
        "hint": (
            "立即返回不代表成功；用 tail/cat 轮询 log_path 判断进度，"
            "以构建工具的完成标记（如 BUILD SUCCESSFUL/BUILD FAILURE）为准"
        ),
    }
    return PluginExecution(output=output, updates={}, metrics={"background": 1})


async def run_run_shell(
    context: PluginContext, config: RunShellConfig, args: RunShellArgs
) -> PluginExecution:
    """执行白名单内命令，cwd=working_path；非白名单或超时必抛异常。

    兼容 agent 把整个命令行放进 ``command`` 字段的情况（如 ``command="docker compose up"``）： 用 shlex
    解析 ``command``，取首 token 为命令名做白名单校验，其余并入参数列表。
    """

    command = _resolve_command(config, args)
    if args.background:
        return await _run_background(context, config, args, command)
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(context.working_path),
            env=_merged_env(args.env),
        )
    except OSError as exc:
        raise RuntimeError(f"命令执行失败: {exc}") from exc
    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            process.communicate(), timeout=config.timeout_seconds
        )
    except TimeoutError:
        process.kill()
        await process.communicate()
        raise RuntimeError(
            f"命令超时({config.timeout_seconds}s): {' '.join(command)}"
            "——预计长耗时的构建命令应加 background=true 后台执行"
        )
    except asyncio.CancelledError:
        process.kill()
        await process.communicate()
        raise
    stdout = stdout_b.decode(errors="replace")
    stderr = stderr_b.decode(errors="replace")
    code = process.returncode or 0
    # 轮询命令收紧截断：tail 通常用于轮询后台任务日志，只关心尾部。
    max_stdout = _MAX_POLL_STDOUT if command[0] == "tail" else _MAX_STDOUT
    output = {
        "command": command[0],
        "args": command[1:],
        "exit_code": code,
        "stdout": stdout[:max_stdout],
        "stderr": stderr[:_MAX_STDERR],
    }
    return PluginExecution(
        output=output,
        updates={},
        metrics={"exit_code": code, "stdout_len": len(stdout)},
    )
