"""SuperAudit 精简五阶段版唯一正式命令行入口。

仅支持从项目配置启动新实验（--config）或从既有实验目录断点续跑（--resume）。
行为参数全部由 YAML 配置决定，CLI 不提供任何行为覆盖参数。
"""

from __future__ import annotations

from pathlib import Path

import typer

from vulnscan.runner import run_experiment
from vulnscan.runner.resume import resume_experiment
from vulnscan.runner.service import RunnerOptions

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="从项目配置启动 prepare+autofind+build+poc+report 实验，或从既有实验目录断点续跑。",
)


@app.command()
def run(
    config: Path = typer.Option(
        None,
        "--config",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        resolve_path=True,
        help="configs/project/ 下的项目配置 YAML（三源合成为完整实验配置）。",
    ),
    resume: Path = typer.Option(
        None,
        "--resume",
        exists=True,
        file_okay=False,
        dir_okay=True,
        readable=True,
        resolve_path=True,
        help="logs/ 下的既有实验目录：从崩溃处断点续跑。",
    ),
    allow_dirty: bool = typer.Option(
        False,
        "--allow-dirty",
        help="跳过扫描器仓库干净性预检（人工实验请保持默认并手动归档提交）。",
    ),
) -> None:
    """命令行只接收配置路径或实验目录，所有实验行为均由 YAML 决定。"""

    provided = [
        name
        for name, value in (("--config", config), ("--resume", resume))
        if value is not None
    ]
    if len(provided) != 1:
        raise typer.BadParameter("必须且只能提供 --config / --resume 之一")
    options = RunnerOptions(require_clean_repository=not allow_dirty)
    try:
        if resume is not None:
            result = resume_experiment(resume, options=options)
        else:
            result = run_experiment(config, options=options)
    except (ValueError, OSError) as exc:
        typer.echo(f"experiment_not_created error={exc}", err=True)
        raise typer.Exit(2) from exc
    except BaseException as exc:
        typer.echo(f"experiment_failed error={type(exc).__name__}: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(
        f"experiment_id={result.experiment_id} status={result.status} path={result.record_path}"
    )


def main() -> None:
    """启动 Typer 应用。"""

    app()


if __name__ == "__main__":
    main()
