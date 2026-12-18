"""科研实验运行入口；使用延迟导入避免配置模型形成循环依赖。"""

from __future__ import annotations

from typing import Any

__all__ = [
    "ExperimentResult",
    "RunnerOptions",
    "resume_experiment",
    "run_experiment",
]


def __getattr__(name: str) -> Any:
    if name == "resume_experiment":
        from vulnscan.runner.resume import resume_experiment

        return resume_experiment
    if name in ("ExperimentResult", "RunnerOptions", "run_experiment"):
        from vulnscan.runner.service import ExperimentResult, RunnerOptions, run_experiment

        return {
            "ExperimentResult": ExperimentResult,
            "RunnerOptions": RunnerOptions,
            "run_experiment": run_experiment,
        }[name]
    raise AttributeError(name)
