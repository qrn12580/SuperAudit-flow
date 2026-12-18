"""实验断点续跑。

从崩溃或失败的实验目录继续执行：同一 experiment_id、Stage attempt 递增、 可复用 Stage 的 completed 输出经 initial
state 预填充由节点包装层短路回填。行为配置取自封存的 config.yaml（schema，所见即所得），不重新走三源合成 ——同一实验必然同一配置。

一致性契约： - 目标源码身份（git commit 或 directory sha256）必须与原实验完全一致， 否则已完成 Stage
的输出（文件/行号/findings）全部失效，拒绝续跑。- 扫描器自身代码宽松：commit 记录不阻断（修 bug 后续跑是 Resume 的核心
场景），每次续跑把 from_status/scanner 基线显式封存进 experiment.json 的 resumes 数组，drift 可追溯。

复用白名单见 workflow/compiler.RESUMABLE_STAGE_TYPES；prepare 恒重跑（输出全是临时绝对路径），build/poc
恒重跑（compose/容器现场易失）但 其 agent 循环经 Agent Checkpoint 从断点继续。
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator

import yaml

from vulnscan.language_detector import detect_language
from vulnscan.plugins.registry import build_plugin_registry
from vulnscan.runner.baseline import find_git_root, git_identity, target_identity
from vulnscan.runner.config import ExperimentConfig
from vulnscan.runner.record import ExperimentRecord
from vulnscan.runner.service import (
    RunnerOptions,
    _execute_and_finalize,
    _referenced_model_ids,
)
from vulnscan.workflow.compiler import RESUMABLE_STAGE_TYPES, validate_workflow
from vulnscan.workflow.registry import build_stage_registry

# 可续跑状态：failed/partial（三态判定终态）、running（进程硬崩溃的僵尸
# 状态）、created（记录创建后未及启动）。completed 已有完整产出，拒绝。
RESUME_ALLOWED_STATUSES = frozenset({"created", "running", "failed", "partial"})

_LOCK_NAME = "resume.lock"


@contextmanager
def _experiment_lock(record: ExperimentRecord) -> Iterator[None]:
    """同实验目录的进程级互斥：活进程持锁时拒绝续跑。

    pid 文件 + 存活探测（SIG 0）：进程退出后残留的锁文件按死锁忽略并 覆盖；正常路径 finally 释放。
    """

    lock_path = record.root / _LOCK_NAME
    if lock_path.is_file():
        try:
            held = yaml.safe_load(lock_path.read_text(encoding="utf-8"))
            pid = int(held["pid"])
            os.kill(pid, 0)
        except (OSError, ValueError, KeyError, yaml.YAMLError):
            pid = None  # 损坏锁文件或死进程：忽略并覆盖
        if pid is not None:
            raise ValueError(f"实验目录正被进程 {pid} 使用（{_LOCK_NAME} 持有），拒绝续跑")
    lock_path.write_text(
        yaml.safe_dump(
            {"pid": os.getpid(), "acquired_at": datetime.now(UTC).isoformat()},
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    try:
        yield
    finally:
        lock_path.unlink(missing_ok=True)


def _sealed_config(record: ExperimentRecord) -> ExperimentConfig:
    """读取并校验封存的实验配置（schema，所见即所得）。"""

    config_path = record.root / "config.yaml"
    if not config_path.is_file():
        raise ValueError(f"实验目录缺少封存配置 config.yaml: {record.root}")
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("封存配置 config.yaml 内容无效")
    return ExperimentConfig.model_validate(raw)


def _backport_rate_limit_retry(record: ExperimentRecord, config: ExperimentConfig) -> list[str]:
    """429 传输层退避对旧封存配置的显式回填。

    此处从 扫描器仓库磁盘的通用模型库存（configs/general/common.yaml）读取同名
    条目的三字段：仅当封存条目三字段全部缺省而磁盘有值时注入；封存已 配置者严格尊重封存（所见即所得）。注入不静默：返回被回填的模型 id 列表，由调用方留痕进
    resumes[]。
    """

    missing = [
        model
        for model in config.models
        if model.rate_limit_max_retries is None
        and model.rate_limit_backoff_base_seconds is None
        and model.rate_limit_backoff_cap_seconds is None
    ]
    if not missing:
        return []
    repository_root = find_git_root(Path(__file__).resolve())
    if repository_root is None:
        return []
    inventory_path = repository_root / "configs" / "general" / "common.yaml"
    if not inventory_path.is_file():
        return []
    try:
        inventory = yaml.safe_load(inventory_path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError:
        return []
    disk_models = {
        entry.get("id"): entry
        for entry in inventory.get("models") or []
        if isinstance(entry, dict) and entry.get("id")
    }
    backported: list[str] = []
    updated: list[Any] = []
    for model in config.models:
        disk = disk_models.get(model.id)
        fields = (
            {
                "rate_limit_max_retries",
                "rate_limit_backoff_base_seconds",
                "rate_limit_backoff_cap_seconds",
            }
            if model in missing and isinstance(disk, dict)
            else set()
        )
        if fields and all(
            disk.get(name) is not None
            for name in (
                "rate_limit_max_retries",
                "rate_limit_backoff_base_seconds",
                "rate_limit_backoff_cap_seconds",
            )
        ):
            updated.append(
                model.model_copy(
                    update={
                        "rate_limit_max_retries": int(disk["rate_limit_max_retries"]),
                        "rate_limit_backoff_base_seconds": float(
                            disk["rate_limit_backoff_base_seconds"]
                        ),
                        "rate_limit_backoff_cap_seconds": float(
                            disk["rate_limit_backoff_cap_seconds"]
                        ),
                    }
                )
            )
            backported.append(model.id)
        else:
            updated.append(model)
    if backported:
        config.models = updated
        record.log(f"429 退避参数回填（resume backport）: {sorted(backported)} ← {inventory_path}")
    return backported


def _assert_target_consistent(record: ExperimentRecord, config: ExperimentConfig) -> None:
    """目标源码身份必须与原实验一致。"""

    sealed = record._metadata.get("target")  # noqa: SLF001 - 同模块内约定读取
    if not isinstance(sealed, dict):
        raise ValueError("experiment.json 缺少 target 身份，无法校验一致性")
    current = target_identity(config.target.path, require_clean_git=False)
    if sealed.get("kind") != current.get("kind"):
        raise ValueError(
            f"目标身份类型变化（{sealed.get('kind')} → {current.get('kind')}），拒绝续跑"
        )
    if current.get("kind") == "git":
        if sealed.get("commit") != current.get("commit"):
            raise ValueError(
                f"目标 Git commit 已变化（{sealed.get('commit')} → "
                f"{current.get('commit')}），已完成 Stage 输出失效，拒绝续跑"
            )
    else:
        if sealed.get("sha256") != current.get("sha256"):
            raise ValueError("目标目录内容哈希已变化，已完成 Stage 输出失效，拒绝续跑")


def _restored_initial_state(record: ExperimentRecord, config: ExperimentConfig) -> dict[str, Any]:
    """构造预填充可复用 Stage 输出/结局的初始状态（白名单短路）。"""

    completed = record.completed_stage_outputs(include_degraded=False)
    enabled_by_id = {stage.id: stage for stage in config.stages if stage.enabled}
    restorable = {
        stage_id: output
        for stage_id, output in completed.items()
        if stage_id in enabled_by_id and enabled_by_id[stage_id].type in RESUMABLE_STAGE_TYPES
    }
    outcomes = {
        stage_id: {"status": "completed", "restored_from_record": True} for stage_id in restorable
    }
    record.log(
        f"Resume 复用已完成 Stage 输出: {sorted(restorable) or '（无）'}；"
        f"prepare/build/poc 与未完成 Stage 将重跑（agent 循环经 checkpoint 续跑）"
    )
    return {
        "stage_outputs": restorable,
        "stage_outcomes": outcomes,
    }


def resume_experiment(
    record_path: Path,
    *,
    options: RunnerOptions | None = None,
) -> Any:
    """从既有实验目录断点续跑；入口为 logs/<experiment-id> 目录。"""

    root = Path(record_path).resolve()
    if not root.is_dir():
        raise ValueError(f"实验记录目录不存在: {root}")
    record = ExperimentRecord.open(root)
    from_status = record.status
    if from_status not in RESUME_ALLOWED_STATUSES:
        raise ValueError(
            f"实验状态 {from_status!r} 不可续跑（可续跑: {sorted(RESUME_ALLOWED_STATUSES)}）"
        )
    config = _sealed_config(record)
    rate_limit_backported = _backport_rate_limit_retry(record, config)

    # 密钥预检（与 run_experiment 同口径：只查被引用模型）
    inventory = {model.id: model for model in config.models}
    for model_id in sorted(_referenced_model_ids(config)):
        model = inventory.get(model_id)
        if model is None:
            raise ValueError(f"被引用 Model {model_id!r} 不在封存模型库存中")
        if not os.environ.get(model.api_key_env):
            raise ValueError(f"被引用 Model {model_id} 所需环境变量未提供: {model.api_key_env}")

    # 目标语言复检：目标身份一致则语言结论必然一致，仅防御性重放
    detected = detect_language(config.target.path)
    if detected not in config.target.languages:
        raise ValueError(f"检测语言 {detected!r} 不在封存配置声明中: {config.target.languages}")

    _assert_target_consistent(record, config)

    registry = build_stage_registry()
    plugin_registry = build_plugin_registry()
    validate_workflow(config, registry, plugin_registry)

    with _experiment_lock(record):
        repository_root = find_git_root(Path(__file__).resolve())
        scanner_identity = (
            git_identity(Path(__file__), require_clean=False)
            if repository_root is not None
            else {"kind": "not_git"}
        )
        record.append_resume(
            {
                "resumed_at": datetime.now(UTC).isoformat(),
                "from_status": from_status,
                "scanner": scanner_identity,
                "rate_limit_backport": sorted(rate_limit_backported),
            }
        )
        initial_state = _restored_initial_state(record, config)
        return _execute_and_finalize(
            record,
            config,
            str(record._metadata.get("experiment_id", root.name)),  # noqa: SLF001
            registry=registry,
            plugin_registry=plugin_registry,
            initial_state=initial_state,
        )
