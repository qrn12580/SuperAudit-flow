"""从一个 YAML 路径运行并最终封存一个 Experiment。"""

from __future__ import annotations

import contextlib
import os
import asyncio
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vulnscan.language_detector import detect_language
from vulnscan.logging_utils import get_logger
from vulnscan.llm.registry import ModelRegistry
from vulnscan.plugins.registry import build_plugin_registry
from vulnscan.plugins.runtime import PluginExecutor
from vulnscan.runner.baseline import find_git_root, git_identity, target_identity
from vulnscan.runner.config import ExperimentConfig
from vulnscan.runner.record import ExperimentRecord
from vulnscan.runner.synthesis import SynthesizedConfig, load_and_synthesize
from vulnscan.workflow.compiler import compile_workflow, validate_workflow
from vulnscan.workflow.registry import StageContext, build_stage_registry

logger = get_logger(__name__)


@dataclass(frozen=True)
class RunnerOptions:
    """生产入口固定规则的测试 seam；CLI 不暴露这些选项。

    keep_working_copy：实验结束后保留 /tmp 工作副本——供 bench prebuild 对仍在场的容器做 docker commit 固化。
    """

    log_root: Path | None = None
    require_config_in_repository: bool = True
    require_clean_repository: bool = True
    require_clean_target: bool = True
    keep_working_copy: bool = False


@dataclass(frozen=True)
class ExperimentResult:
    experiment_id: str
    status: str
    record_path: Path
    final: dict[str, Any]


def _new_experiment_id(name: str, log_root: Path) -> str:
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    base = f"{name}_{timestamp}"
    candidate = base
    suffix = 1
    while (log_root / candidate).exists():
        candidate = f"{base}-{suffix:02d}"
        suffix += 1
    return candidate


def _preflight(
    project_path: Path,
    synthesized: SynthesizedConfig,
    options: RunnerOptions,
):
    """预检：在创建实验目录前完成全部可用性与完整性检查。"""

    config = synthesized.value
    repository_root = find_git_root(project_path)
    if options.require_config_in_repository:
        if repository_root is None:
            raise ValueError("正式实验配置必须位于 Git 仓库的 configs/project/ 中")
        project_root = repository_root / "configs" / "project"
        try:
            project_path.relative_to(project_root)
        except ValueError as exc:
            raise ValueError(f"正式实验项目配置必须位于 {project_root}") from exc
    baseline = (
        git_identity(project_path, require_clean=options.require_clean_repository)
        if repository_root is not None
        else {"kind": "test_run", "clean": True}
    )
    target = target_identity(
        config.target.path,
        require_clean_git=options.require_clean_target,
    )
    # 语言一致性仅观察不阻断：混合语言仓库（如 rust 主代码 + bin/ 辅助 python
    # 脚本）的子目录 manifest 会按检测优先级（java>js>python>php>go>rust）盖过
    # 根目录主语言清单，硬门必误伤。YAML 声明是人工确认的事实，检测器只是
    # 启发式——以声明为准继续，检测结果记录进 target identity 供追溯。
    detected_language = detect_language(config.target.path)
    if detected_language not in config.target.languages:
        logger.warning(
            "检测语言 %r 不在 YAML 声明 %s 中（以声明为准继续，不阻断）",
            detected_language,
            config.target.languages,
        )
    target["detected_primary_language"] = detected_language
    # 密钥预检：只检查被引用模型的密钥存在，库存其余条目不管。
    inventory = {model.id: model for model in config.models}
    for model_id in sorted(_referenced_model_ids(config)):
        model = inventory.get(model_id)
        if model is None:
            raise ValueError(f"被引用 Model {model_id!r} 不在模型库存中")
        if not os.environ.get(model.api_key_env):
            raise ValueError(f"被引用 Model {model_id} 所需环境变量未提供: {model.api_key_env}")
    registry = build_stage_registry()
    plugin_registry = build_plugin_registry()
    validate_workflow(config, registry, plugin_registry)
    _validate_agent_stages(config, plugin_registry)
    return repository_root, baseline, target, registry, plugin_registry


_AGENT_STAGE_TYPES = {"autonomous_discovery", "build", "poc", "report"}


def _referenced_model_ids(config: ExperimentConfig) -> set[str]:
    """收集启用 stage 实际引用的模型 id（settings 与 plugin config 的 model_id）。

    结构扫描不依赖 Stage Type 清单：agent settings 及任何携带 model_id
    的启用插件都在内。
    """

    referenced: set[str] = set()
    for stage in config.stages:
        if not stage.enabled:
            continue
        settings = stage.config.get("settings", {})
        if isinstance(settings, dict) and isinstance(settings.get("model_id"), str):
            referenced.add(settings["model_id"])
        for plugin_cfg in stage.config.get("plugins", []):
            if not isinstance(plugin_cfg, dict) or not plugin_cfg.get("enabled"):
                continue
            plugin_config = plugin_cfg.get("config", {})
            if isinstance(plugin_config, dict) and isinstance(plugin_config.get("model_id"), str):
                referenced.add(plugin_config["model_id"])
    return referenced


def _has_prepare_indexer(config: ExperimentConfig) -> bool:
    """prepare 是否启用了 codebase_memory_indexer。"""

    for stage in config.stages:
        if not stage.enabled or stage.type != "prepare":
            continue
        for plugin_cfg in stage.config.get("plugins", []):
            if (
                isinstance(plugin_cfg, dict)
                and plugin_cfg.get("id") == "codebase_memory_indexer"
                and plugin_cfg.get("enabled")
            ):
                return True
    return False


def _stage_enables_plugin(stage, plugin_id: str) -> bool:
    """某 stage 是否启用了指定 plugin。"""

    for plugin_cfg in stage.config.get("plugins", []):
        if (
            isinstance(plugin_cfg, dict)
            and plugin_cfg.get("id") == plugin_id
            and plugin_cfg.get("enabled")
        ):
            return True
    return False


def _validate_agent_stages(config: ExperimentConfig, plugin_registry) -> None:
    """所有 agent stage（autonomous_discovery/build/poc/report）启用时强制依赖完整性。

    - 全部：model_id 引用库存中存在的 Model。
    - codebase_memory 工具启用 → prepare 必须有 codebase_memory_indexer。
    - autonomous_discovery 额外强制 indexer（_probe_architecture 依赖索引）。
    - build/poc/report：skill_path 指向存在文件。
    - poc：audit_skill_path 存在；build_stage_id 指向启用 build；漏洞来源
      vulnerability_source_stage_ids 非空且均为启用的 autonomous_discovery；
      必须启用 record_audit_verdict / record_poc_result 提交入口。
    """

    enabled_models = {model.id for model in config.models}
    enabled_stages = {stage.id: stage for stage in config.stages if stage.enabled}
    has_prepare_indexer = _has_prepare_indexer(config)

    for stage in config.stages:
        if not stage.enabled or stage.type not in _AGENT_STAGE_TYPES:
            continue
        settings = stage.config.get("settings", {})
        model_id = settings.get("model_id")
        if not isinstance(model_id, str) or model_id not in enabled_models:
            raise ValueError(
                f"{stage.type} stage {stage.id} 的 model_id {model_id!r} 不在模型库存中"
            )
        if _stage_enables_plugin(stage, "codebase_memory") and not has_prepare_indexer:
            raise ValueError(
                f"{stage.type} stage {stage.id} 启用 codebase_memory 工具，"
                "但 prepare 未启用 codebase_memory_indexer 插件"
            )
        if stage.type == "autonomous_discovery" and not has_prepare_indexer:
            raise ValueError(
                f"autonomous_discovery stage {stage.id} 启用，但 prepare 未启用 "
                "codebase_memory_indexer 插件"
            )
        if stage.type in ("build", "poc", "report"):
            skill_path = settings.get("skill_path")
            if not isinstance(skill_path, str) or not Path(skill_path).is_file():
                raise ValueError(
                    f"{stage.type} stage {stage.id} 的 skill_path 不存在或不可读: {skill_path!r}"
                )
        if stage.type == "poc":
            for required_plugin in ("record_audit_verdict", "record_poc_result"):
                if not _stage_enables_plugin(stage, required_plugin):
                    raise ValueError(
                        f"poc stage {stage.id} 必须启用 {required_plugin} 插件（提交入口完整性）"
                    )
            audit_skill_path = settings.get("audit_skill_path")
            if not isinstance(audit_skill_path, str) or not Path(audit_skill_path).is_file():
                raise ValueError(
                    f"poc stage {stage.id} 的 audit_skill_path 不存在或不可读: {audit_skill_path!r}"
                )
            build_id = settings.get("build_stage_id")
            build_stage = enabled_stages.get(build_id)
            if build_stage is None:
                raise ValueError(
                    f"poc stage {stage.id} 的 build_stage_id {build_id!r} 未启用或不存在"
                )
            if build_stage.type != "build":
                raise ValueError(
                    f"poc stage {stage.id} 的 build_stage_id {build_id!r} 不是 build 类型"
                )
            source_ids = settings.get("vulnerability_source_stage_ids")
            if not isinstance(source_ids, list) or not source_ids:
                raise ValueError(
                    f"poc stage {stage.id} 缺少漏洞来源 vulnerability_source_stage_ids"
                )
            for source_id in source_ids:
                source_stage = enabled_stages.get(source_id)
                if source_stage is None:
                    raise ValueError(
                        f"poc stage {stage.id} 的漏洞来源 stage {source_id!r} 未启用或不存在"
                    )
                if source_stage.type != "autonomous_discovery":
                    raise ValueError(
                        f"poc stage {stage.id} 的漏洞来源 stage {source_id!r} 类型为 "
                        f"{source_stage.type}（应为 autonomous_discovery）"
                    )


def run_experiment(
    config_path: Path,
    *,
    options: RunnerOptions | None = None,
) -> ExperimentResult:
    """运行一次新实验；预检失败时不会创建记录目录。

    config_path 指向 configs/project/<name>.yaml；通用模板按约定 从同级 general/ 目录发现并在预检前合成为
    schema 实验配置。崩溃后续跑走 resume_experiment。
    """

    resolved_options = options or RunnerOptions()
    synthesized = load_and_synthesize(config_path)
    project_path = Path(config_path).resolve()
    repository_root, baseline, target, registry, plugin_registry = _preflight(
        project_path, synthesized, resolved_options
    )
    log_root = (
        resolved_options.log_root.resolve()
        if resolved_options.log_root is not None
        else (repository_root / "logs" if repository_root is not None else Path("logs").resolve())
    )
    log_root.mkdir(parents=True, exist_ok=True)
    experiment_id = _new_experiment_id(synthesized.value.name, log_root)
    record = ExperimentRecord.create(
        root=log_root / experiment_id,
        raw_config=synthesized.raw_yaml,
        experiment_id=experiment_id,
        experiment_name=synthesized.value.name,
        config_schema_version=synthesized.value.schema_version,
        baseline=baseline,
        target=target,
        config_sources={"sources": synthesized.sources},
    )
    return _execute_and_finalize(
        record,
        synthesized.value,
        experiment_id,
        registry=registry,
        plugin_registry=plugin_registry,
        initial_state=None,
        keep_working_copy=options.keep_working_copy,
    )


def _teardown_compose_environments(record: ExperimentRecord, working_path: Path) -> None:
    """实验边界确定性拆除容器。

    从已完成 build 输出读取 docker_compose_path（poc 阶段不再自拆—— build 环境被 poc→增殖 PoC→report
    全程复用）。覆盖成功/失败/跳过/图级 异常全部路径；拆除失败不阻断实验封存（与原 poc finally 语义一致）。
    """

    if os.environ.get("SUPERAUDIT_SKIP_COMPOSE_TEARDOWN") == "1":
        record.log("跳过容器拆除（SUPERAUDIT_SKIP_COMPOSE_TEARDOWN=1，prebuild 固化）")
        return
    try:
        outputs = record.completed_stage_outputs()
    except Exception:
        return
    compose_paths: set[str] = set()
    for output in outputs.values():
        if not isinstance(output, dict):
            continue
        result = output.get("result")
        if not isinstance(result, dict):
            continue
        compose_rel = str(result.get("docker_compose_path", "") or "")
        if compose_rel:
            compose_paths.add(compose_rel)
    for compose_rel in sorted(compose_paths):
        compose_path = working_path / compose_rel
        if not compose_path.is_file():
            continue
        try:
            subprocess.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    str(compose_path),
                    "down",
                    "--volumes",
                    "--remove-orphans",
                ],
                cwd=str(working_path),
                capture_output=True,
                timeout=180,
                check=False,
            )
            record.log(f"实验边界已拆除容器 compose={compose_rel}")
        except Exception:
            pass


def _execute_and_finalize(
    record: ExperimentRecord,
    config: ExperimentConfig,
    experiment_id: str,
    *,
    registry,
    plugin_registry,
    initial_state: dict[str, Any] | None,
    keep_working_copy: bool = False,
) -> ExperimentResult:
    """执行图并在 finally 中重建 final.json（新实验与 Resume 共用内核）。

    initial_state 为 None 时按全新实验构造；Resume 时传入预填充了可复用 Stage
    输出/结局的初始状态。keep_working_copy：True 时工作副本用 mkdtemp 不自动清理， 供 bench prebuild
    固化后自行清理；主流程恒 False（TemporaryDirectory 语义不变）。
    """

    final: dict[str, Any] = {
        "experiment_id": experiment_id,
        "status": "failed",
        "stage_outputs": {},
        "stages": {
            stage.id: {
                "type": stage.type,
                "enabled": stage.enabled,
                "status": "not_executed" if stage.enabled else "disabled",
                "duration_ms": None,
                "metrics": {},
            }
            for stage in config.stages
        },
        "reports": {},
        "failed_stages": {},
        "skipped_stages": {},
        "degraded_stages": {},
        "error": None,
    }
    if initial_state is not None:
        final["resumed"] = True
    try:
        record.set_status("running")
        # 清理责任移交调用方。
        temporary_cm = (
            contextlib.nullcontext(tempfile.mkdtemp(prefix=f"superaudit-{experiment_id}-"))
            if keep_working_copy
            else tempfile.TemporaryDirectory(prefix=f"superaudit-{experiment_id}-")
        )
        with temporary_cm as temporary:
            temporary_root = Path(temporary)
            models = ModelRegistry(config.models, record, session_id=experiment_id)
            plugins = PluginExecutor(
                registry=plugin_registry,
                record=record,
                target_path=config.target.path,
                temporary_root=temporary_root,
                models=models,
            )
            context = StageContext(
                experiment_id=experiment_id,
                experiment_config=config,
                target_path=config.target.path,
                temporary_root=temporary_root,
                record=record,
                models=models,
                plugins=plugins,
            )
            graph = compile_workflow(config, registry, context)
            base_state = {
                "experiment_id": experiment_id,
                "target_path": str(config.target.path),
                "languages": config.target.languages,
                "stage_outputs": {},
            }
            if initial_state is not None:
                base_state.update(initial_state)
            try:
                result = asyncio.run(graph.ainvoke(base_state))
            finally:
                _teardown_compose_environments(record, temporary_root / "repository")
        # 依据 stage_outcomes 做三态判定——completed=全部成功（无降级）；partial=report 成功且至少 1 个分析 Stage
        # 有产出（降级产出计入）；failed=其余。
        outcomes = result.get("stage_outcomes", {})

        def _completed(stage_id: str) -> bool:
            outcome = outcomes.get(stage_id) or {}
            return outcome.get("status") == "completed" and not outcome.get("degraded", False)

        def _produced(stage_id: str) -> bool:
            """有真实产出（完成或降级完成）——partial 判定的口径。"""

            outcome = outcomes.get(stage_id) or {}
            return outcome.get("status") == "completed"

        enabled_ids = [stage.id for stage in config.stages if stage.enabled]
        prepare_ids = [
            stage.id for stage in config.stages if stage.enabled and stage.type == "prepare"
        ]
        report_ids = [
            stage.id for stage in config.stages if stage.enabled and stage.type == "report"
        ]
        analysis_ids = [
            stage.id
            for stage in config.stages
            if stage.enabled and stage.type not in ("prepare", "report")
        ]

        def _enabled(stage_type: str) -> bool:
            return any(stage.type == stage_type and stage.enabled for stage in config.stages)

        if all(_completed(stage_id) for stage_id in enabled_ids):
            overall = "completed"
        elif (
            # report 段启用时仍要求 report 产出（报告是最终科研产物）；未启用（如 bench 只跑 detect 段）则不再因单插件降级把带
            # confirmed PoC 的实验打成 failed。
            all(_completed(p) for p in prepare_ids)
            and (not _enabled("report") or any(_produced(r) for r in report_ids))
            and any(_produced(a) for a in analysis_ids)
        ):
            overall = "partial"
        else:
            overall = "failed"
        final.update(
            status=overall,
            stage_outputs=result.get("stage_outputs", {}),
            failed_stages={
                stage_id: outcome
                for stage_id, outcome in outcomes.items()
                if outcome.get("status") == "failed"
            },
            skipped_stages={
                stage_id: outcome
                for stage_id, outcome in outcomes.items()
                if outcome.get("status") == "skipped"
            },
            degraded_stages={
                stage_id: outcome
                for stage_id, outcome in outcomes.items()
                if outcome.get("status") == "completed" and outcome.get("degraded", False)
            },
        )
        record.set_status(overall)
        return ExperimentResult(experiment_id, overall, record.root, final)
    except BaseException as exc:
        final["error"] = {"type": type(exc).__name__, "message": str(exc)}
        record.set_status("failed")
        raise
    finally:
        # LangGraph 抛错时不会返回最终 State；直接从 Stage 记录恢复已完成分支。
        final["stage_outputs"] = record.completed_stage_outputs()
        for stage_id, summary in record.stage_summaries().items():
            final["stages"][stage_id].update(summary)
        # Report Manifest 是报告的确定性锚点：final.json 只封存 manifest 与归档统计，不复制自由文本报告内容。schema
        # 按版本分派。
        final["reports"] = {
            stage_id: {
                key: output[key]
                for key in (
                    "schema",
                    "scan_report_path",
                    "findings",
                    "info_items",
                    "stats",
                    "archive",
                )
                if key in output
            }
            for stage_id, output in final["stage_outputs"].items()
            if isinstance(output, dict)
            and output.get("schema") in ("agent_report/v1", "agent_report/v2")
        }
        record.write_final(final)
