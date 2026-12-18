"""三源配置合成器（精简五阶段版）：项目配置 + common.yaml + <language>.yaml。

合成是预检之前的纯函数：展开 Pipeline Segment → 过滤 depends_on 与装配跨阶段引用 →
替换 $EXPERIMENT_NAME / $MODEL_ID 占位符 → 产出 schema=14 实验配置及 sources 溯源。

精简系统只保留五个 Segment：prepare、autofind、build、poc、report；不再派生
verification / consolidation（static、bizlogic、prolifind 阶段已移除）。
"""

from __future__ import annotations

import hashlib
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from vulnscan.runner.config import (
    EXPERIMENT_CONFIG_SCHEMA_VERSION,
    MODEL_ID_PLACEHOLDER,
    ExperimentConfig,
    LoadedCommonConfig,
    LoadedLanguageConfig,
    LoadedProjectConfig,
    SegmentSwitches,
    load_common_config,
    load_language_config,
    load_project_config,
)

EXPERIMENT_NAME_PLACEHOLDER = "$EXPERIMENT_NAME"

# Pipeline Segment → 物理 Stage Type 的固定映射表。
SEGMENT_STAGE_TYPES: dict[str, tuple[str, ...]] = {
    "prepare": ("prepare",),
    "autofind": ("autonomous_discovery",),
    "build": ("build",),
    "poc": ("poc",),
    "report": ("report",),
}


@dataclass(frozen=True)
class SynthesizedConfig:
    """合成产物：校验后的实验配置、封存用 YAML 文本与 sources 溯源信息。"""

    value: ExperimentConfig
    raw_yaml: str
    sources: list[dict[str, Any]]


def _expand_active_stage_types(segments: SegmentSwitches) -> set[str]:
    """按固定映射表计算启用的物理 Stage Type 集合。"""

    active: set[str] = set()
    for name, stage_types in SEGMENT_STAGE_TYPES.items():
        if getattr(segments, name):
            active.update(stage_types)
    return active


def _source_info(path: Path, raw_yaml: str, kind: str) -> dict[str, Any]:
    """生成单个源文件的溯源描述；内容哈希不依赖 Git。"""

    return {
        "kind": kind,
        "path": str(path),
        "content_sha256": hashlib.sha256(raw_yaml.encode("utf-8")).hexdigest(),
        "schema_version": _schema_version_of(raw_yaml),
    }


def _schema_version_of(raw_yaml: str) -> int:
    value = yaml.safe_load(raw_yaml)
    if isinstance(value, dict):
        version = value.get("schema_version")
        if isinstance(version, int):
            return version
    raise ValueError("源文件缺少整数 schema_version")


def _assemble_references(
    settings: dict[str, Any],
    *,
    catalog_ids: set[str],
    enabled_ids: set[str],
    stage_id: str,
) -> None:
    """按缺席通道语义装配 settings 中的跨阶段引用字段。

    - *_stage_id：指向未启用阶段时置 null；指向目录外 id 时硬失败。
    - *_stage_ids：过滤掉未启用阶段；出现目录外 id 时硬失败。
    """

    for key, ref in list(settings.items()):
        if not isinstance(key, str):
            continue
        if key.endswith("_stage_id") and isinstance(ref, str):
            if ref not in catalog_ids:
                raise ValueError(
                    f"Stage {stage_id} 的 settings.{key} 引用了语言目录中不存在的 Stage id: {ref}"
                )
            if ref not in enabled_ids:
                settings[key] = None
        elif key.endswith("_stage_ids") and isinstance(ref, list):
            cleaned: list[str] = []
            for item in ref:
                if not isinstance(item, str) or item not in catalog_ids:
                    raise ValueError(
                        f"Stage {stage_id} 的 settings.{key} 引用了语言目录中"
                        f"不存在的 Stage id: {item}"
                    )
                if item in enabled_ids:
                    cleaned.append(item)
            settings[key] = cleaned


def _validate_poc_sources(settings: dict[str, Any], stage_id: str) -> None:
    """poc 必须声明 build_stage_id 与至少一个已启用的漏洞来源通道（仅 autofind）。"""

    if settings.get("build_stage_id") is None:
        raise ValueError(
            f"Stage {stage_id} 启用但 build_stage_id 引用的 build 阶段未启用"
            "——请同时开启 build Segment 或关闭 poc"
        )
    sources = settings.get("vulnerability_source_stage_ids")
    if not isinstance(sources, list) or not sources:
        raise ValueError(
            f"Stage {stage_id} 启用但漏洞来源不可用：vulnerability_source_stage_ids "
            "中没有已启用的 Stage（本系统仅支持 autofind）——请开启 autofind Segment"
        )


def _replace_placeholder(node: Any, experiment_name: str, model_id: str) -> Any:
    """递归替换两个具名占位符：$EXPERIMENT_NAME 与 $MODEL_ID。"""

    if isinstance(node, str):
        node = node.replace(EXPERIMENT_NAME_PLACEHOLDER, experiment_name)
        return node.replace(MODEL_ID_PLACEHOLDER, model_id)
    if isinstance(node, dict):
        return {
            key: _replace_placeholder(value, experiment_name, model_id)
            for key, value in node.items()
        }
    if isinstance(node, list):
        return [_replace_placeholder(item, experiment_name, model_id) for item in node]
    return node


def synthesize_experiment_config(
    project: LoadedProjectConfig,
    common: LoadedCommonConfig,
    language: LoadedLanguageConfig,
) -> SynthesizedConfig:
    """执行三源合成；任何结构性问题在实验创建前以 ValueError 终止。"""

    declared = project.value.target.languages[0]
    if language.value.language != declared:
        raise ValueError(f"项目声明语言 {declared!r} 与语言目录 {language.value.language!r} 不一致")

    # 模型选择跨源校验：项目选定的条目必须存在于模型库存。
    inventory_ids = {model.id for model in common.value.models}
    selected_model = project.value.model
    if selected_model not in inventory_ids:
        raise ValueError(
            f"项目 model {selected_model!r} 不在模型库存中，可选: {sorted(inventory_ids)}"
        )

    active_types = _expand_active_stage_types(project.value.stages)
    entries = language.value.stages
    catalog_ids = {entry.id for entry in entries}
    enabled_entries = [entry for entry in entries if entry.type in active_types]
    covered_types = {entry.type for entry in enabled_entries}
    missing_types = sorted(active_types - covered_types)
    if missing_types:
        raise ValueError(
            f"语言目录 {language.path.name} 缺少已启用 Segment 所需的阶段定义: {missing_types}"
        )

    enabled_ids = {entry.id for entry in enabled_entries}
    stages_raw: list[dict[str, Any]] = []
    for entry in enabled_entries:
        config = deepcopy(entry.config)
        deps = [dep for dep in entry.depends_on if dep in enabled_ids]
        settings = config.get("settings")
        if isinstance(settings, dict):
            _assemble_references(
                settings,
                catalog_ids=catalog_ids,
                enabled_ids=enabled_ids,
                stage_id=entry.id,
            )
            if entry.type == "poc":
                _validate_poc_sources(settings, entry.id)
        stages_raw.append(
            {
                "id": entry.id,
                "type": entry.type,
                "enabled": True,
                "depends_on": deps,
                "config": config,
            }
        )

    effective = {
        "schema_version": EXPERIMENT_CONFIG_SCHEMA_VERSION,
        "name": project.value.name,
        "target": {
            "path": str(project.value.target.path),
            "languages": list(project.value.target.languages),
        },
        "models": [model.model_dump(mode="json") for model in common.value.models],
        "stages": _replace_placeholder(stages_raw, project.value.name, selected_model),
    }
    value = ExperimentConfig.model_validate(effective)
    raw_yaml = yaml.safe_dump(effective, sort_keys=False, allow_unicode=True)
    sources = [
        _source_info(project.path, project.raw_yaml, "project"),
        _source_info(common.path, common.raw_yaml, "common"),
        _source_info(language.path, language.raw_yaml, "language"),
    ]
    return SynthesizedConfig(value=value, raw_yaml=raw_yaml, sources=sources)


def load_and_synthesize(project_path: Path) -> SynthesizedConfig:
    """从项目配置路径出发按约定发现通用模板并完成合成。"""

    loaded_project = load_project_config(project_path)
    configs_root = loaded_project.path.parent.parent
    common = load_common_config(configs_root)
    language = load_language_config(configs_root, loaded_project.value.target.languages[0])
    return synthesize_experiment_config(loaded_project, common, language)


def sources_payload(sources: list[dict[str, Any]]) -> dict[str, Any]:
    """experiment.json 的 config_sources 区块结构。"""

    return {"sources": sources}
