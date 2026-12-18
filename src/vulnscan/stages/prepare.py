"""prepare Stage：验证目标并形成项目画像。"""

from __future__ import annotations

import json
import asyncio
import os
import shutil
from pathlib import Path
from typing import Any

from vulnscan.language_detector import detect_language, detect_manifests
from vulnscan.logging_utils import get_logger
from pydantic import BaseModel, ConfigDict

from vulnscan.llm.scope import current_interaction_scope
from vulnscan.workflow.registry import BaseStageConfig, StageContext, StageExecution

logger = get_logger(__name__)


class PrepareSettings(BaseModel):
    """复制研究目标时需要明确排除的顶层名称。"""

    model_config = ConfigDict(extra="forbid")

    copy_exclude_names: list[str]


class PrepareConfig(BaseStageConfig):
    """prepare 的工作副本和索引工具配置。"""

    settings: PrepareSettings


async def run_prepare(
    _state: dict[str, Any], context: StageContext, config: PrepareConfig
) -> StageExecution:
    """生成可比较的项目画像；"""

    target = Path(context.target_path)
    detected_language = detect_language(target)
    declared_languages = context.experiment_config.target.languages
    # 与预检同语义：语言一致性仅观察不阻断（混合语言仓库子目录 manifest 误伤），
    # 以 YAML 声明为准继续，检测结果记录进 stage 输出供追溯。
    if detected_language not in declared_languages:
        logger.warning(
            "检测语言 %r 不在 YAML 声明 %s 中（以声明为准继续，不阻断）",
            detected_language,
            declared_languages,
        )

    files = [path for path in target.rglob("*") if path.is_file() and ".git" not in path.parts]
    manifests = {language: detect_manifests(target, language) for language in declared_languages}
    # 避免使用 target/build 等常见产物目录名，否则语言插件会按排除规则跳过整棵树。
    working_path = context.temporary_root / "repository"
    excluded = set(config.settings.copy_exclude_names)
    await _copy_working_tree(target, working_path, excluded)
    (working_path / ".superaudit-target.json").write_text(
        json.dumps({"languages": declared_languages}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    plugin_outputs: dict[str, Any] = {}
    runtime_resources: dict[str, Any] = {}
    stage_id = current_interaction_scope().stage_id
    if stage_id is None:
        raise RuntimeError("prepare Stage 缺少当前 LangGraph 节点作用域")
    for plugin in config.plugins:
        if not plugin.enabled:
            continue
        result = await context.plugins.run(
            stage_id=stage_id,
            plugin=plugin,
            working_path=working_path,
            input_data={"languages": declared_languages},
            expected_kind="tool",
        )
        plugin_outputs[plugin.id] = result.output
        runtime_resources.update(result.updates)
    output = {
        "target_path": str(target),
        "declared_languages": declared_languages,
        "detected_primary_language": detected_language,
        "manifests": manifests,
        "plugins": plugin_outputs,
    }
    return StageExecution(
        output=output,
        updates={
            "working_path": str(working_path),
            "runtime_resources": runtime_resources,
        },
        metrics={
            "file_count": len(files),
            "manifest_count": sum(len(items) for items in manifests.values()),
        },
    )


async def _copy_working_tree(source: Path, destination: Path, excluded: set[str]) -> None:
    """逐文件复制并主动让出事件循环，确保 Stage timeout 可以安全取消。"""

    destination.mkdir(parents=True, exist_ok=False)
    for root_value, directory_names, file_names in os.walk(source, followlinks=False):
        await asyncio.sleep(0)
        root = Path(root_value)
        relative_root = root.relative_to(source)
        directory_names[:] = sorted(name for name in directory_names if name not in excluded)
        target_root = destination / relative_root
        target_root.mkdir(parents=True, exist_ok=True)
        for directory_name in directory_names:
            source_directory = root / directory_name
            if source_directory.is_symlink():
                (target_root / directory_name).symlink_to(os.readlink(source_directory))
        for file_name in sorted(file_names):
            if file_name in excluded:
                continue
            await asyncio.sleep(0)
            source_file = root / file_name
            target_file = target_root / file_name
            if source_file.is_symlink():
                target_file.symlink_to(os.readlink(source_file))
            else:
                shutil.copy2(source_file, target_file)
