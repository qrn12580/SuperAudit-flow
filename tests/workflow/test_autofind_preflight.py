"""autonomous_discovery 预检测试：索引依赖、model_id 引用。"""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnscan.plugins.registry import build_plugin_registry
from vulnscan.runner.config import ExperimentConfig
from vulnscan.runner.service import _validate_agent_stages

_RETRY = {
    "initial_interval_seconds": 0,
    "backoff_factor": 1,
    "max_interval_seconds": 0,
    "max_attempts": 1,
    "jitter": False,
}


def _models() -> list[dict]:
    return [
        {
            "id": "deepseek",
            "provider": "openai_compatible",
            "api_style": "chat_completions",
            "model": "deepseek-chat",
            "base_url": "http://x",
            "api_key_env": "X",
            "timeout_seconds": 30,
            "max_retries": 1,
            "temperature": 0.0,
            "seed": None,
        }
    ]


def _prepare(with_indexer: bool) -> dict:
    plugins = []
    if with_indexer:
        plugins.append(
            {
                "id": "codebase_memory_indexer",
                "enabled": True,
                "config": {"binary_path": "/x", "timeout_seconds": 60},
            }
        )
    return {
        "id": "prepare",
        "type": "prepare",
        "enabled": True,
        "depends_on": [],
        "config": {
            "timeout_seconds": 60,
            "retry": _RETRY,
            "plugins": plugins,
            "settings": {"copy_exclude_names": [".git"]},
        },
    }


def _autofind(model_id: str = "deepseek", enabled: bool = True) -> dict:
    return {
        "id": "autofind",
        "type": "autonomous_discovery",
        "enabled": enabled,
        "depends_on": ["prepare"],
        "config": {
            "timeout_seconds": 60,
            "retry": _RETRY,
            "plugins": [{"id": "record_finding", "enabled": True, "config": {}}],
            "settings": {
                "model_id": model_id,
                "max_steps": 10,
                "token_budget": 1000,
                "no_progress_threshold": 5,
                "message_window": 5,
                "summary_trigger": 10,
                "max_tokens_per_step": 128,
                "subagent_max_concurrency": 1,
                "prompt_profile": "full",
            },
        },
    }


def _config(stages: list[dict], models: list[dict] | None = None) -> ExperimentConfig:
    return ExperimentConfig.model_validate(
        {
            "schema_version": 14,
            "name": "t",
            "target": {"path": str(Path.cwd()), "languages": ["python"]},
            "models": models if models is not None else _models(),
            "stages": stages,
        }
    )


def test_fails_when_indexer_missing() -> None:
    config = _config([_prepare(with_indexer=False), _autofind()])
    with pytest.raises(ValueError, match="codebase_memory_indexer"):
        _validate_agent_stages(config, build_plugin_registry())


def test_fails_when_model_id_not_in_inventory() -> None:
    config = _config([_prepare(with_indexer=True), _autofind(model_id="ghost")])
    with pytest.raises(ValueError, match="model_id"):
        _validate_agent_stages(config, build_plugin_registry())


def test_passes_when_dependencies_satisfied() -> None:
    config = _config([_prepare(with_indexer=True), _autofind()])
    _validate_agent_stages(config, build_plugin_registry())


def test_skips_disabled_autofind() -> None:
    # autofind 禁用时，即使无 indexer 也不报错
    config = _config([_prepare(with_indexer=False), _autofind(enabled=False)])
    _validate_agent_stages(config, build_plugin_registry())
