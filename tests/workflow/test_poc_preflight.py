"""精简五阶段预检测试：poc 漏洞来源仅 autofind、build 引用与报告 skill 校验。"""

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


def _prepare() -> dict:
    return {
        "id": "prepare",
        "type": "prepare",
        "enabled": True,
        "depends_on": [],
        "config": {
            "timeout_seconds": 60,
            "retry": _RETRY,
            "plugins": [
                {
                    "id": "codebase_memory_indexer",
                    "enabled": True,
                    "config": {"binary_path": "/x", "timeout_seconds": 60},
                }
            ],
            "settings": {"copy_exclude_names": [".git"]},
        },
    }


def _autofind() -> dict:
    return {
        "id": "autofind",
        "type": "autonomous_discovery",
        "enabled": True,
        "depends_on": ["prepare"],
        "config": {
            "timeout_seconds": 60,
            "retry": _RETRY,
            "plugins": [{"id": "record_finding", "enabled": True, "config": {}}],
            "settings": {
                "model_id": "deepseek",
                "max_steps": 10,
                "token_budget": 1000,
                "no_progress_threshold": 5,
                "message_window": 5,
                "summary_trigger": 10,
                "max_tokens_per_step": 128,
                "subagent_max_concurrency": 1,
                "max_findings": 20,
                "directory_risk_top_dirs": 20,
                "prompt_profile": "full",
            },
        },
    }


def _build(skill: Path) -> dict:
    return {
        "id": "build",
        "type": "build",
        "enabled": True,
        "depends_on": ["prepare", "autofind"],
        "config": {
            "timeout_seconds": 60,
            "retry": _RETRY,
            "plugins": [{"id": "record_build_result", "enabled": True, "config": {}}],
            "settings": {
                "model_id": "deepseek",
                "max_steps": 10,
                "token_budget": 1000,
                "no_progress_threshold": 5,
                "message_window": 5,
                "summary_trigger": 10,
                "max_tokens_per_step": 128,
                "skill_path": str(skill),
            },
        },
    }


def _poc(skill: Path, settings: dict) -> dict:
    base = {
        "model_id": "deepseek",
        "max_steps": 10,
        "token_budget": 1000,
        "no_progress_threshold": 5,
        "message_window": 5,
        "summary_trigger": 10,
        "max_tokens_per_step": 128,
        "skill_path": str(skill),
        "build_stage_id": "build",
        "vulnerability_source_stage_ids": ["autofind"],
        "audit_skill_path": str(skill),
        "audit_max_concurrency": 4,
        "poc_subagent_max_concurrency": 2,
        "poc_candidate_cap": 6,
        "channel_reserved_slots": 2,
        "poc_candidate_cap_oversubscribe_ratio": 1.5,
        "audit_reroute_slots": 2,
        "audit_reroute_confidence_below": 0.6,
    }
    base.update(settings)
    return {
        "id": "poc",
        "type": "poc",
        "enabled": True,
        "depends_on": ["build", "autofind"],
        "config": {
            "timeout_seconds": 60,
            "retry": _RETRY,
            "plugins": [
                {"id": "record_audit_verdict", "enabled": True, "config": {}},
                {"id": "record_poc_result", "enabled": True, "config": {}},
            ],
            "settings": base,
        },
    }


def _config(stages: list[dict]) -> ExperimentConfig:
    return ExperimentConfig.model_validate(
        {
            "schema_version": 14,
            "name": "t",
            "target": {"path": str(Path.cwd()), "languages": ["python"]},
            "models": _models(),
            "stages": stages,
        }
    )


@pytest.fixture()
def skill(tmp_path: Path) -> Path:
    p = tmp_path / "SKILL.md"
    p.write_text("# skill", encoding="utf-8")
    return p


def test_poc_with_autofind_source_passes(skill: Path) -> None:
    config = _config([_prepare(), _autofind(), _build(skill), _poc(skill, {})])
    _validate_agent_stages(config, build_plugin_registry())


def test_poc_fails_without_source(skill: Path) -> None:
    config = _config(
        [_prepare(), _autofind(), _build(skill), _poc(skill, {"vulnerability_source_stage_ids": []})]
    )
    with pytest.raises(ValueError, match="缺少漏洞来源"):
        _validate_agent_stages(config, build_plugin_registry())


def test_poc_fails_when_source_stage_missing(skill: Path) -> None:
    config = _config(
        [
            _prepare(),
            _autofind(),
            _build(skill),
            _poc(skill, {"vulnerability_source_stage_ids": ["ghost"]}),
        ]
    )
    with pytest.raises(ValueError, match="ghost"):
        _validate_agent_stages(config, build_plugin_registry())


def test_poc_fails_when_source_stage_not_autonomous_discovery(skill: Path) -> None:
    config = _config(
        [
            _prepare(),
            _autofind(),
            _build(skill),
            _poc(skill, {"vulnerability_source_stage_ids": ["build"]}),
        ]
    )
    with pytest.raises(ValueError, match="autonomous_discovery"):
        _validate_agent_stages(config, build_plugin_registry())


def test_poc_fails_when_build_stage_missing(skill: Path) -> None:
    poc = _poc(skill, {})
    poc["depends_on"] = ["autofind"]
    config = _config([_prepare(), _autofind(), poc])
    # poc settings build_stage_id=build 指向未启用 stage
    with pytest.raises(ValueError, match="build_stage_id"):
        _validate_agent_stages(config, build_plugin_registry())


def test_build_requires_skill_file(tmp_path: Path) -> None:
    config = _config([_prepare(), _autofind(), _build(tmp_path / "missing.md")])
    with pytest.raises(ValueError, match="skill_path"):
        _validate_agent_stages(config, build_plugin_registry())


def test_report_requires_skill_file(tmp_path: Path) -> None:
    report = {
        "id": "report",
        "type": "report",
        "enabled": True,
        "depends_on": [],
        "config": {
            "timeout_seconds": 60,
            "retry": _RETRY,
            "plugins": [{"id": "record_report_result", "enabled": True, "config": {}}],
            "settings": {
                "model_id": "deepseek",
                "max_steps": 10,
                "token_budget": 1000,
                "no_progress_threshold": 5,
                "message_window": 5,
                "summary_trigger": 10,
                "max_tokens_per_step": 128,
                "skill_path": str(tmp_path / "missing.md"),
                "subagent_max_concurrency": 2,
                "cve_candidate_cap": 3,
            },
        },
    }
    config = _config([_prepare(), report])
    with pytest.raises(ValueError, match="skill_path"):
        _validate_agent_stages(config, build_plugin_registry())
