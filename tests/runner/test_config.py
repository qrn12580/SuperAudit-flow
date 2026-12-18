"""三源配置严格模型的校验行为。"""

from __future__ import annotations

import yaml
from pydantic import ValidationError

import pytest

from vulnscan.runner.config import (
    CommonGeneralConfig,
    ExperimentConfig,
    LanguageGeneralConfig,
    ProjectConfig,
)


def _project_raw(**overrides):
    raw = {
        "schema_version": 4,
        "name": "strict-config",
        "model": "muse-spark",
        "target": {"path": "/tmp/target", "languages": ["python"]},
        "stages": {
            "prepare": True,
            "autofind": False,
            "build": False,
            "poc": False,
            "report": True,
        },
    }
    raw.update(overrides)
    return raw


def test_project_rejects_unknown_top_level_field() -> None:
    raw = _project_raw(pipeline={})
    try:
        ProjectConfig.model_validate(raw)
    except ValidationError as exc:
        assert "pipeline" in str(exc)
    else:
        raise AssertionError("多余顶层字段未被拒绝")


def test_project_rejects_removed_segment_switch() -> None:
    stages = _project_raw()["stages"]
    stages["static"] = True
    try:
        ProjectConfig.model_validate(_project_raw(stages=stages))
    except ValidationError as exc:
        assert "static" in str(exc)
    else:
        raise AssertionError("已移除的 Segment 开关未被拒绝")


def test_project_rejects_multi_language() -> None:
    raw = _project_raw()
    raw["target"]["languages"] = ["java", "javascript"]
    try:
        ProjectConfig.model_validate(raw)
    except ValidationError as exc:
        assert "单语言" in str(exc)
    else:
        raise AssertionError("多语言声明未被拒绝")


def test_project_rejects_missing_segment_switches() -> None:
    raw = _project_raw()
    del raw["stages"]["poc"]
    try:
        ProjectConfig.model_validate(raw)
    except ValidationError as exc:
        assert "poc" in str(exc)
    else:
        raise AssertionError("Segment 缺项未被拒绝")


def _model_raw() -> dict:
    return {
        "id": "deepseek",
        "provider": "openai_compatible",
        "api_style": "chat_completions",
        "model": "deepseek-chat",
        "base_url": None,
        "api_key_env": "DEEPSEEK_API_KEY",
        "timeout_seconds": 60,
        "max_retries": 1,
        "temperature": None,
        "seed": None,
    }


def test_common_rejects_duplicate_model_ids() -> None:
    model = _model_raw()
    with pytest.raises(ValidationError, match="id 必须唯一"):
        CommonGeneralConfig.model_validate({"schema_version": 2, "models": [model, dict(model)]})


def test_common_rejects_enabled_on_model_entry() -> None:

    model = _model_raw()
    model["enabled"] = True
    with pytest.raises(ValidationError, match="enabled"):
        CommonGeneralConfig.model_validate({"schema_version": 2, "models": [model]})


def test_language_catalog_rejects_enabled_and_duplicate_types() -> None:
    entry = {
        "id": "prepare",
        "type": "prepare",
        "enabled": True,
        "depends_on": [],
        "config": {},
    }
    try:
        LanguageGeneralConfig.model_validate(
            {"schema_version": 3, "language": "go", "stages": [entry]}
        )
    except ValidationError as exc:
        assert "enabled" in str(exc)
    else:
        raise AssertionError("目录条目中的 enabled 未被拒绝")

    duplicate = [
        {
            "id": "one",
            "type": "prepare",
            "depends_on": [],
            "config": {},
        },
        {
            "id": "two",
            "type": "prepare",
            "depends_on": [],
            "config": {},
        },
    ]
    with pytest.raises(ValidationError, match="一型一实例"):
        LanguageGeneralConfig.model_validate(
            {"schema_version": 3, "language": "go", "stages": duplicate}
        )


def test_effective_experiment_config_requires_schema_v14() -> None:
    stage = {
        "id": "prepare",
        "type": "prepare",
        "enabled": True,
        "depends_on": [],
        "config": {},
    }
    base = {
        "name": "versioned",
        "target": {"path": "/tmp", "languages": ["go"]},
        "models": [],
        "stages": [stage],
    }
    for version in (5, 6, 9, 10, 13):
        try:
            ExperimentConfig.model_validate({"schema_version": version, **base})
        except ValidationError:
            continue
        raise AssertionError(f"schema_version {version} 未被拒绝")
    value = ExperimentConfig.model_validate({"schema_version": 14, **base})
    assert value.schema_version == 14


def test_synthesized_yaml_roundtrip(tmp_path) -> None:
    """合成产物的 YAML 文本必须能原样通过 模型回读。"""

    from vulnscan.runner.synthesis import load_and_synthesize

    catalog = {
        "schema_version": 3,
        "language": "go",
        "stages": [
            {
                "id": "prepare",
                "type": "prepare",
                "depends_on": [],
                "config": {
                    "timeout_seconds": 60,
                    "retry": {
                        "initial_interval_seconds": 0,
                        "backoff_factor": 1,
                        "max_interval_seconds": 0,
                        "max_attempts": 1,
                        "jitter": False,
                    },
                    "plugins": [],
                    "settings": {"copy_exclude_names": [".git"]},
                },
            }
        ],
    }
    root = tmp_path / "configs"
    (root / "general").mkdir(parents=True)
    (root / "general" / "common.yaml").write_text(
        yaml.safe_dump({"schema_version": 2, "models": [_model_raw()]}),
        encoding="utf-8",
    )
    (root / "general" / "go.yaml").write_text(yaml.safe_dump(catalog), encoding="utf-8")
    project_path = root / "project" / "roundtrip.yaml"
    project_path.parent.mkdir(parents=True)
    project_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 4,
                "name": "roundtrip",
                "model": "deepseek",
                "target": {"path": str(tmp_path), "languages": ["go"]},
                "stages": {
                    "prepare": True,
                    "autofind": False,
                    "build": False,
                    "poc": False,
                    "report": False,
                },
            }
        ),
        encoding="utf-8",
    )

    synthesized = load_and_synthesize(project_path)

    assert synthesized.value.schema_version == 14
    reread = ExperimentConfig.model_validate(yaml.safe_load(synthesized.raw_yaml))
    assert reread == synthesized.value


def test_project_schema_v3_with_old_switches_rejected() -> None:

    import pytest
    from pydantic import ValidationError

    old = _project_raw()
    old["schema_version"] = 3
    with pytest.raises(ValidationError):
        ProjectConfig.model_validate(old)
