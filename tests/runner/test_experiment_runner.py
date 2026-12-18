"""精简五阶段 Runner 冒烟测试：prepare 记录封存、预检失败不建记录、语言检测观察。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from vulnscan.runner import RunnerOptions, run_experiment

_FIXTURE_TARGET = str(Path(__file__).parents[1] / "fixtures" / "java" / "rce")


def _options(log_root: Path) -> RunnerOptions:
    return RunnerOptions(
        log_root=log_root,
        require_config_in_repository=False,
        require_clean_repository=False,
        require_clean_target=False,
    )


def _disable_prepare_plugins(config_tree, language: str = "java") -> None:
    """关闭 prepare 的 codebase_memory_indexer（测试无需真实 270MB 二进制与索引缓存）。"""

    catalog = config_tree.load_production_catalog(language)
    for entry in catalog["stages"]:
        if entry["type"] == "prepare":
            for plugin in entry["config"]["plugins"]:
                plugin["enabled"] = False
    config_tree.write_catalog(f"{language}.yaml", catalog)


def test_runner_creates_complete_prepare_record(config_tree, tmp_path: Path) -> None:
    _disable_prepare_plugins(config_tree)
    config_path = config_tree.project(
        name="runner-test",
        target=_FIXTURE_TARGET,
        segments={"prepare": True},
    )

    result = run_experiment(config_path, options=_options(tmp_path / "logs"))

    assert result.status == "completed"
    record = result.record_path
    sealed = yaml.safe_load((record / "config.yaml").read_text(encoding="utf-8"))
    assert sealed["schema_version"] == 14
    assert sealed["name"] == "runner-test"
    experiment = json.loads((record / "experiment.json").read_text(encoding="utf-8"))
    assert experiment["record_schema_version"] == 12
    assert experiment["status"] == "completed"
    sources = experiment["config_sources"]["sources"]
    assert {item["kind"] for item in sources} == {"project", "common", "language"}
    assert all(item["content_sha256"] for item in sources)
    stage = json.loads((record / "stages" / "prepare" / "stage.json").read_text())
    assert stage["status"] == "completed"
    assert stage["metrics"]["file_count"] == 1
    final = json.loads((record / "final.json").read_text())
    assert final["status"] == "completed"
    assert final["stage_outputs"]["prepare"]["detected_primary_language"] == "java"


def test_preflight_failure_does_not_create_record(
    config_tree, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_path = config_tree.project(
        name="runner-test",
        target=_FIXTURE_TARGET,
        segments={"autofind": True},
    )
    log_root = tmp_path / "logs"

    monkeypatch.delenv("TEST_MODEL_API_KEY", raising=False)
    with pytest.raises(ValueError, match="所需环境变量未提供"):
        run_experiment(config_path, options=_options(log_root))

    assert not log_root.exists()


def test_mixed_language_target_declared_language_wins(config_tree, tmp_path: Path) -> None:
    _disable_prepare_plugins(config_tree, "rust")
    target = tmp_path / "mixed"
    (target / "src").mkdir(parents=True)
    (target / "bin").mkdir()
    (target / "Cargo.toml").write_text('[package]\nname = "x"\n', encoding="utf-8")
    (target / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (target / "bin" / "requirements.txt").write_text("requests\n", encoding="utf-8")

    config_path = config_tree.project(
        name="mixed-lang",
        target=str(target),
        language="rust",
        segments={"prepare": True},
    )

    result = run_experiment(config_path, options=_options(tmp_path / "logs"))

    assert result.status == "completed"
    final = json.loads((result.record_path / "final.json").read_text(encoding="utf-8"))
    prepare_out = final["stage_outputs"]["prepare"]
    assert prepare_out["declared_languages"] == ["rust"]
    assert prepare_out["detected_primary_language"] == "python"


def test_invalid_yaml_creates_no_experiment(config_tree, tmp_path: Path) -> None:
    config_path = tmp_path / "configs" / "project" / "invalid.yaml"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text("schema_version: 1\nname: missing-fields\n", encoding="utf-8")
    log_root = tmp_path / "logs"

    with pytest.raises(ValueError):
        run_experiment(config_path, options=_options(log_root))

    assert not log_root.exists()


def test_removed_segment_switch_rejected(config_tree, tmp_path: Path) -> None:
    config_path = tmp_path / "configs" / "project" / "old-segments.yaml"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 4,
                "name": "old",
                "model": "test-model",
                "target": {"path": _FIXTURE_TARGET, "languages": ["java"]},
                "stages": {
                    "prepare": True,
                    "static": True,
                    "autofind": True,
                    "build": True,
                    "poc": True,
                    "report": True,
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="static"):
        run_experiment(config_path, options=_options(tmp_path / "logs"))
