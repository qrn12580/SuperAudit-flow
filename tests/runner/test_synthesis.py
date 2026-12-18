"""三源配置合成测试（精简五阶段版）。"""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnscan.runner.synthesis import load_and_synthesize


def _project(
    config_tree,
    *,
    segments: dict[str, bool],
    language: str = "java",
    name: str = "synth-test",
) -> Path:
    return config_tree.project(name=name, target=".", language=language, segments=segments)


def _enabled_types(config_tree, project_path: Path) -> list[str]:
    result = load_and_synthesize(project_path)
    return [stage.type for stage in result.value.stages if stage.enabled]


FULL_SEGMENTS = {"prepare": True, "autofind": True, "build": True, "poc": True, "report": True}


def test_autofind_only_expands_prepare_and_autofind(config_tree) -> None:
    types = _enabled_types(
        config_tree,
        _project(config_tree, segments={"prepare": True, "autofind": True}),
    )
    assert types == ["prepare", "autonomous_discovery"]


def test_full_flow_expands_exactly_five_stages(config_tree) -> None:
    result = load_and_synthesize(_project(config_tree, segments=FULL_SEGMENTS, name="five"))
    stages = {stage.id: stage for stage in result.value.stages}
    assert set(stages) == {"prepare", "autofind", "build", "poc", "report"}
    assert [s.type for s in result.value.stages] == [
        "prepare",
        "autonomous_discovery",
        "build",
        "poc",
        "report",
    ]
    assert stages["autofind"].depends_on == ["prepare"]
    assert stages["build"].depends_on == ["prepare", "autofind"]
    assert stages["poc"].depends_on == ["build", "autofind"]
    assert stages["report"].depends_on == ["autofind", "build", "poc"]
    # 不存在已移除阶段/Joern 插件
    raw = result.raw_yaml
    for removed in ("static_discovery", "verification", "consolidation", "proliferation", "joern"):
        assert removed not in raw
    assert "tree_sitter_indexer" not in raw


def test_placeholder_replaced_with_project_name_and_model(config_tree) -> None:
    project_path = _project(
        config_tree,
        segments=FULL_SEGMENTS,
        name="placeholder-proj",
    )
    result = load_and_synthesize(project_path)
    raw = result.raw_yaml
    assert "$EXPERIMENT_NAME" not in raw
    assert "$MODEL_ID" not in raw
    assert "placeholder-proj" in raw
    assert raw.count("project_name: placeholder-proj") >= 1
    for stage in result.value.stages:
        if stage.type in ("autonomous_discovery", "build", "poc", "report"):
            assert stage.config["settings"]["model_id"] == "test-model"


def test_sources_record_content_hashes(config_tree) -> None:
    result = load_and_synthesize(_project(config_tree, segments={"prepare": True}, name="hashed"))
    kinds = {item["kind"]: item for item in result.sources}
    assert set(kinds) == {"project", "common", "language"}
    assert all(len(item["content_sha256"]) == 64 for item in kinds.values())
    assert kinds["project"]["schema_version"] == 4


def test_report_absent_channel_references_become_null(config_tree) -> None:
    result = load_and_synthesize(
        _project(
            config_tree,
            segments={"prepare": True, "report": True},
            name="report-null-refs",
        )
    )
    by_id = {stage.id: stage for stage in result.value.stages}
    settings = by_id["report"].config["settings"]
    assert settings["autonomous_discovery_stage_id"] is None
    assert settings["build_stage_id"] is None
    assert settings["poc_stage_id"] is None


def test_poc_references_autofind_source(config_tree) -> None:
    result = load_and_synthesize(_project(config_tree, segments=FULL_SEGMENTS, name="poc-refs"))
    settings = {s.id: s for s in result.value.stages}["poc"].config["settings"]
    assert settings["build_stage_id"] == "build"
    assert settings["vulnerability_source_stage_ids"] == ["autofind"]


def test_poc_without_autofind_source_fails(config_tree) -> None:
    with pytest.raises(ValueError, match="漏洞来源不可用"):
        load_and_synthesize(
            _project(
                config_tree,
                segments={"prepare": True, "build": True, "poc": True},
                name="poc-no-source",
            )
        )


def test_poc_without_build_fails(config_tree) -> None:
    with pytest.raises(ValueError, match="build 阶段未启用"):
        load_and_synthesize(
            _project(
                config_tree,
                segments={"prepare": True, "autofind": True, "poc": True},
                name="poc-no-build",
            )
        )


def test_unknown_stage_reference_fails_loudly(config_tree) -> None:
    catalog = config_tree.load_production_catalog("java")
    for entry in catalog["stages"]:
        if entry["type"] == "report":
            entry["config"]["settings"]["autonomous_discovery_stage_id"] = "typo-stage"
    config_tree.write_catalog("java.yaml", catalog)

    with pytest.raises(ValueError, match="不存在的 Stage id"):
        load_and_synthesize(_project(config_tree, segments=FULL_SEGMENTS, name="bad-ref"))


def test_missing_catalog_entry_for_enabled_segment_fails(config_tree) -> None:
    catalog = config_tree.load_production_catalog("java")
    catalog["stages"] = [
        entry for entry in catalog["stages"] if entry["type"] != "autonomous_discovery"
    ]
    config_tree.write_catalog("java.yaml", catalog)

    with pytest.raises(ValueError, match="autofind"):
        load_and_synthesize(
            _project(
                config_tree,
                segments={"prepare": True, "autofind": True},
                name="missing-entry",
            )
        )


def test_language_mismatch_between_project_and_catalog_fails(config_tree) -> None:
    with pytest.raises(ValueError, match="不一致|不存在"):
        load_and_synthesize(
            _project(
                config_tree,
                segments={"prepare": True},
                language="ruby",
                name="lang-mismatch",
            )
        )


def test_catalog_hardcoded_model_id_rejected(config_tree) -> None:
    catalog = config_tree.load_production_catalog("java")
    for entry in catalog["stages"]:
        if entry["type"] == "autonomous_discovery":
            entry["config"]["settings"]["model_id"] = "hardcoded-model"
    config_tree.write_catalog("java.yaml", catalog)

    with pytest.raises(ValueError, match="MODEL_ID"):
        load_and_synthesize(_project(config_tree, segments={"prepare": True, "autofind": True}))


def test_rust_catalog_synthesizes_five_stages(config_tree) -> None:
    result = load_and_synthesize(
        _project(config_tree, segments=FULL_SEGMENTS, language="rust", name="rust-flow")
    )
    assert [s.type for s in result.value.stages] == [
        "prepare",
        "autonomous_discovery",
        "build",
        "poc",
        "report",
    ]
    assert "joern" not in result.raw_yaml


@pytest.mark.parametrize("language", ["javascript", "python", "java", "go", "php", "rust"])
def test_all_language_templates_synthesize_full_flow(config_tree, language: str) -> None:
    result = load_and_synthesize(
        _project(config_tree, segments=FULL_SEGMENTS, language=language, name=f"full-{language}")
    )
    assert len(result.value.stages) == 5
