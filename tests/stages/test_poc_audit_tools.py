"""覆盖：深审 reviewer 工具集对称分离、步数预算与临期提醒常数、 initial message 的提交与节约纪律。"""

from __future__ import annotations

from vulnscan.stages.poc import (
    _AUDIT_MAX_STEPS,
    _AUDIT_SUBMIT_REMINDER_STEP,
    _AUDIT_SUBMIT_REMINDER_TEXT,
    _audit_initial_message,
    _audit_reviewer_toolset,
)


def _tool_list(names: list[str]) -> list[dict[str, object]]:
    return [{"name": name} for name in names]


def test_audit_reviewer_toolset_excludes_poc_only_tools() -> None:
    """对称分离：reviewer 拿不到 record_poc_result / gen_evidence。"""

    tools = _tool_list(
        [
            "read_file",
            "run_shell",
            "write_file",
            "search_code",
            "record_audit_verdict",
            "record_poc_result",
            "gen_evidence",
        ]
    )
    plugin_map = {str(t["name"]): object() for t in tools}

    audit_tools, audit_plugin_map = _audit_reviewer_toolset(tools, plugin_map)

    assert [t["name"] for t in audit_tools] == [
        "read_file",
        "run_shell",
        "write_file",
        "search_code",
        "record_audit_verdict",
    ]
    assert "record_poc_result" not in audit_plugin_map
    assert "gen_evidence" not in audit_plugin_map
    assert "record_audit_verdict" in audit_plugin_map


def test_audit_step_budget_and_reminder_pinned() -> None:

    assert _AUDIT_MAX_STEPS == 28
    assert _AUDIT_SUBMIT_REMINDER_STEP == _AUDIT_MAX_STEPS - 3
    assert "record_audit_verdict" in _AUDIT_SUBMIT_REMINDER_TEXT


def test_audit_initial_message_carries_submit_and_economy_discipline() -> None:
    message = _audit_initial_message({"id": "cand-001", "channels": ["autofind"]})

    assert "record_audit_verdict" in message
    assert "cand-001" in message
    assert "节约" in message


def test_audit_initial_message_carries_threat_model_block() -> None:
    """缺失时显式声明。"""

    from vulnscan.stages.agent_runtime import render_threat_model_block

    message = _audit_initial_message(
        {"id": "cand-001", "channels": ["autofind"]},
        threat_model_block=render_threat_model_block(
            {
                "project_type": "框架库",
                "assets": "上层应用数据",
                "entry_points": "公开 API",
                "trust_boundaries": "上层不可信调用者",
                "attack_surface": "SQL 渲染链",
                "auth_model": "",
                "danger_areas": [],
            }
        ),
    )
    assert "威胁建模" in message
    assert "框架库" in message
    assert "cand-001" in message

    missing = _audit_initial_message(
        {"id": "cand-002", "channels": ["autofind"]}, threat_model_block=""
    )
    assert "cand-002" in missing
