"""report 前置评判：record_review_verdict 裁决协议与审查目标筛选。"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vulnscan.plugins.agent_tools.record_review_verdict import (
    RecordReviewVerdictArgs,
    RecordReviewVerdictConfig,
    run_record_review_verdict,
)
from vulnscan.stages.report import _select_review_targets


def _args(**overrides) -> RecordReviewVerdictArgs:
    base = {
        "finding_id": "af-001",
        "verdict": "accepted",
        "reasoning": "读码核实 JdbcTemplate 直接拼接（Foo.java:42），默认配置可达。",
        "code_verified": True,
        "triggerable": True,
        "attack_chain_complete": True,
        "default_config_valid": True,
        "design_intent": False,
        "precondition_strength": "none",
        "trust_boundary_impact": True,
    }
    base.update(overrides)
    return RecordReviewVerdictArgs.model_validate(base)


def test_verdict_accepted_requires_code_verified_only() -> None:
    """裁量性维度（不可触发/设计意图）交审查员综合论证，不再自动拒。"""

    with pytest.raises(ValidationError, match="code_verified"):
        _args(code_verified=False)

    # triggerable=false / design_intent=true 不再是代码层硬口径
    args = _args(triggerable=False, reasoning="触发路径依赖非默认但常见启用项。")
    assert args.verdict == "accepted"
    args = _args(design_intent=True, reasoning="名义 by design 但文档承诺相悖。")
    assert args.verdict == "accepted"


def test_verdict_rejected_tolerates_any_dimensions() -> None:
    """rejected 不设硬约束——任何合理理由均可驳回。"""

    args = _args(
        verdict="rejected",
        code_verified=True,
        triggerable=False,
        design_intent=True,
        reasoning="属声明的调用方责任（by design）。",
    )
    assert args.verdict == "rejected"


def test_verdict_downgraded_is_valid() -> None:
    args = _args(
        verdict="downgraded",
        triggerable=False,
        reasoning="真实输入校验缺陷，但不可跨信任边界利用。",
    )
    assert args.verdict == "downgraded"


@pytest.mark.anyio
async def test_run_verdict_outputs_structured_result(tmp_path) -> None:
    args = _args()

    class _Ctx:
        working_path = tmp_path

    execution = await run_record_review_verdict(_Ctx(), RecordReviewVerdictConfig(), args)
    result = execution.output["result"]
    assert result["verdict"] == "accepted"
    assert result["review_dimensions"]["precondition_strength"] == "none"
    assert set(result["review_dimensions"]) == {
        "code_verified",
        "triggerable",
        "attack_chain_complete",
        "default_config_valid",
        "design_intent",
        "precondition_strength",
        "trust_boundary_impact",
    }


def _facts(**overrides) -> dict:
    base = {
        "autonomous_findings": [
            {"id": "af-001"},
            {"id": "af-002"},
        ],
        "poc_results": [
            {"source_finding_id": "af-001", "status": "confirmed"},
            {"source_finding_id": "af-009", "status": "inconclusive"},
        ],
        "build_result": None,
    }
    base.update(overrides)
    return base


def test_select_review_targets_excludes_confirmed() -> None:
    """poc confirmed 豁免审查；其余 autofind findings 全审。"""

    targets = _select_review_targets(_facts())
    ids = {t["review_id"] for t in targets}
    assert ids == {"af-002"}
    assert all(t["channel"] == "autofind" for t in targets)


def test_select_review_targets_empty_when_all_confirmed() -> None:
    facts = _facts(
        autonomous_findings=[{"id": "af-001"}],
    )
    assert _select_review_targets(facts) == []
