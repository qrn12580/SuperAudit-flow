"""LangGraph State 定义。"""

from __future__ import annotations

from typing import Annotated, Any, TypedDict


def merge_stage_outputs(
    left: dict[str, Any] | None,
    right: dict[str, Any] | None,
) -> dict[str, Any]:
    """合并并行 Stage 输出，并拒绝同一 Stage ID 被重复写入。"""

    merged = dict(left or {})
    for stage_id, output in (right or {}).items():
        if stage_id in merged:
            raise ValueError(f"Stage 输出重复: {stage_id}")
        merged[stage_id] = output
    return merged


def merge_stage_outcomes(
    left: dict[str, Any] | None,
    right: dict[str, Any] | None,
) -> dict[str, Any]:
    """合并并行 Stage 结局，拒绝同一 Stage ID 重复写入。"""

    merged = dict(left or {})
    for stage_id, outcome in (right or {}).items():
        if stage_id in merged:
            raise ValueError(f"Stage 结局重复: {stage_id}")
        merged[stage_id] = outcome
    return merged


class WorkflowState(TypedDict, total=False):
    """整条 LangGraph 共享的最小状态。"""

    experiment_id: str
    target_path: str
    working_path: str
    languages: list[str]
    runtime_resources: dict[str, Any]
    stage_outputs: Annotated[dict[str, Any], merge_stage_outputs]
    stage_outcomes: Annotated[dict[str, Any], merge_stage_outcomes]
