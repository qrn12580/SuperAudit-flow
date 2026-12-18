"""候选消费 Stage 的降级输入工具。

候选消费 Stage（dataflow_analysis / verification / consolidation / poc）在 候选提供者
failed/skipped 时以空/部分输入降级真实执行，输出携带 ``degraded_inputs`` 溯源。本模块统一「提供者输出缺失」的读取语义：

- 提供者结局非 completed（failed/skipped）→ 缺失输出按空输入降级处理；- 提供者结局 completed 而输出缺失/不符合契约 →
仍抛异常（诚实失败， 不把配置错误伪装成降级）；- 结局记录不存在（如单元测试直接调用 handler）→ 视为未知而非不健康， 走严格路径（真实执行中依赖屏障保证
depends_on 成员必有终态结局）；- 提供者降级完成（completed + degraded）→ 输出真实存在，正常读取—— 降级性已由提供者自身的
degraded 标记表达，消费者不重复标注。
"""

from __future__ import annotations

from typing import Any


def provider_unhealthy(outcomes: dict[str, Any], stage_id: str | None) -> bool:
    """提供者 Stage 结局显式记录为非 completed（failed/skipped）即不健康。"""

    if not stage_id:
        return False
    outcome = outcomes.get(stage_id)
    return isinstance(outcome, dict) and outcome.get("status") != "completed"


def degraded_inputs(outcomes: dict[str, Any], stage_ids: list[str | None]) -> list[str]:
    """返回结局非 completed 的提供者 Stage id 清单（降级输入溯源）。"""

    return sorted({stage_id for stage_id in stage_ids if provider_unhealthy(outcomes, stage_id)})


def tolerant_list(
    outputs: dict[str, Any],
    outcomes: dict[str, Any],
    stage_id: str | None,
    field: str,
    *,
    consumer: str,
) -> list[Any]:
    """读取提供者输出的 list 字段；提供者不健康时降级为空列表。"""

    if not stage_id:
        return []
    output = outputs.get(stage_id)
    if isinstance(output, dict) and isinstance(output.get(field), list):
        return output[field]
    if provider_unhealthy(outcomes, stage_id):
        return []
    raise ValueError(f"{consumer} 输入 Stage {stage_id} 缺少 {field}")
