"""Stage 屏障调度注册表。

LangGraph 的 Pregel 批语义下，依赖靠图边表达必然产生超级步阻塞—— 同批最慢节点（如 65 分钟的 autofind）拖住后续全部超级步，即使后续
节点的显式依赖早已满足。本模块把"依赖等待"从图边挪到节点包装层： 每个 Stage 持有一把 asyncio.Event 与终态槽位，节点先 await 依赖事件、
再执行 handler，实现严格的依赖触发调度（static 完成即触发 dataflow/verify）。

约定： - 事件只在终态（completed/failed/skipped）set，且只 set 一次—— 无环性由 validate_workflow 的 DAG
校验保证，屏障不会死锁。- output/outcome/updates 槽位在事件 set 前写入（单事件循环内无竞态）。- handler 输入快照 = 初始
state ∪ 已完成 Stage 的 updates ∪ 已完成 Stage 的 outputs——宽松可见性（report
合法地全量读取汇总）；非依赖输出按纪律不读（跨阶段引用校验已强制 引用 ⊆ depends_on）。
"""

from __future__ import annotations

import asyncio
from typing import Any


class _StageSlot:
    """单个 Stage 的终态槽位：事件 + 输出/结局/状态更新。"""

    __slots__ = ("event", "outcome", "output", "updates")

    def __init__(self) -> None:
        self.event = asyncio.Event()
        self.outcome: dict[str, Any] | None = None
        self.output: dict[str, Any] | None = None
        self.updates: dict[str, Any] | None = None


class StageScheduler:
    """扁平图内全部启用 Stage 的屏障调度中枢。"""

    def __init__(self, stage_ids: list[str]) -> None:
        self._slots: dict[str, _StageSlot] = {stage_id: _StageSlot() for stage_id in stage_ids}

    async def wait_stages(self, stage_ids: list[str]) -> None:
        """等待指定 Stage 到达终态。

        CancelledError 在等待期间自然冒泡。
        """

        for stage_id in stage_ids:
            if stage_id not in self._slots:
                raise ValueError(f"屏障调度未注册的 Stage: {stage_id}")
        await asyncio.gather(*(self._slots[stage_id].event.wait() for stage_id in stage_ids))

    def publish(
        self,
        stage_id: str,
        *,
        outcome: dict[str, Any],
        output: dict[str, Any] | None = None,
        updates: dict[str, Any] | None = None,
    ) -> None:
        """发布终态并放行等待者。槽位先写、事件后置。"""

        slot = self._slots[stage_id]
        if slot.event.is_set():
            raise ValueError(f"Stage 终态重复发布: {stage_id}")
        slot.outcome = outcome
        slot.output = output
        slot.updates = updates
        slot.event.set()

    def outcome_snapshot(self) -> dict[str, dict[str, Any]]:
        """已完成 Stage 的结局快照（未完成的不出现）。"""

        return {
            stage_id: slot.outcome
            for stage_id, slot in self._slots.items()
            if slot.outcome is not None
        }

    def outputs_snapshot(self) -> dict[str, dict[str, Any]]:
        """已完成 Stage 的输出快照（skipped/failed 无输出，不出现）。"""

        return {
            stage_id: slot.output
            for stage_id, slot in self._slots.items()
            if slot.output is not None
        }

    def updates_snapshot(self) -> dict[str, Any]:
        """已完成 Stage 的状态更新并集（按完成序合并，键集实际不相交）。"""

        merged: dict[str, Any] = {}
        for slot in self._slots.values():
            if slot.updates is not None:
                merged.update(slot.updates)
        return merged
