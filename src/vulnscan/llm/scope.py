"""为模型交互补充 Stage、Plugin 和 Attempt 归属。"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Iterator


@dataclass(frozen=True)
class InteractionScope:
    stage_id: str | None = None
    plugin_id: str | None = None
    attempt_id: str | None = None


_CURRENT_SCOPE: ContextVar[InteractionScope] = ContextVar(
    "superaudit_llm_interaction_scope",
    default=InteractionScope(),
)


def current_interaction_scope() -> InteractionScope:
    return _CURRENT_SCOPE.get()


@contextmanager
def interaction_scope(
    *,
    stage_id: str | None = None,
    plugin_id: str | None = None,
    attempt_id: str | None = None,
) -> Iterator[None]:
    """在一次调用链内声明模型交互归属，退出后自动恢复。"""

    previous = _CURRENT_SCOPE.get()
    token = _CURRENT_SCOPE.set(
        InteractionScope(
            stage_id=stage_id if stage_id is not None else previous.stage_id,
            plugin_id=plugin_id if plugin_id is not None else previous.plugin_id,
            attempt_id=attempt_id if attempt_id is not None else previous.attempt_id,
        )
    )
    try:
        yield
    finally:
        _CURRENT_SCOPE.reset(token)
