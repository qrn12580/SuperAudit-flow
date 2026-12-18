"""具名模型资源；公开对象延迟导入以保持包依赖单向。"""

from __future__ import annotations

from typing import Any

__all__ = [
    "ChatMessage",
    "ChatProvider",
    "ModelRegistry",
    "OpenAIChatProvider",
    "interaction_scope",
]


def __getattr__(name: str) -> Any:
    if name in {"ChatMessage", "ChatProvider"}:
        from vulnscan.llm.base import ChatMessage, ChatProvider

        return {"ChatMessage": ChatMessage, "ChatProvider": ChatProvider}[name]
    if name == "ModelRegistry":
        from vulnscan.llm.registry import ModelRegistry

        return ModelRegistry
    if name == "OpenAIChatProvider":
        from vulnscan.llm.openai_provider import OpenAIChatProvider

        return OpenAIChatProvider
    if name == "interaction_scope":
        from vulnscan.llm.scope import interaction_scope

        return interaction_scope
    raise AttributeError(name)
