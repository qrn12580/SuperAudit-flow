"""Provider-neutral LLM interfaces."""

from __future__ import annotations

from typing import Literal, Protocol

from pydantic import BaseModel


class ContextOverflowError(Exception):
    """请求超过模型上下文窗口（Provider 返回 400 maximum context length 等）。

    Agent Runtime 捕获后触发强制压缩降档重试。
    """


class ChatMessage(BaseModel):
    """One role-tagged chat message."""

    role: Literal["system", "user", "assistant"]
    content: str


class ChatProvider(Protocol):
    """模型调用的最小 Interface。"""

    def complete(self, messages: list[ChatMessage]) -> dict[str, str]:
        """返回自由文本响应。"""

        raise NotImplementedError

    def complete_with_tools(
        self,
        messages: list[dict[str, object]],
        tools: list[dict[str, object]],
        max_tokens: int | None = None,
    ) -> dict[str, object]:
        """带工具的补全：返回 assistant 消息与可选的 tool_calls。

        返回结构::

        { "message": {"role": "assistant", "content": str | None}, "tool_calls": [
        {"id": str, "function": {"name": str, "arguments": str}} ] | None, "usage":
        {"total_tokens": int, ...} | None, }

        ``tool_calls`` 为 ``None`` 表示模型未请求工具（ReAct 循环应终止）。``arguments`` 是 JSON
        字符串，由调用方按工具入参模型校验后解析。供 autonomous_discovery 阶段的 ReAct agent 使用。
        """

        raise NotImplementedError

    def complete_json(
        self,
        messages: list[ChatMessage],
        schema_name: str,
        json_schema: dict[str, object],
    ) -> dict[str, object]:
        """Return a JSON object that conforms to the provided schema."""
        raise NotImplementedError

    def complete_json_cached(
        self,
        system_prompt: str,
        user_content: str,
        schema_name: str,
        json_schema: dict[str, object],
    ) -> dict[str, object]:
        """Prompt-cache 优化的 JSON 补全：静态前缀在前，变动内容在后。

        DeepSeek 等提供方自动缓存 prompt 前缀；将 system_prompt + schema 合并到 首条 system message
        可最大化缓存命中率。
        """
        raise NotImplementedError
