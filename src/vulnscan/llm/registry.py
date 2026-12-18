"""具名模型资源注册表。"""

from __future__ import annotations

import os
import uuid
from typing import Any, Protocol

from vulnscan.llm.base import ChatProvider
from vulnscan.llm.openai_provider import OpenAIChatProvider
from vulnscan.runner.config import ModelConfig


class InteractionSink(Protocol):
    def record_llm_interaction(self, value: dict[str, Any]) -> None: ...


class ModelRegistry:
    """按 Model ID 延迟创建客户端，不提供隐式默认模型。"""

    def __init__(
        self,
        configs: list[ModelConfig],
        sink: InteractionSink,
        session_id: str | None = None,
    ) -> None:
        self._configs = {config.id: config for config in configs}
        self._sink = sink
        self._providers: dict[str, ChatProvider] = {}
        # LLM 供应方会话标识：优先 experiment_id（一次 run 一个，供应侧可按
        # 会话聚合/亲和路由）；缺省回退随机 id（单进程多 registry 场景）。
        self._session_id = session_id or uuid.uuid4().hex

    def get(self, model_id: str) -> ChatProvider:
        try:
            config = self._configs[model_id]
        except KeyError as exc:
            raise ValueError(f"无法识别的 Model ID: {model_id}") from exc
        if model_id not in self._providers:
            self._providers[model_id] = self._create(config)
        return self._providers[model_id]

    def _create(self, config: ModelConfig) -> ChatProvider:
        if config.provider not in {"openai", "openai_compatible"}:
            raise ValueError(f"暂不支持的 Model Provider: {config.provider}")
        api_key = os.environ.get(config.api_key_env)
        if not api_key:
            raise ValueError(f"Model {config.id} 所需环境变量未提供: {config.api_key_env}")
        return OpenAIChatProvider(
            model_id=config.id,
            provider_name=config.provider,
            api_style=config.api_style,
            model=config.model,
            api_key=api_key,
            base_url=config.base_url,
            timeout_seconds=config.timeout_seconds,
            max_retries=config.max_retries,
            temperature=config.temperature,
            seed=config.seed,
            reasoning_effort=config.reasoning_effort,
            enable_thinking=config.enable_thinking,
            rate_limit_max_retries=config.rate_limit_max_retries,
            rate_limit_backoff_base_seconds=config.rate_limit_backoff_base_seconds,
            rate_limit_backoff_cap_seconds=config.rate_limit_backoff_cap_seconds,
            interaction_sink=self._sink,
            session_id=self._session_id,
        )
