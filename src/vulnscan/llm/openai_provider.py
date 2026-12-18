"""OpenAI Responses API provider."""

from __future__ import annotations

import json
import random
import time
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from openai import OpenAI, RateLimitError

from vulnscan.llm.base import ChatMessage, ContextOverflowError
from vulnscan.llm.scope import current_interaction_scope
from vulnscan.logging_utils import get_logger

logger = get_logger(__name__)


def _is_context_overflow_error(exc: BaseException) -> bool:
    """识别上下文溢出类错误（400 maximum context length / too many tokens 等）。

    OpenAI 兼容供应方的消息文案各异，按状态码 + 关键词组合判定；误判的代价只是多一次降档压缩，漏判才会导致 run 直接失败。
    """

    status = getattr(exc, "status_code", None)
    message = str(exc).lower()
    if status == 400 or "400" in message:
        keywords = (
            "maximum context length",
            "context length exceeded",
            "context window",
            "too many tokens",
            "input tokens exceeded",
            "prompt is too long",
        )
        return any(keyword in message for keyword in keywords)
    return False


# 仅对 opencode 域注入，其他供应方零影响；会话值用 experiment_id（一次 run 一个），供应侧可按会话聚合与亲和路由。
_OPENCODE_SESSION_HEADER = "x-opencode-session"


def opencode_session_headers(base_url: str | None, session_id: str | None) -> dict[str, str]:
    """返回 opencode 端点的会话头；非 opencode 域或缺会话值时返回空 dict。"""

    if not session_id or not base_url:
        return {}
    host = urlparse(base_url).hostname or ""
    if "opencode" not in host.lower():
        return {}
    return {_OPENCODE_SESSION_HEADER: session_id}


def create_openai_client(
    api_key: str | None = None,
    base_url: str | None = None,
    timeout_seconds: int | None = None,
    max_retries: int = 2,
    default_headers: dict[str, str] | None = None,
) -> OpenAI:
    """Create an OpenAI SDK client from runtime configuration."""
    kwargs: dict[str, Any] = {"max_retries": max_retries}
    # Only pass explicit connection settings when YAML supplied them.
    if api_key:
        kwargs["api_key"] = api_key
    if base_url:
        kwargs["base_url"] = base_url
    if timeout_seconds is not None:
        kwargs["timeout"] = timeout_seconds
    if default_headers:
        kwargs["default_headers"] = default_headers
    logger.info(
        "creating OpenAI client base_url_configured=%s timeout=%s", bool(base_url), timeout_seconds
    )
    return OpenAI(**kwargs)


def _messages_to_responses_input(
    messages: list[dict[str, object]],
) -> list[dict[str, Any]]:
    """把 Chat Completions 消息序列转换为 Responses API 的 input items。

    - system / user / assistant 纯文本 → 同 role 的 message item；- assistant.tool_calls →
    逐个 function_call item；- role=tool 的工具结果 → function_call_output item（以 call_id
    关联）。reasoning item 不回传：兼容端点已验证无此要求，保持消息流简单。
    """

    items: list[dict[str, Any]] = []
    for message in messages:
        role = message.get("role")
        content = message.get("content")
        if role == "tool":
            items.append(
                {
                    "type": "function_call_output",
                    "call_id": str(message.get("tool_call_id") or ""),
                    "output": (
                        content
                        if isinstance(content, str)
                        else json.dumps(content, ensure_ascii=False)
                    ),
                }
            )
            continue
        if role == "assistant":
            if isinstance(content, str) and content:
                items.append({"role": "assistant", "content": content})
            for call in message.get("tool_calls") or []:
                function = call.get("function", {})
                items.append(
                    {
                        "type": "function_call",
                        "call_id": str(call.get("id") or ""),
                        "name": str(function.get("name") or ""),
                        "arguments": str(function.get("arguments") or "{}"),
                    }
                )
            continue
        if not isinstance(content, str):
            content = json.dumps(content, ensure_ascii=False)
        items.append({"role": str(role or "user"), "content": content})
    return items


def extract_cache_usage(usage: dict[str, Any] | None) -> tuple[int | None, int | None]:
    """从三种 usage 方言提取 (缓存命中 tokens, 缓存缺失 tokens)。

    DeepSeek 方言：prompt_cache_hit_tokens / prompt_cache_miss_tokens；Responses
    方言：input_tokens_details.cached_tokens，miss = 输入 - 命中；Chat Completions 方言：
    prompt_tokens_details.cached_tokens，miss = prompt_tokens - 命中。Agent Runtime
    的缓存记账与交互封存共用此函数。
    """

    if not isinstance(usage, dict):
        return None, None
    if usage.get("prompt_cache_hit_tokens") is not None:
        return (
            usage.get("prompt_cache_hit_tokens"),
            usage.get("prompt_cache_miss_tokens"),
        )
    prompt = usage.get("prompt_tokens")
    if not isinstance(prompt, int):
        prompt = usage.get("input_tokens")
    for key in ("input_tokens_details", "prompt_tokens_details"):
        details = usage.get(key)
        if isinstance(details, dict) and details.get("cached_tokens") is not None:
            cached = details["cached_tokens"]
            miss = prompt - cached if isinstance(prompt, int) else None
            return cached, miss
    return None, None


class OpenAIChatProvider:
    """OpenAI adapter that requests strict structured JSON."""

    def __init__(
        self,
        client: Any | None = None,
        *,
        model_id: str,
        provider_name: str,
        api_style: str,
        model: str,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout_seconds: int | None = None,
        max_retries: int = 2,
        temperature: float | None = None,
        seed: int | None = None,
        reasoning_effort: str | None = None,
        enable_thinking: bool | None = None,
        rate_limit_max_retries: int | None = None,
        rate_limit_backoff_base_seconds: float | None = None,
        rate_limit_backoff_cap_seconds: float | None = None,
        interaction_sink: Any | None = None,
        session_id: str | None = None,
    ) -> None:
        """Create the provider with an injectable client for tests."""
        self.client = client or create_openai_client(
            api_key=api_key,
            base_url=base_url,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            default_headers=opencode_session_headers(base_url, session_id),
        )
        self.model_id = model_id
        self.provider_name = provider_name
        self.api_style = api_style
        self.model = model
        self.temperature = temperature
        self.seed = seed
        self.reasoning_effort = reasoning_effort
        self.enable_thinking = enable_thinking
        # 429 传输层退避重试：参数全部来自模型条目 YAML， 未配置（null/缺省）=不启用，维持 SDK 内置 max_retries 行为。
        self.rate_limit_max_retries = rate_limit_max_retries or 0
        self.rate_limit_backoff_base_seconds = rate_limit_backoff_base_seconds
        self.rate_limit_backoff_cap_seconds = rate_limit_backoff_cap_seconds
        if self.rate_limit_max_retries:
            if not rate_limit_backoff_base_seconds or not rate_limit_backoff_cap_seconds:
                raise ValueError(
                    "rate_limit_max_retries 启用时必须同时声明 "
                    "rate_limit_backoff_base_seconds 与 rate_limit_backoff_cap_seconds"
                )
            if rate_limit_backoff_cap_seconds < rate_limit_backoff_base_seconds:
                raise ValueError(
                    "rate_limit_backoff_cap_seconds 不得小于 rate_limit_backoff_base_seconds"
                )
        self.interaction_sink = interaction_sink
        if api_style == "responses" and seed is not None:
            raise ValueError("responses api_style 不支持 seed；请在 YAML 中设为 null")
        if api_style not in {"responses", "chat_completions"}:
            raise ValueError(f"不支持的 api_style: {api_style}")
        # 思考强度：两种方言均支持——responses 注入 request["reasoning"]={"effort":...}；chat_completions
        # 注入顶层 reasoning_effort 参数（DeepSeek 原生接受 low/medium/high，medium 由端点映射为 high；OpenAI
        # gpt-5 系 chat 接口同样接受）。null=不发送，各模型条目自担显式性。思考开关（Qwen3/llamacpp）：responses 方言无
        # chat_template_kwargs， 配置非 null 属配置误解——与 reasoning_effort 的旧拦截对称显式报错。
        if api_style == "responses" and enable_thinking is not None:
            raise ValueError(
                f"enable_thinking={enable_thinking!r} 仅支持 chat_completions "
                "api_style（经 chat_template_kwargs 透传）；请在 YAML 中设为 null"
            )

    def _rate_limit_retry(self, call: Any) -> Any:
        """对单次 SDK 调用做 429 外层退避重试。

        SDK 内置 max_retries 面向秒级抖动（退避上限约 8s），扛不住端点 分钟级 429 波动。外层重试由模型条目 YAML 显式声明：第 n
        次失败后 sleep random.uniform(base, min(cap, base*2^n))——区间随机化退避，避免多 worker
        同步重试风暴。仅捕获 RateLimitError（HTTP 429），其他异常原样传播；重试耗尽抛 最后一次异常，不静默吞错。
        """

        attempts = self.rate_limit_max_retries
        for failure in range(attempts + 1):
            try:
                return call()
            except RateLimitError as exc:
                if failure >= attempts:
                    raise
                upper = min(
                    self.rate_limit_backoff_cap_seconds,
                    self.rate_limit_backoff_base_seconds * (2 ** (failure + 1)),
                )
                delay = random.uniform(self.rate_limit_backoff_base_seconds, upper)
                logger.warning(
                    "LLM 429 退避重试 model=%s retry=%d/%d sleep=%.1fs error=%s",
                    self.model_id,
                    failure + 1,
                    attempts,
                    delay,
                    exc,
                )
                time.sleep(delay)
        raise AssertionError("unreachable")

    def complete(
        self,
        messages: list[ChatMessage],
    ) -> dict[str, str]:
        """Plain text completion via Chat Completions.

        Returns a dict with a ``content`` key holding the model's response text.
        Used by the MD report generator and other callers that need free-form text
        rather than structured JSON.
        """
        if self.api_style == "responses":
            request: dict[str, Any] = {
                "model": self.model,
                "input": [message.model_dump() for message in messages],
            }
            if self.temperature is not None:
                request["temperature"] = self.temperature
            # 思考强度透传：null=不传维持端点默认
            if self.reasoning_effort is not None:
                request["reasoning"] = {"effort": self.reasoning_effort}
            started_at = datetime.now(UTC)
            try:
                response = self._rate_limit_retry(lambda: self.client.responses.create(**request))
                content = response.output_text
                parsed = {"content": content, "role": "assistant"}
                self._record_interaction(
                    endpoint="responses.create",
                    request=request,
                    raw_output=content,
                    parsed_output=parsed,
                    started_at=started_at,
                    response=response,
                )
                return parsed
            except Exception as exc:
                self._record_interaction(
                    endpoint="responses.create",
                    request=request,
                    raw_output=None,
                    parsed_output=None,
                    started_at=started_at,
                    error=exc,
                )
                raise
        logger.info("requesting OpenAI text completion model=%s", self.model)
        request = self._chat_request(messages)
        started_at = datetime.now(UTC)
        try:
            response = self._rate_limit_retry(
                lambda: self.client.chat.completions.create(**request)
            )
            content = response.choices[0].message.content or ""
            parsed = {"content": content, "role": "assistant"}
            self._record_interaction(
                endpoint="chat.completions.create",
                request=request,
                raw_output=content,
                parsed_output=parsed,
                started_at=started_at,
                response=response,
            )
            return parsed
        except Exception as exc:
            self._record_interaction(
                endpoint="chat.completions.create",
                request=request,
                raw_output=None,
                parsed_output=None,
                started_at=started_at,
                error=exc,
            )
            raise

    def complete_with_tools(
        self,
        messages: list[dict[str, object]],
        tools: list[dict[str, object]],
        max_tokens: int | None = None,
    ) -> dict[str, object]:
        """带工具的补全（function-calling）。

        两种 api_style 都支持：chat_completions 走 function 字典嵌套格式；responses 走扁平 tools +
        input items（function_call / function_call_output）， 输出统一解析回 chat 语义的
        message/tool_calls 结构，调用方无感。
        """

        if self.api_style == "responses":
            return self._complete_with_tools_via_responses(messages, tools, max_tokens)
        if not tools:
            raise ValueError("complete_with_tools 至少需要一个工具")
        logger.info(
            "requesting OpenAI tool-aware completion model=%s tools=%d",
            self.model,
            len(tools),
        )
        request: dict[str, Any] = {"model": self.model, "messages": messages}
        if self.temperature is not None:
            request["temperature"] = self.temperature
        if self.seed is not None:
            request["seed"] = self.seed
        if max_tokens is not None:
            request["max_tokens"] = max_tokens
        # 思考强度：chat_completions 顶层参数，null=不发送。
        if self.reasoning_effort is not None:
            request["reasoning_effort"] = self.reasoning_effort
        request["tools"] = [{"type": "function", "function": tool} for tool in tools]
        # 思考开关透传（Qwen3/llamacpp）：null=不传维持端点默认。
        # extra_body 经 create(**request) 展开为 SDK 的 extra_body 关键字参数，
        # 仅被兼容端点消费（llamacpp chat_template_kwargs），云端 API 不受影响。
        if self.enable_thinking is not None:
            request["extra_body"] = {
                "chat_template_kwargs": {"enable_thinking": self.enable_thinking}
            }
        started_at = datetime.now(UTC)
        try:
            response = self._rate_limit_retry(
                lambda: self.client.chat.completions.create(**request)
            )
            if not response.choices:
                raise ValueError("API 返回空 choices")
            message = response.choices[0].message
            content = message.content or ""
            # DeepSeek thinking 模式（推理模型）要求把 reasoning_content 回传给 API，
            # 否则下一次请求携带该 assistant 消息时会被拒绝。
            reasoning_content = getattr(message, "reasoning_content", None)
            raw_tool_calls = getattr(message, "tool_calls", None) or []
            tool_calls = [
                {
                    "id": call.id,
                    "function": {
                        "name": call.function.name,
                        "arguments": call.function.arguments or "{}",
                    },
                }
                for call in raw_tool_calls
            ]
            usage_obj = getattr(response, "usage", None)
            usage_dump = None
            if usage_obj is not None and hasattr(usage_obj, "model_dump"):
                usage_dump = usage_obj.model_dump()
            # reasoning_content 仅在真实产出时回传：None 时省略键——llamacpp 等
            # 本地引擎对 present-but-null 的字符串字段直接 500
            # （json.exception.type_error.302 type must be string, but is null），
            # 且该 assistant 消息会进入历史被后续请求回传。
            assistant_msg: dict[str, Any] = {"role": "assistant", "content": content}
            if reasoning_content is not None:
                assistant_msg["reasoning_content"] = reasoning_content
            parsed = {
                "message": assistant_msg,
                "tool_calls": tool_calls or None,
                "usage": usage_dump,
            }
            self._record_interaction(
                endpoint="chat.completions.create",
                request=request,
                raw_output=content,
                parsed_output=parsed,
                started_at=started_at,
                response=response,
            )
            return parsed
        except Exception as exc:
            self._record_interaction(
                endpoint="chat.completions.create",
                request=request,
                raw_output=None,
                parsed_output=None,
                started_at=started_at,
                error=exc,
            )
            if _is_context_overflow_error(exc):
                raise ContextOverflowError(str(exc)) from exc
            raise

    def _complete_with_tools_via_responses(
        self,
        messages: list[dict[str, object]],
        tools: list[dict[str, object]],
        max_tokens: int | None = None,
    ) -> dict[str, object]:
        """Responses API 风格的工具补全。

        tools 扁平化（name/description/parameters 顶层），消息转 input items；输出从 output items
        收集 function_call，文本取 output_text。
        """

        if not tools:
            raise ValueError("complete_with_tools 至少需要一个工具")
        request: dict[str, Any] = {
            "model": self.model,
            "input": _messages_to_responses_input(messages),
            "tools": [
                {
                    "type": "function",
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool.get("parameters", {"type": "object"}),
                }
                for tool in tools
            ],
        }
        if self.temperature is not None:
            request["temperature"] = self.temperature
        if max_tokens is not None:
            request["max_output_tokens"] = max_tokens
        # 思考强度透传：null=不传维持端点默认
        if self.reasoning_effort is not None:
            request["reasoning"] = {"effort": self.reasoning_effort}
        started_at = datetime.now(UTC)
        try:
            response = self._rate_limit_retry(lambda: self.client.responses.create(**request))
            tool_calls = [
                {
                    "id": item.call_id,
                    "function": {
                        "name": item.name,
                        "arguments": item.arguments or "{}",
                    },
                }
                for item in (getattr(response, "output", None) or [])
                if getattr(item, "type", None) == "function_call"
            ]
            content = getattr(response, "output_text", None) or ""
            usage_obj = getattr(response, "usage", None)
            usage_dump = (
                usage_obj.model_dump()
                if usage_obj is not None and hasattr(usage_obj, "model_dump")
                else None
            )
            # responses 方言无 reasoning_content 概念——不携带该键（null 会被
            # llamacpp 类本地引擎 500，见 chat_completions 分支注释）。
            parsed = {
                "message": {"role": "assistant", "content": content},
                "tool_calls": tool_calls or None,
                "usage": usage_dump,
            }
            self._record_interaction(
                endpoint="responses.create",
                request=request,
                raw_output=content,
                parsed_output=parsed,
                started_at=started_at,
                response=response,
            )
            return parsed
        except Exception as exc:
            self._record_interaction(
                endpoint="responses.create",
                request=request,
                raw_output=None,
                parsed_output=None,
                started_at=started_at,
                error=exc,
            )
            if _is_context_overflow_error(exc):
                raise ContextOverflowError(str(exc)) from exc
            raise

    def complete_json(
        self,
        messages: list[ChatMessage],
        schema_name: str,
        json_schema: dict[str, object],
    ) -> dict[str, object]:
        """Request a strict JSON-schema response and parse its output text.

        端点类型完全由 YAML 的 api_style 决定；失败时不切换端点。
        """
        logger.info(
            "requesting OpenAI structured response model=%s schema=%s", self.model, schema_name
        )
        if self.api_style == "responses":
            request: dict[str, Any] = {
                "model": self.model,
                "input": [message.model_dump() for message in messages],
                "text": {
                    "format": {
                        "type": "json_schema",
                        "name": schema_name,
                        "schema": json_schema,
                        "strict": True,
                    }
                },
            }
            if self.temperature is not None:
                request["temperature"] = self.temperature
            started_at = datetime.now(UTC)
            try:
                response = self._rate_limit_retry(lambda: self.client.responses.create(**request))
                raw_output = response.output_text
                parsed = json.loads(raw_output)
                self._record_interaction(
                    endpoint="responses.create",
                    request=request,
                    raw_output=raw_output,
                    parsed_output=parsed,
                    started_at=started_at,
                    response=response,
                )
                return parsed
            except Exception as resp_err:
                self._record_interaction(
                    endpoint="responses.create",
                    request=request,
                    raw_output=None,
                    parsed_output=None,
                    started_at=started_at,
                    error=resp_err,
                )
                raise
        return self._complete_json_via_chat(messages, schema_name, json_schema)

    def complete_json_cached(
        self,
        system_prompt: str,
        user_content: str,
        schema_name: str,
        json_schema: dict[str, object],
    ) -> dict[str, object]:
        """Prompt-cache 优化的 JSON 补全。

        将 system_prompt + JSON schema 合并到首条 system message（静态缓存前缀）， 变动内容放在 user
        message 末尾。DeepSeek 自动缓存相同前缀以减少 token 消耗。
        """

        schema_hint = json.dumps(json_schema, ensure_ascii=False)
        full_system = (
            f"{system_prompt}\n\n"
            f"Respond with a single JSON object that strictly conforms to "
            f"this JSON schema (schema name: {schema_name}). "
            f"Output ONLY valid minified JSON with no markdown fences, no "
            f"commentary and no surrounding text.\n\nSchema:\n{schema_hint}"
        )
        messages = [
            ChatMessage(role="system", content=full_system),
            ChatMessage(role="user", content=user_content),
        ]
        if self.api_style == "responses":
            return self._complete_json_via_responses(messages)
        request = self._chat_request(
            messages,
            response_format={"type": "json_object"},
        )
        return self._execute_json_chat(request)

    def _complete_json_via_chat(
        self,
        messages: list[ChatMessage],
        schema_name: str,
        json_schema: dict[str, object],
    ) -> dict[str, object]:
        """Structured-JSON completion via Chat Completions (JSON object mode).

        DeepSeek and other OpenAI-compatible providers expose Chat Completions but
        not the Responses endpoint. We enforce structure by enabling JSON object
        mode and embedding the JSON schema in the prompt.
        """
        schema_hint = json.dumps(json_schema, ensure_ascii=False)
        augmented = list(messages) + [
            ChatMessage(
                # role=user 而非 system：llamacpp/Qwen 等本地引擎 chat 模板要求
                # system 唯一且在开头，尾部追加 schema 指令会触发 Jinja raise。
                role="user",
                content=(
                    f"Respond with a single JSON object that strictly conforms to "
                    f"this JSON schema (schema name: {schema_name}). "
                    f"Output ONLY valid minified JSON with no markdown fences, no "
                    f"commentary and no surrounding text.\n\nSchema:\n{schema_hint}"
                ),
            )
        ]
        if self.api_style == "responses":
            return self._complete_json_via_responses(augmented)
        request = self._chat_request(
            augmented,
            response_format={"type": "json_object"},
        )
        return self._execute_json_chat(request)

    def _complete_json_via_responses(self, messages: list[ChatMessage]) -> dict[str, Any]:
        """Structured-JSON completion via Responses API（api_style=responses 专用）。

        部分 Responses-only 端点（如 opencode zen）不暴露 Chat Completions， JSON 结构不靠端点级
        json_object 模式而是纯 prompt 约束（schema 已 嵌 system message），响应经宽容解析 + 3 次重试兜底——与
        _execute_json_chat 同语义。
        """

        request: dict[str, Any] = {
            "model": self.model,
            "input": [message.model_dump() for message in messages],
        }
        if self.temperature is not None:
            request["temperature"] = self.temperature
        if self.reasoning_effort is not None:
            request["reasoning"] = {"effort": self.reasoning_effort}
        max_parse_retries = 3
        for attempt in range(max_parse_retries):
            started_at = datetime.now(UTC)
            response = None
            raw_output = None
            try:
                response = self._rate_limit_retry(lambda: self.client.responses.create(**request))
                raw_output = response.output_text or ""
                parsed = _robust_json_loads(raw_output)
                self._record_interaction(
                    endpoint="responses.create",
                    request=request,
                    raw_output=raw_output,
                    parsed_output=parsed,
                    started_at=started_at,
                    response=response,
                )
                return parsed
            except (json.JSONDecodeError, ValueError) as parse_err:
                self._record_interaction(
                    endpoint="responses.create",
                    request=request,
                    raw_output=raw_output,
                    parsed_output=None,
                    started_at=started_at,
                    response=response,
                    error=parse_err,
                )
                if attempt < max_parse_retries - 1:
                    logger.warning(
                        "JSON 解析失败 (attempt=%d/%d)，重试中…",
                        attempt + 1,
                        max_parse_retries,
                    )
                    continue
                raise

    def _chat_request(
        self,
        messages: list[ChatMessage],
        *,
        response_format: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        request: dict[str, Any] = {
            "model": self.model,
            "messages": [message.model_dump() for message in messages],
        }
        if response_format is not None:
            request["response_format"] = response_format
        if self.temperature is not None:
            request["temperature"] = self.temperature
        if self.seed is not None:
            request["seed"] = self.seed
        # 思考强度：chat_completions 顶层参数，null=不发送。
        if self.reasoning_effort is not None:
            request["reasoning_effort"] = self.reasoning_effort
        # 思考开关透传（Qwen3/llamacpp）：null=不传维持端点默认
        if self.enable_thinking is not None:
            request["extra_body"] = {
                "chat_template_kwargs": {"enable_thinking": self.enable_thinking}
            }
        return request

    def _execute_json_chat(self, request: dict[str, Any]) -> dict[str, Any]:
        """发送 Chat Completions 请求并解析 JSON。

        JSON 解析失败时立即重试最多 3 次。API 层错误（503/500/timeout）由 OpenAI SDK 内置的 max_retries
        处理。
        """

        max_parse_retries = 3
        for attempt in range(max_parse_retries):
            started_at = datetime.now(UTC)
            response = None
            raw_output = None
            try:
                response = self._rate_limit_retry(
                    lambda: self.client.chat.completions.create(**request)
                )
                if not response.choices:
                    raise ValueError("API 返回空 choices")
                raw_output = response.choices[0].message.content or ""
                parsed = _robust_json_loads(raw_output)
                self._record_interaction(
                    endpoint="chat.completions.create",
                    request=request,
                    raw_output=raw_output,
                    parsed_output=parsed,
                    started_at=started_at,
                    response=response,
                )
                return parsed
            except (json.JSONDecodeError, ValueError) as parse_err:
                self._record_interaction(
                    endpoint="chat.completions.create",
                    request=request,
                    raw_output=raw_output,
                    parsed_output=None,
                    started_at=started_at,
                    response=response,
                    error=parse_err,
                )
                if attempt < max_parse_retries - 1:
                    logger.warning(
                        "JSON 解析失败 (attempt=%d/%d)，重试中…",
                        attempt + 1,
                        max_parse_retries,
                    )
                    continue
                raise
            except Exception as exc:
                self._record_interaction(
                    endpoint="chat.completions.create",
                    request=request,
                    raw_output=None,
                    parsed_output=None,
                    started_at=started_at,
                    error=exc,
                )
                raise
        raise RuntimeError("unreachable")

    def _record_interaction(
        self,
        *,
        endpoint: str,
        request: dict[str, Any],
        raw_output: str | None,
        parsed_output: dict[str, Any] | None,
        started_at: datetime,
        response: Any | None = None,
        error: BaseException | None = None,
    ) -> None:
        if self.interaction_sink is None:
            return
        finished_at = datetime.now(UTC)
        scope = current_interaction_scope()
        usage = getattr(response, "usage", None) if response is not None else None
        if usage is not None and hasattr(usage, "model_dump"):
            usage = usage.model_dump()
        cache_hit, cache_miss = extract_cache_usage(usage)
        self.interaction_sink.record_llm_interaction(
            {
                "interaction_id": uuid.uuid4().hex,
                "model_id": self.model_id,
                "provider": self.provider_name,
                "model": self.model,
                "stage_id": scope.stage_id,
                "plugin_id": scope.plugin_id,
                "attempt_id": scope.attempt_id,
                "endpoint": endpoint,
                "started_at": started_at,
                "finished_at": finished_at,
                "duration_ms": round((finished_at - started_at).total_seconds() * 1000, 3),
                "request": request,
                "raw_output": raw_output,
                "parsed_output": parsed_output,
                "usage": usage,
                "prompt_cache_hit_tokens": cache_hit,
                "prompt_cache_miss_tokens": cache_miss,
                "error": (
                    {"type": type(error).__name__, "message": str(error)}
                    if error is not None
                    else None
                ),
            }
        )


def _robust_json_loads(content: str) -> dict[str, Any]:
    """解析模型 JSON 输出，容忍 Markdown 代码块包裹。"""

    stripped = content.strip()
    # 剥离 ```json ... ``` 或 ``` ... ``` 包裹
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        stripped = "\n".join(lines).strip()

    value = json.loads(stripped)
    if not isinstance(value, dict):
        raise ValueError("模型输出必须是 JSON object")
    return value
