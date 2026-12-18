"""complete_with_tools 测试：tools 请求构造、tool_calls 解析、usage 提取、封存。"""

from __future__ import annotations

from typing import Any

from vulnscan.llm.openai_provider import OpenAIChatProvider


class _Function:
    def __init__(self, name: str, arguments: str) -> None:
        self.name = name
        self.arguments = arguments


class _ToolCall:
    def __init__(self, cid: str, name: str, arguments: str) -> None:
        self.id = cid
        self.function = _Function(name, arguments)


class _Message:
    def __init__(self, content: str, tool_calls: list[_ToolCall] | None) -> None:
        self.content = content
        self.tool_calls = tool_calls


class _Choice:
    def __init__(self, message: _Message) -> None:
        self.message = message


class _Response:
    def __init__(self, message: _Message, usage: _Usage | None = None) -> None:
        self.choices = [_Choice(message)]
        self.usage = usage


class _Completions:
    def __init__(self) -> None:
        self.last_request: dict[str, Any] | None = None
        self.responses: list[_Response] = []

    def create(self, **kwargs: Any) -> _Response:
        self.last_request = kwargs
        return self.responses.pop(0)


class _Chat:
    def __init__(self, completions: _Completions) -> None:
        self.completions = completions


class _Client:
    def __init__(self, completions: _Completions) -> None:
        self.chat = _Chat(completions)


class _Sink:
    def __init__(self) -> None:
        self.interactions: list[dict[str, Any]] = []

    def record_llm_interaction(self, value: dict[str, Any]) -> None:
        self.interactions.append(value)


def _provider(completions: _Completions, sink: _Sink) -> OpenAIChatProvider:
    return OpenAIChatProvider(
        client=_Client(completions),
        model_id="m",
        provider_name="openai_compatible",
        api_style="chat_completions",
        model="deepseek-chat",
        interaction_sink=sink,
    )


def test_complete_with_tools_parses_tool_calls() -> None:
    completions = _Completions()
    completions.responses.append(
        _Response(
            _Message(
                content="thinking",
                tool_calls=[_ToolCall("call_1", "read_file", '{"path":"a.py"}')],
            ),
            usage=_Usage(),
        )
    )
    sink = _Sink()
    provider = _provider(completions, sink)

    result = provider.complete_with_tools(
        [{"role": "user", "content": "go"}],
        [{"name": "read_file", "description": "d", "parameters": {"type": "object"}}],
    )

    assert result["tool_calls"] is not None
    assert result["tool_calls"][0]["function"]["name"] == "read_file"
    assert result["usage"]["total_tokens"] == 42
    request = completions.last_request
    assert request is not None
    assert request["tools"][0]["type"] == "function"
    assert sink.interactions[0]["endpoint"] == "chat.completions.create"


def test_complete_with_tools_no_tool_calls_returns_none() -> None:
    completions = _Completions()
    completions.responses.append(_Response(_Message(content="done", tool_calls=None)))
    provider = _provider(completions, _Sink())

    result = provider.complete_with_tools(
        [{"role": "user", "content": "go"}],
        [{"name": "x", "description": "d", "parameters": {"type": "object"}}],
    )

    assert result["tool_calls"] is None
    assert result["message"]["content"] == "done"


class _RespFunctionCall:
    def __init__(self, call_id: str, name: str, arguments: str) -> None:
        self.type = "function_call"
        self.call_id = call_id
        self.name = name
        self.arguments = arguments


class _RespMessageItem:
    def __init__(self, text: str) -> None:
        self.type = "message"
        self.content = [{"type": "output_text", "text": text}]


class _RespUsage:
    def model_dump(self) -> dict[str, Any]:
        return {
            "input_tokens": 520,
            "output_tokens": 126,
            "total_tokens": 646,
            "input_tokens_details": {"cached_tokens": 113},
            "output_tokens_details": {"reasoning_tokens": 73},
        }


class _RespResponse:
    def __init__(self, items: list[Any], usage: _RespUsage | None = None) -> None:
        self.output = items
        texts = []
        for item in items:
            for chunk in getattr(item, "content", None) or []:
                if isinstance(chunk, dict) and "text" in chunk:
                    texts.append(chunk["text"])
        self.output_text = "".join(texts)
        self.usage = usage


class _ResponsesEndpoint:
    def __init__(self) -> None:
        self.last_request: dict[str, Any] | None = None
        self.responses: list[_RespResponse] = []

    def create(self, **kwargs: Any) -> _RespResponse:
        self.last_request = kwargs
        return self.responses.pop(0)


class _ResponsesClient:
    def __init__(self, responses: _ResponsesEndpoint) -> None:
        self.responses = responses


def _responses_provider(endpoint: _ResponsesEndpoint, sink: _Sink) -> OpenAIChatProvider:
    return OpenAIChatProvider(
        client=_ResponsesClient(endpoint),
        model_id="m",
        provider_name="openai_compatible",
        api_style="responses",
        model="muse-spark-1.2-contributor",
        interaction_sink=sink,
    )


def test_complete_with_tools_via_responses_converts_and_parses() -> None:
    endpoint = _ResponsesEndpoint()
    endpoint.responses.append(
        _RespResponse(
            [
                _RespFunctionCall("call_1", "read_file", '{"path":"a.py"}'),
                _RespMessageItem("thinking"),
            ],
            usage=_RespUsage(),
        )
    )
    sink = _Sink()
    provider = _responses_provider(endpoint, sink)

    result = provider.complete_with_tools(
        [
            {"role": "system", "content": "be strict"},
            {"role": "user", "content": "go"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_0",
                        "function": {"name": "search", "arguments": '{"q":"x"}'},
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "call_0", "content": '{"hits":[]}'},
        ],
        [
            {
                "name": "read_file",
                "description": "d",
                "parameters": {"type": "object"},
            }
        ],
        max_tokens=512,
    )

    assert result["tool_calls"] == [
        {
            "id": "call_1",
            "function": {"name": "read_file", "arguments": '{"path":"a.py"}'},
        }
    ]
    assert result["message"]["content"] == "thinking"
    assert "reasoning_content" not in result["message"]
    assert result["usage"]["input_tokens"] == 520

    request = endpoint.last_request
    assert request["tools"][0] == {
        "type": "function",
        "name": "read_file",
        "description": "d",
        "parameters": {"type": "object"},
    }
    assert request["max_output_tokens"] == 512
    input_items = request["input"]
    assert {"role": "system", "content": "be strict"} in input_items
    assert {
        "type": "function_call",
        "call_id": "call_0",
        "name": "search",
        "arguments": '{"q":"x"}',
    } in input_items
    assert {
        "type": "function_call_output",
        "call_id": "call_0",
        "output": '{"hits":[]}',
    } in input_items

    interaction = sink.interactions[0]
    assert interaction["endpoint"] == "responses.create"
    assert interaction["prompt_cache_hit_tokens"] == 113
    assert interaction["prompt_cache_miss_tokens"] == 520 - 113


def test_complete_with_tools_via_responses_no_calls() -> None:
    endpoint = _ResponsesEndpoint()
    endpoint.responses.append(_RespResponse([_RespMessageItem("done")], usage=_RespUsage()))
    provider = _responses_provider(endpoint, _Sink())

    result = provider.complete_with_tools(
        [{"role": "user", "content": "go"}],
        [{"name": "x", "description": "d", "parameters": {"type": "object"}}],
    )

    assert result["tool_calls"] is None
    assert result["message"]["content"] == "done"


def test_deepseek_dialect_cache_fields_still_extracted() -> None:
    completions = _Completions()
    completions.responses.append(
        _Response(_Message(content="done", tool_calls=None), usage=_Usage())
    )
    sink = _Sink()
    provider = _provider(completions, sink)

    provider.complete_with_tools(
        [{"role": "user", "content": "go"}],
        [{"name": "x", "description": "d", "parameters": {"type": "object"}}],
    )

    assert sink.interactions[0]["prompt_cache_hit_tokens"] == 30
    assert sink.interactions[0]["prompt_cache_miss_tokens"] == 12


def test_chat_completions_prompt_tokens_details_cache_extracted() -> None:

    completions = _Completions()
    completions.responses.append(
        _Response(
            _Message(content="done", tool_calls=None),
            usage=_ChatCacheUsage(prompt=9017, cached=138),
        )
    )
    sink = _Sink()
    provider = _provider(completions, sink)

    provider.complete_with_tools(
        [{"role": "user", "content": "go"}],
        [{"name": "x", "description": "d", "parameters": {"type": "object"}}],
    )

    assert sink.interactions[0]["prompt_cache_hit_tokens"] == 138
    assert sink.interactions[0]["prompt_cache_miss_tokens"] == 9017 - 138


class _ChatCacheUsage:
    def __init__(self, prompt: int, cached: int) -> None:
        self._prompt = prompt
        self._cached = cached

    def model_dump(self) -> dict[str, Any]:
        return {
            "prompt_tokens": self._prompt,
            "completion_tokens": 51,
            "total_tokens": self._prompt + 51,
            "prompt_tokens_details": {"cached_tokens": self._cached},
        }


class _Usage:
    def model_dump(self) -> dict[str, int]:
        return {
            "total_tokens": 42,
            "prompt_tokens": 30,
            "completion_tokens": 12,
            "prompt_cache_hit_tokens": 30,
            "prompt_cache_miss_tokens": 12,
        }


# ── 思考强度透传：reasoning_effort 经 responses 透传 ─────────────


def test_reasoning_effort_passed_to_responses_request() -> None:
    endpoint = _ResponsesEndpoint()
    endpoint.responses.append(_RespResponse([], usage=_RespUsage()))
    provider = OpenAIChatProvider(
        client=_ResponsesClient(endpoint),
        model_id="m",
        provider_name="openai_compatible",
        api_style="responses",
        model="muse",
        reasoning_effort="low",
        interaction_sink=_Sink(),
    )

    provider.complete_with_tools(
        [{"role": "user", "content": "go"}],
        [{"name": "t", "description": "d", "parameters": {"type": "object"}}],
    )

    assert endpoint.last_request["reasoning"] == {"effort": "low"}


def test_reasoning_effort_null_omits_parameter() -> None:
    endpoint = _ResponsesEndpoint()
    endpoint.responses.append(_RespResponse([], usage=_RespUsage()))
    provider = _responses_provider(endpoint, _Sink())

    provider.complete_with_tools(
        [{"role": "user", "content": "go"}],
        [{"name": "t", "description": "d", "parameters": {"type": "object"}}],
    )

    assert "reasoning" not in endpoint.last_request


def test_reasoning_effort_injected_top_level_on_chat_completions() -> None:

    completions = _Completions()
    completions.responses.append(_Response(_Message(content="ok", tool_calls=None)))
    provider = OpenAIChatProvider(
        client=_Client(completions),
        model_id="m",
        provider_name="openai_compatible",
        api_style="chat_completions",
        model="deepseek-v4-flash",
        reasoning_effort="low",
        interaction_sink=_Sink(),
    )
    provider.complete_with_tools(
        [{"role": "user", "content": "hi"}],
        [{"name": "t", "description": "d", "parameters": {"type": "object"}}],
        128,
    )
    assert completions.last_request is not None
    assert completions.last_request["reasoning_effort"] == "low"


def test_reasoning_effort_null_omitted_on_chat_completions() -> None:
    """null=不发送：未配置思考强度的 chat 请求不得携带 reasoning_effort。"""

    completions = _Completions()
    completions.responses.append(_Response(_Message(content="ok", tool_calls=None)))
    provider = _provider(completions, _Sink())
    provider.complete_with_tools(
        [{"role": "user", "content": "hi"}],
        [{"name": "t", "description": "d", "parameters": {"type": "object"}}],
        128,
    )
    assert completions.last_request is not None
    assert "reasoning_effort" not in completions.last_request


def test_enable_thinking_injected_via_extra_body() -> None:
    """思考开关（Qwen3/llamacpp）：非 null 时经 chat_template_kwargs 透传。"""

    completions = _Completions()
    completions.responses.append(_Response(_Message(content="ok", tool_calls=None)))
    provider = OpenAIChatProvider(
        client=_Client(completions),
        model_id="m",
        provider_name="openai_compatible",
        api_style="chat_completions",
        model="qwen3.8-27b",
        enable_thinking=False,
        interaction_sink=_Sink(),
    )
    provider.complete_with_tools(
        [{"role": "user", "content": "hi"}],
        [{"name": "t", "description": "d", "parameters": {"type": "object"}}],
        128,
    )
    assert completions.last_request is not None
    assert completions.last_request["extra_body"] == {
        "chat_template_kwargs": {"enable_thinking": False}
    }


def test_enable_thinking_null_omits_extra_body() -> None:
    """null=不传维持端点默认：请求不得携带 extra_body。"""

    completions = _Completions()
    completions.responses.append(_Response(_Message(content="ok", tool_calls=None)))
    provider = _provider(completions, _Sink())
    provider.complete_with_tools(
        [{"role": "user", "content": "hi"}],
        [{"name": "t", "description": "d", "parameters": {"type": "object"}}],
        128,
    )
    assert completions.last_request is not None
    assert "extra_body" not in completions.last_request


def test_enable_thinking_rejected_on_responses_style() -> None:
    """responses 方言无 chat_template_kwargs：非 null 显式报错（对称 reasoning_effort）。"""

    import pytest

    with pytest.raises(ValueError, match="enable_thinking"):
        OpenAIChatProvider(
            client=_Client(_Completions()),
            model_id="m",
            provider_name="openai_compatible",
            api_style="responses",
            model="muse",
            enable_thinking=True,
            interaction_sink=_Sink(),
        )


def test_no_reasoning_output_omits_reasoning_content_key() -> None:
    """模型无推理输出时不得携带 reasoning_content 键。

    llamacpp 对 present-but-null 的字符串字段 500（json.exception.type_error.302 type must
    be string, but is null）： 该 assistant 消息会进入历史被下一轮请求回传。
    """

    completions = _Completions()
    completions.responses.append(_Response(_Message(content="", tool_calls=None)))
    provider = _provider(completions, _Sink())
    result = provider.complete_with_tools(
        [{"role": "user", "content": "hi"}],
        [{"name": "t", "description": "d", "parameters": {"type": "object"}}],
        128,
    )
    msg = result["message"]
    assert "reasoning_content" not in msg
