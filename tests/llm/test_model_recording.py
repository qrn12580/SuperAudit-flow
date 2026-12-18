from __future__ import annotations

from types import SimpleNamespace

import pytest

from vulnscan.llm.base import ChatMessage
from vulnscan.llm.openai_provider import OpenAIChatProvider
from vulnscan.llm.scope import interaction_scope


class RecordingSink:
    def __init__(self) -> None:
        self.items: list[dict] = []

    def record_llm_interaction(self, value: dict) -> None:
        self.items.append(value)


class FakeResponses:
    def create(self, **_kwargs):
        return SimpleNamespace(
            output_text='{"decision":"keep"}',
            usage=SimpleNamespace(model_dump=lambda: {"input_tokens": 3, "output_tokens": 2}),
        )


class FakeClient:
    def __init__(self) -> None:
        self.responses = FakeResponses()


class FailingResponses:
    def create(self, **_kwargs):
        raise RuntimeError("endpoint failed")


class MustNotCallChat:
    class completions:
        @staticmethod
        def create(**_kwargs):
            raise AssertionError("不允许隐式切换到 Chat Completions")


def test_model_interaction_records_exact_request_output_and_scope() -> None:
    sink = RecordingSink()
    provider = OpenAIChatProvider(
        client=FakeClient(),
        model_id="primary",
        provider_name="openai",
        api_style="responses",
        model="test-model",
        interaction_sink=sink,
    )

    with interaction_scope(stage_id="verification", plugin_id="semantic", attempt_id="01"):
        result = provider.complete_json(
            [ChatMessage(role="user", content="judge")],
            "verdict",
            {"type": "object"},
        )

    assert result == {"decision": "keep"}
    assert len(sink.items) == 1
    interaction = sink.items[0]
    assert interaction["model_id"] == "primary"
    assert interaction["stage_id"] == "verification"
    assert interaction["plugin_id"] == "semantic"
    assert interaction["attempt_id"] == "01"
    assert interaction["request"]["input"] == [{"role": "user", "content": "judge"}]
    assert interaction["raw_output"] == '{"decision":"keep"}'
    assert interaction["parsed_output"] == {"decision": "keep"}


def test_responses_failure_does_not_fall_back_to_another_endpoint() -> None:
    sink = RecordingSink()
    client = SimpleNamespace(responses=FailingResponses(), chat=MustNotCallChat())
    provider = OpenAIChatProvider(
        client=client,
        model_id="primary",
        provider_name="openai",
        api_style="responses",
        model="test-model",
        interaction_sink=sink,
    )

    with pytest.raises(RuntimeError, match="endpoint failed"):
        provider.complete_json(
            [ChatMessage(role="user", content="judge")],
            "verdict",
            {"type": "object"},
        )

    assert len(sink.items) == 1
    assert sink.items[0]["endpoint"] == "responses.create"
    assert sink.items[0]["error"]["type"] == "RuntimeError"
