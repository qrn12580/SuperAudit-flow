from vulnscan.llm.base import ChatMessage
from vulnscan.llm.openai_provider import OpenAIChatProvider, create_openai_client


class FakeResponses:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def create(self, **kwargs: object) -> object:
        self.calls.append(kwargs)

        class Response:
            output_text = '{"decision":"keep","reason":"source is externally reachable"}'

        return Response()


class FakeClient:
    def __init__(self) -> None:
        self.responses = FakeResponses()


def test_openai_provider_requests_structured_json() -> None:
    fake = FakeClient()
    provider = OpenAIChatProvider(
        client=fake,
        model_id="test",
        provider_name="openai",
        api_style="responses",
        model="gpt-test",
    )

    output = provider.complete_json(
        messages=[ChatMessage(role="user", content="classify candidate")],
        schema_name="candidate_decision",
        json_schema={
            "type": "object",
            "properties": {"decision": {"type": "string"}, "reason": {"type": "string"}},
            "required": ["decision", "reason"],
            "additionalProperties": False,
        },
    )

    call = fake.responses.calls[0]
    assert call["model"] == "gpt-test"
    assert call["text"]["format"]["type"] == "json_schema"
    assert output["decision"] == "keep"


def test_create_openai_client_uses_runtime_api_settings(monkeypatch) -> None:
    """YAML-backed API settings should be passed into the OpenAI SDK client."""
    captured: dict[str, object] = {}

    class CapturingOpenAI:
        def __init__(self, **kwargs: object) -> None:
            captured.update(kwargs)

    monkeypatch.setattr("vulnscan.llm.openai_provider.OpenAI", CapturingOpenAI)

    create_openai_client(
        api_key="sk-local-test",
        base_url="https://llm.example.test/v1",
        timeout_seconds=90,
        max_retries=3,
    )

    assert captured["api_key"] == "sk-local-test"
    assert captured["base_url"] == "https://llm.example.test/v1"
    assert captured["timeout"] == 90
    assert captured["max_retries"] == 3
