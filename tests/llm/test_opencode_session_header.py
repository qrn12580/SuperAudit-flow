"""opencode 端点 x-opencode-session 会话头注入的回归测试。"""

from __future__ import annotations

from vulnscan.llm.openai_provider import opencode_session_headers


def test_opencode_base_url_gets_session_header() -> None:
    headers = opencode_session_headers("https://opencode.ai/zen/go/v1", "exp-001")
    assert headers == {"x-opencode-session": "exp-001"}


def test_non_opencode_base_url_gets_no_header() -> None:
    for base_url in (
        "https://api.deepseek.com",
        "https://openrouter.ai/api/v1",
        "http://localhost:5051/v1",
    ):
        assert opencode_session_headers(base_url, "exp-001") == {}


def test_missing_session_or_base_url_gets_no_header() -> None:
    assert opencode_session_headers("https://opencode.ai/zen/go/v1", None) == {}
    assert opencode_session_headers(None, "exp-001") == {}


def test_provider_passes_headers_to_client(monkeypatch) -> None:
    # 经 provider 构造路径验证 default_headers 透传（注入 client 会绕过创建，
    # 故以 monkeypatch 捕获 create_openai_client 的实参）。
    captured: dict = {}

    import vulnscan.llm.openai_provider as mod

    real_create = mod.create_openai_client

    def fake_create(**kwargs):
        captured.update(kwargs)
        return real_create(**kwargs)

    monkeypatch.setattr(mod, "create_openai_client", fake_create)
    mod.OpenAIChatProvider(
        model_id="muse-spark",
        provider_name="openai_compatible",
        api_style="responses",
        model="muse-spark-1.2-contributor",
        api_key="sk-test",
        base_url="https://opencode.ai/zen/go/v1",
        session_id="exp-001",
    )
    assert captured["default_headers"] == {"x-opencode-session": "exp-001"}
