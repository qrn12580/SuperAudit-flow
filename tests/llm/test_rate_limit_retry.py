"""429 传输层退避重试测试。

覆盖：随机化指数退避的递增区间、重试耗尽抛末次异常、未配置时不重试、 非 429 异常不重试、ModelConfig 三字段一致性校验。
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from openai import RateLimitError
from pydantic import ValidationError

from vulnscan.llm.openai_provider import OpenAIChatProvider
from vulnscan.runner.config import ModelConfig


def _rate_limit_error() -> RateLimitError:
    request = httpx.Request("POST", "https://example.com/v1/chat/completions")
    response = httpx.Response(429, request=request)
    return RateLimitError(
        "Upstream request failed: Endpoint is unavailable", response=response, body=None
    )


class _Message:
    def __init__(self, content: str) -> None:
        self.content = content


class _Choice:
    def __init__(self, message: _Message) -> None:
        self.message = message


class _Response:
    def __init__(self, content: str) -> None:
        self.choices = [_Choice(_Message(content))]


class _Completions:
    """前 fail_times 次抛 429，之后返回成功响应；记录调用次数。"""

    def __init__(self, fail_times: int, exc: Exception | None = None) -> None:
        self.fail_times = fail_times
        self.exc = exc
        self.calls = 0

    def create(self, **_kwargs: Any) -> _Response:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise self.exc if self.exc is not None else _rate_limit_error()
        return _Response("ok")


class _Chat:
    def __init__(self, completions: _Completions) -> None:
        self.completions = completions


class _Client:
    def __init__(self, completions: _Completions) -> None:
        self.chat = _Chat(completions)


class _Sink:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def record_llm_interaction(self, value: dict[str, Any]) -> None:
        self.records.append(value)


def _provider(
    client: _Client,
    *,
    retries: int | None = None,
    base: float | None = None,
    cap: float | None = None,
) -> OpenAIChatProvider:
    kwargs: dict[str, Any] = {}
    if retries is not None:
        kwargs.update(
            rate_limit_max_retries=retries,
            rate_limit_backoff_base_seconds=base,
            rate_limit_backoff_cap_seconds=cap,
        )
    return OpenAIChatProvider(
        client=client,
        model_id="longcat2.5-preview",
        provider_name="openai_compatible",
        api_style="chat_completions",
        model="longcat-2.5-preview-free",
        interaction_sink=_Sink(),
        **kwargs,
    )


def _complete(provider: OpenAIChatProvider) -> dict[str, str]:
    from vulnscan.llm.base import ChatMessage

    return provider.complete([ChatMessage(role="user", content="hi")])


def test_retry_succeeds_with_increasing_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    """两次 429 后成功：退避区间逐次翻倍且被 cap 截断（uniform 取中点验证）。"""

    monkeypatch.setattr(
        "vulnscan.llm.openai_provider.random.uniform", lambda low, high: (low + high) / 2
    )
    sleeps: list[float] = []
    monkeypatch.setattr("vulnscan.llm.openai_provider.time.sleep", sleeps.append)

    completions = _Completions(fail_times=2)
    provider = _provider(_Client(completions), retries=3, base=5.0, cap=90.0)
    result = _complete(provider)

    assert result["content"] == "ok"
    # 区间 [base, min(cap, base*2^n)] 的中点：[5,10]→7.5、[5,20]→12.5
    assert sleeps == [7.5, 12.5]
    assert completions.calls == 3


def test_retry_exhausted_raises_last_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """持续 429：重试耗尽后抛最后一次 RateLimitError，不静默吞错。"""

    monkeypatch.setattr("vulnscan.llm.openai_provider.time.sleep", lambda _s: None)
    completions = _Completions(fail_times=99)
    provider = _provider(_Client(completions), retries=2, base=1.0, cap=2.0)

    with pytest.raises(RateLimitError):
        _complete(provider)
    # 初始 1 次 + 重试 2 次
    assert completions.calls == 3


def test_retry_disabled_when_not_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    """未配置 rate_limit_*：不启用外层重试，429 直接传播。"""

    monkeypatch.setattr(
        "vulnscan.llm.openai_provider.time.sleep",
        lambda _s: pytest.fail("未配置时不得 sleep"),
    )
    completions = _Completions(fail_times=1)
    provider = _provider(_Client(completions))

    with pytest.raises(RateLimitError):
        _complete(provider)
    assert completions.calls == 1


def test_non_rate_limit_error_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    """非 429 异常（如 5xx/连接错误）不在外层重试范围内，原样传播。"""

    monkeypatch.setattr(
        "vulnscan.llm.openai_provider.time.sleep",
        lambda _s: pytest.fail("非 429 异常不得重试"),
    )
    completions = _Completions(fail_times=99, exc=RuntimeError("boom"))
    provider = _provider(_Client(completions), retries=3, base=1.0, cap=2.0)

    with pytest.raises(RuntimeError):
        _complete(provider)
    assert completions.calls == 1


def _model_config(**extra: Any) -> ModelConfig:
    fields: dict[str, Any] = {
        "id": "m",
        "provider": "openai_compatible",
        "api_style": "chat_completions",
        "model": "m-1",
        "base_url": "https://example.com/v1",
        "api_key_env": "M_KEY",
        "timeout_seconds": 180,
        "max_retries": 4,
        "temperature": None,
        "seed": None,
        "reasoning_effort": None,
    }
    fields.update(extra)
    return ModelConfig(**fields)


def test_model_config_rate_limit_fields_consistency() -> None:
    """三字段必须同现；cap >= base > 0；全部缺省合法。"""

    _model_config()
    _model_config(
        rate_limit_max_retries=6,
        rate_limit_backoff_base_seconds=5.0,
        rate_limit_backoff_cap_seconds=90.0,
    )
    with pytest.raises(ValidationError):
        _model_config(rate_limit_max_retries=6)
    with pytest.raises(ValidationError):
        _model_config(
            rate_limit_max_retries=6,
            rate_limit_backoff_base_seconds=5.0,
        )
    with pytest.raises(ValidationError):
        _model_config(
            rate_limit_max_retries=6,
            rate_limit_backoff_base_seconds=90.0,
            rate_limit_backoff_cap_seconds=5.0,
        )
    with pytest.raises(ValidationError):
        _model_config(
            rate_limit_max_retries=-1,
            rate_limit_backoff_base_seconds=5.0,
            rate_limit_backoff_cap_seconds=90.0,
        )
