"""fetch_advisories agent_tool：查 GitHub Security Advisories（GHSA），对照已知漏洞。

对应 opencode 的 ctx_fetch_and_index。用标准库 urllib 查 GitHub Advisories API，
返回指定包/生态系统的已知漏洞公告列表，帮 agent 对照确认/去重发现。零新依赖（仅标准库 urllib）。
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.runtime import PluginContext, PluginExecution

_GHSA_URL = "https://api.github.com/advisories"


class FetchAdvisoriesConfig(BaseModel):
    """部署参数：请求超时。"""

    model_config = ConfigDict(extra="forbid")

    timeout_seconds: int = Field(gt=0, default=30)


class FetchAdvisoriesArgs(BaseModel):
    """LLM 调用入参：包名 + 生态系统。"""

    model_config = ConfigDict(extra="forbid")

    package: str
    ecosystem: Literal["npm", "pip", "maven", "composer", "go"] = "npm"


async def run_fetch_advisories(
    _context: PluginContext, config: FetchAdvisoriesConfig, args: FetchAdvisoriesArgs
) -> PluginExecution:
    """查 GHSA，返回该包的已知公告列表。失败必抛异常（遵循约束 8）。"""

    params = urllib.parse.urlencode(
        {"ecosystem": args.ecosystem, "affects": args.package, "per_page": 30}
    )
    url = f"{_GHSA_URL}?{params}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "SuperAudit/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=config.timeout_seconds) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"GHSA API 返回 HTTP {exc.code}: {exc.reason}") from exc
    except Exception as exc:
        raise RuntimeError(f"获取 GHSA 公告失败: {exc}") from exc
    if not isinstance(data, list):
        raise RuntimeError(f"GHSA API 返回非预期格式: {type(data).__name__}")
    advisories = [
        {
            "ghsa_id": item.get("ghsa_id"),
            "severity": item.get("severity"),
            "summary": (item.get("summary") or "")[:200],
            "cve_id": item.get("cve_id"),
            "url": item.get("html_url"),
        }
        for item in data[:30]
        if isinstance(item, dict)
    ]
    return PluginExecution(
        output={
            "package": args.package,
            "ecosystem": args.ecosystem,
            "advisories": advisories,
            "count": len(advisories),
        },
        updates={},
        metrics={"count": len(advisories)},
    )
