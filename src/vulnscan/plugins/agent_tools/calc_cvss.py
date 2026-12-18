"""calc_cvss agent_tool：CVSS 3.1 向量的确定性计算。

分数来自 cvss 库的确定性计算而非模型估算，杜绝 report agent 编造评分；与 src/vulnscan/cvss_calc.py 共享同一计算内核语义。
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from vulnscan.plugins.runtime import PluginContext, PluginExecution


class CalcCvssConfig(BaseModel):
    """calc_cvss 无部署参数，仍显式提供空 config。"""

    model_config = ConfigDict(extra="forbid")


class CalcCvssArgs(BaseModel):
    """LLM 调用入参：完整的 CVSS 3.1 向量字符串。"""

    model_config = ConfigDict(extra="forbid")

    vector: str


async def run_calc_cvss(
    _context: PluginContext, _config: CalcCvssConfig, args: CalcCvssArgs
) -> PluginExecution:
    """解析 CVSS 向量并返回基础得分与严重等级；非法向量必抛异常。"""

    try:
        from cvss import CVSS3
    except ImportError as exc:  # pragma: no cover - 依赖缺失属环境错误
        raise RuntimeError("cvss 依赖未安装；请在 pyproject.toml 声明并 uv sync") from exc
    try:
        parsed = CVSS3(args.vector.strip())
    except Exception as exc:
        raise ValueError(f"CVSS 向量解析失败: {args.vector!r} ({exc})") from exc
    # cvss 库 2.x/3.x 统一 API：base_score/vector 为属性，severities()
    # 为方法并返回 (基础/时间/环境) 三元组。报告使用基础等级的小写形式。
    return PluginExecution(
        output={
            "vector": parsed.vector,
            "base_score": round(float(parsed.base_score), 1),
            "severity": str(parsed.severities()[0]).lower(),
        },
        updates={},
        metrics={"base_score": round(float(parsed.base_score), 1)},
    )
