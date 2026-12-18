"""record_review_verdict agent_tool：审查员 sub agent 裁决单个候选的唯一入口。

裁决直接生效 不可翻案（单一裁决权），主 report agent 收齐后凭全局视野分配 CVE 名额。代码层校验裁决自洽性（accepted
的最小硬口径）与字段完整性；不通过抛异常， 裁决被拒，审查员收到错误反馈可重试。七维审查字段与 CONTEXT.md 的 Review Verdict 词条一致。
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from vulnscan.plugins.runtime import PluginContext, PluginExecution


class RecordReviewVerdictConfig(BaseModel):
    """record_review_verdict 部署参数；YAML 中保持空 config。"""

    model_config = ConfigDict(extra="forbid")


class RecordReviewVerdictArgs(BaseModel):
    """审查员裁决的完整入参；七维审查字段全部必填。"""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(min_length=1)
    verdict: Literal["accepted", "rejected", "downgraded"]
    reasoning: str = Field(min_length=1)
    # ── 七维审查（enum/bool 收敛，防自由发挥）──
    code_verified: bool = Field(description="已读源码确认漏洞真实存在于代码中")
    triggerable: bool = Field(description="存在可达触发路径")
    attack_chain_complete: bool = Field(description="Source→Transfer→Sink 攻击链完整可复现")
    default_config_valid: bool = Field(description="默认配置下即可触发（非需特殊配置）")
    design_intent: bool = Field(description="属 by design / 已弃用功能 / 声明的调用方责任")
    precondition_strength: Literal["none", "weak", "strong"] = Field(
        description="前提条件强度；需链式利用其他漏洞方可触发为 strong"
    )
    trust_boundary_impact: bool = Field(description="存在合理攻击者模型且影响跨信任边界")

    @model_validator(mode="after")
    def _accepted_minimal_coherence(self) -> "RecordReviewVerdictArgs":
        """accepted 的最小硬口径：未读码证真者不得受理。

        证据性约束（code_verified——防幻觉线）代码层硬守；rejected/downgraded 不设硬约束（任何合理理由均可驳回
        或降级），其依据由 reasoning 承载。
        """

        if self.verdict == "accepted" and not self.code_verified:
            raise ValueError(
                "record_review_verdict 被拒：verdict=accepted 必须 "
                "code_verified=true（已读源码确认漏洞真实存在）。若未读码"
                "确认，请先读码再裁决；若读码后确认不成立，请改用 "
                "rejected（误报）或 downgraded（真实缺陷但非可利用漏洞）。"
            )
        return self


async def run_record_review_verdict(
    _context: PluginContext,
    config: RecordReviewVerdictConfig,
    args: RecordReviewVerdictArgs,
) -> PluginExecution:
    """返回结构化裁决；由 act 节点累积进 agent state 并作为 claim 封存。"""

    result = {
        "finding_id": args.finding_id,
        "verdict": args.verdict,
        "reasoning": args.reasoning,
        "review_dimensions": {
            "code_verified": args.code_verified,
            "triggerable": args.triggerable,
            "attack_chain_complete": args.attack_chain_complete,
            "default_config_valid": args.default_config_valid,
            "design_intent": args.design_intent,
            "precondition_strength": args.precondition_strength,
            "trust_boundary_impact": args.trust_boundary_impact,
        },
    }
    return PluginExecution(
        output={"recorded": True, "result": result},
        updates={},
        metrics={},
    )
