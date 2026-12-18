"""record_audit_verdict agent_tool：poc 静态深审 sub agent 裁决的唯一入口。

poc 双子相位的相位一：对 Consolidated Finding 做证据链可达性 与六维自检审查。裁决直接生效不可翻案（单一裁决权），主流程收齐后按
置信度与通道保底配额选取至多 poc_candidate_cap 个进入动态验证。代码层校验裁决自洽性（四值 verdict
与六维自检/证据链的反向自洽）；不通过抛异常，裁决被拒，审查员收到错误反馈可重试。六维自检字段与 CONTEXT.md 的 Audit Verdict
词条一致；六维语义为参考信号。

缺失类 漏洞（授权/状态校验/原子性/绑定白名单/默认加固缺失）统一表达为 guard 节点 effective: missing|weak|bypassed；资源经
resource_ref 属性表达不作 节点；竞态 = 两条链共享 resource_ref + 链级 interleaving_window。取代 的
source/transfer/sink 单轨链（对业务逻辑候选系统性拒真）。
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from vulnscan.plugins.runtime import PluginContext, PluginExecution


class RecordAuditVerdictConfig(BaseModel):
    """record_audit_verdict 部署参数；YAML 中保持空 config。"""

    model_config = ConfigDict(extra="forbid")


class ResourceRef(BaseModel):
    """链节点引用的被操作资源：资源不是节点 kind，是属性。

    受害者/被越权资源永远不作为 entry，所有权只经 owner 表达——多用户 协议中 attacker/victim 双身份不制造节点类型混乱。
    """

    model_config = ConfigDict(extra="forbid")

    resource_type: str = Field(min_length=1, description="资源类型（余额行/优惠券/订单/租户记录…）")
    id_expr: str = Field(min_length=1, description="资源标识表达式（参数名/字段路径）")
    owner: str = Field(default="", description="资源属主（受害者主体，可空=共享资源）")


class ChainNode(BaseModel):
    """通用证据链单环：kind 封闭枚举，必须贴 file:line 证据。

    - entry：攻击者接口（输入点/actor/触发请求/artifact 进入） -
    transfer：传播（数据传递/调用跳/状态持久化）；setup=true 表 PoC 合法前置 - guard：本应存在的控制，effective
    三态表达缺失类漏洞 - sink：危险/影响操作 - impact：观察到的效果（可选尾环）
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal["entry", "transfer", "guard", "sink", "impact"]
    file: str = Field(min_length=1)
    line: int = Field(gt=0)
    evidence: str = Field(min_length=1, description="该环的代码原文片段")
    reachable: bool = Field(description="该环在默认配置下是否可达")
    # transfer 专属：合法 PoC 前置状态构造（经产品自身正常流程创建状态）
    setup: bool = Field(default=False, description="仅 transfer：是否为 PoC 合法前置步骤")
    # guard 专属：三态失效 + 业务不变量账本引用
    effective: Literal["missing", "weak", "bypassed"] | None = Field(
        default=None, description="仅 guard：控制的有效性三态"
    )
    invariant_ref: str | None = Field(
        default=None,
        description="仅 guard：指向业务不变量账本条目 ID；业务逻辑链必填、纯数据流链可空",
    )
    # 资源引用（任意节点可挂）：被操作资源不设节点 kind，统一属性化
    resource_ref: ResourceRef | None = Field(
        default=None, description="该环触碰的被操作资源（竞态两链共享同一资源）"
    )


class InterleavingWindow(BaseModel):
    """竞态链级属性：check 与 act 之间可调度的交错窗口证据。"""

    model_config = ConfigDict(extra="forbid")

    window_evidence: str = Field(
        min_length=1, description="交错窗口存在的证据（无锁的读-改-写/跨请求间隙/异步重入…）"
    )
    interleaving_partners: list[str] = Field(
        default_factory=list,
        description="共享同一 resource_ref 的对侧链节点描述（如 transfer(check) 环节）",
    )


class RecordAuditVerdictArgs(BaseModel):
    """深审裁决入参：六维自检全部必填，通用证据链逐环证据防幻觉。"""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(min_length=1)
    verdict: Literal[
        "true_vulnerability", "security_code_defect", "not_exploitable", "hallucination"
    ]
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = Field(min_length=1)
    # ── 六维自检──
    violates_threat_model: bool = Field(
        description="违反项目威胁模型/安全模型（by design、声明的调用方责任等）"
    )
    requires_non_default_config: bool = Field(description="需非默认配置才能触发")
    input_not_controllable: bool = Field(description="攻击者输入在实际业务中不可控")
    implicit_protection_breaks_chain: bool = Field(
        description="存在框架/运行时隐式防护使攻击链断裂"
    )
    exaggerated_impact: bool = Field(description="危害被夸大")
    strong_precondition: bool = Field(description="需很强前提条件或需链式利用其他漏洞才能触发")
    # ── 通用证据链──
    default_config_reachable: bool = Field(description="entry→sink 在默认配置下完整可达")
    chain: list[ChainNode] = Field(min_length=2)
    # 竞态类 finding 专用：链级交错窗口（非竞态 finding 不填）
    interleaving_window: InterleavingWindow | None = Field(
        default=None,
        description="仅竞态类 finding：两条链共享 resource_ref 时的交错窗口证据",
    )

    @model_validator(mode="after")
    def _chain_structure(self) -> "RecordAuditVerdictArgs":
        """链结构校验：一或多个 entry 开头、sink 结尾；guard 带三态。

        多步工作流允许多个 entry（coupon A + coupon B + checkout）；impact 只能作可选尾环；guard 必须带
        effective 三态（invariant_ref 由 prompt 要求业务逻辑链必填，代码层不强制—— autofind 无账本产物
        时不卡纯数据流链）。
        """

        kinds = [node.kind for node in self.chain]
        if "sink" not in kinds:
            raise ValueError("record_audit_verdict 被拒：chain 必须以 sink 结尾（危险/影响操作）。")
        last_meaningful = len(kinds) - 1
        if kinds[last_meaningful] == "impact":
            last_meaningful -= 1
        if kinds[last_meaningful] != "sink":
            raise ValueError(
                "record_audit_verdict 被拒：chain 必须以 sink 结尾（impact 只能作可选尾环）。"
            )
        body = kinds[: last_meaningful + 1]
        if "entry" not in body or body[0] != "entry":
            raise ValueError(
                "record_audit_verdict 被拒：chain 必须以 entry 开头"
                "（数据流类 entry=攻击者输入点；业务逻辑类 entry=低权 actor/触发请求；"
                "多步工作流可有多个 entry）。"
            )
        for node in self.chain:
            if node.kind == "guard" and node.effective is None:
                raise ValueError(
                    "record_audit_verdict 被拒：guard 节点必须带 effective "
                    "(missing|weak|bypassed)——缺失类漏洞统一表达为 guard 失效。"
                )
        if self.interleaving_window is not None:
            refs = [n.resource_ref for n in self.chain if n.resource_ref is not None]
            if len({(r.resource_type, r.id_expr) for r in refs}) < 1:
                raise ValueError(
                    "record_audit_verdict 被拒：声明 interleaving_window 的竞态链"
                    "必须至少有一个节点挂 resource_ref（两条链共享同一资源）。"
                )
        return self

    @model_validator(mode="after")
    def _verdict_coherence(self) -> "RecordAuditVerdictArgs":
        """四值 verdict 与六维自检/证据链的反向自洽校验。

        true_vulnerability 仅保留链结构约束（entry 开头、sink 结尾——证据结构的一部分）。

        反向自洽保留：not_exploitable / security_code_defect 必须有可机械
        指认的依据——六维任一命中、链断裂或链格式不良至少居其一。错杀（该受理却拒）比漏放（该拒却受理）伤害更大：漏放只烧 PoC
        配额（损失有上界），错杀是直接漏报。无据拒收被挡，保证记录中 每个 rejected 都有可审计依据。hallucination 不设约束（证据真伪 由
        reviewer 判断，代码无法机械反驳）。
        """

        dimension_hit = (
            self.violates_threat_model
            or self.requires_non_default_config
            or self.input_not_controllable
            or self.implicit_protection_breaks_chain
            or self.exaggerated_impact
            or self.strong_precondition
        )
        chain_complete = self.default_config_reachable and all(
            node.reachable for node in self.chain
        )
        kinds = [node.kind for node in self.chain]
        chain_well_formed = (
            kinds[0] == "entry" and kinds[-1] in ("sink", "impact") and "sink" in kinds
        )

        if self.verdict == "true_vulnerability" and not chain_well_formed:
            raise ValueError("record_audit_verdict 被拒：chain 必须以 entry 开头、sink 结尾。")
        if self.verdict in ("not_exploitable", "security_code_defect") and not (
            dimension_hit or not chain_complete or not chain_well_formed
        ):
            raise ValueError(
                "record_audit_verdict 被拒：verdict=not_exploitable/"
                "security_code_defect 需至少一个可指认依据——六维自检任一命中、"
                "证据链断裂或链格式不良。六维全不命中且链完整时不得拒收；"
                "若仍认为不可利用，请复核六维与链证据后重新提交。"
            )
        return self


async def run_record_audit_verdict(
    _context: PluginContext,
    config: RecordAuditVerdictConfig,
    args: RecordAuditVerdictArgs,
) -> PluginExecution:
    """返回结构化裁决；由 act 节点累积进 agent state 并作为 claim 封存。"""

    result = {
        "finding_id": args.finding_id,
        "verdict": args.verdict,
        "confidence": args.confidence,
        "reasoning": args.reasoning,
        "self_check_dimensions": {
            "violates_threat_model": args.violates_threat_model,
            "requires_non_default_config": args.requires_non_default_config,
            "input_not_controllable": args.input_not_controllable,
            "implicit_protection_breaks_chain": args.implicit_protection_breaks_chain,
            "exaggerated_impact": args.exaggerated_impact,
            "strong_precondition": args.strong_precondition,
        },
        "default_config_reachable": args.default_config_reachable,
        "chain": [node.model_dump() for node in args.chain],
        "interleaving_window": (
            args.interleaving_window.model_dump() if args.interleaving_window else None
        ),
    }
    return PluginExecution(
        output={"recorded": True, "result": result},
        updates={},
        metrics={},
    )
