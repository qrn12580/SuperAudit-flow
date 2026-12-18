"""record_finding agent_tool：agent claim 一个 Autonomous Finding 的唯一入口。

在此做证据完整性校验；不通过抛异常（遵循"插件失败必抛异常"约束）， claim 被拒，agent 收到错误反馈可重试或放弃。代码层只校验完整性，
不判定正确性（正确性是 verification 的职责，autoFind 已旁路）。威胁模型受理范围：scope_reasoning 从"claim 门槛"降级为
"可选收存字段"——探索期信息最少，不应做受理范围裁决，受理裁决移交下游深审与 动态验证；发现阶段的职责是最大化候选召回。
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator

from vulnscan.plugins.agent_tools._json_coerce import coerce_json_array
from vulnscan.plugins.runtime import PluginContext, PluginExecution


class RecordFindingConfig(BaseModel):
    """record_finding 部署参数（无行为开关——完整性校验恒定执行）。"""

    model_config = ConfigDict(extra="forbid")


class CodeSnippet(BaseModel):
    """证据链中的一个代码片段。

    role 为自由文本，由 system prompt 按漏洞类型指导约定： - 数据流漏洞: source / transfer / sink -
    访问控制缺失: endpoint / expected_guard / comparison
    """

    model_config = ConfigDict(extra="forbid")

    role: str
    file: str
    line: int = Field(ge=1)
    text: str


class TraceStep(BaseModel):
    """Exploration Trace 中的一个工具调用步骤。"""

    model_config = ConfigDict(extra="forbid")

    step: int = Field(ge=1)
    tool: str
    summary: str


class RecordFindingArgs(BaseModel):
    """LLM claim Finding 的完整入参；证据字段强制非空。"""

    model_config = ConfigDict(extra="forbid")

    id: str
    type: str
    file: str = Field(description="主锚点文件：漏洞关键操作（sink/缺失 guard 的操作）所在文件")
    line: int = Field(
        ge=1,
        description="主锚点行号：sink 行或本应校验而未校验的操作行；路由注册行只进 code_snippets",
    )
    severity: str  # "critical" | "high" | "medium" | "low"
    reachability_reasoning: str = Field(min_length=1)
    code_snippets: list[CodeSnippet] = Field(min_length=1)
    trace: list[TraceStep] = Field(min_length=1)
    # 威胁模型受理范围论证：引用免责 条款说明为什么此漏洞仍在受理范围。None=agent 未论证——不构成拒收理由， 受理裁决由下游深审/动态验证基于收存文本做。
    scope_reasoning: str | None = None
    # ── 提交时自检：confidence 自评 + 六维自检轻量布尔 ── 探索期只做一句话级自检（逐维布尔），深审由 poc 相位的 Audit Verdict 限步
    # reviewer 完成——两层记录不重复。六维是 参考信号而非拒收条件：是否值得提交由 agent 综合判断，
    # 代码层不再因某维命中而拒收——探索期信息最少，不应做最重裁决。
    confidence: float = Field(ge=0.0, le=1.0)
    # 改为可选：None=未评估， False=模型判定为否，两者在科研记录上可区分。
    violates_threat_model: bool | None = Field(
        default=None,
        description="自检（可选参考信号）：是否违反项目威胁模型/安全模型（by design 等）",
    )
    requires_non_default_config: bool | None = Field(
        default=None,
        description="自检（可选参考信号）：是否需非默认配置才能触发",
    )
    input_not_controllable: bool | None = Field(
        default=None,
        description="自检（可选参考信号）：攻击者输入是否实际不可控",
    )
    implicit_protection: bool | None = Field(
        default=None,
        description="自检（可选参考信号）：是否存在隐式防护使攻击链断裂",
    )
    exaggerated_impact: bool | None = Field(
        default=None,
        description="自检（可选参考信号）：危害是否被夸大",
    )
    strong_precondition: bool | None = Field(
        default=None,
        description="自检（可选参考信号）：是否需很强前提/链式利用其他漏洞",
    )

    # 宽容解析：list 型字段收到 JSON 字符串时自动解析。
    @field_validator("code_snippets", "trace", mode="before")
    @classmethod
    def _coerce_nested_array(cls, v: object, info: ValidationInfo) -> object:
        return coerce_json_array(v, info.field_name or "")


async def run_record_finding(
    _context: PluginContext, config: RecordFindingConfig, args: RecordFindingArgs
) -> PluginExecution:
    """校验证据完整性后返回结构化 finding；由 act 节点累积进 agent state。

    证据完整性由 Pydantic 保证（code_snippets/reachability_reasoning/trace 均
    min_length=1）。不再硬性要求 source/sink role——访问控制等缺失型漏洞没有 source→sink 流， agent 按
    system prompt 指导使用 endpoint/expected_guard 等
    role。scope_reasoning：可选收存，缺失不拒收——探索期不做受理 范围裁决，候选召回优先；受理论证质量由下游深审基于收存文本评估。
    """

    # 六维自检：布尔原样封存进 self_check，供深审与科研记录 消费；
    result = {
        "id": args.id,
        "type": args.type,
        "file": args.file,
        "line": args.line,
        "severity": args.severity,
        "reachability_reasoning": args.reachability_reasoning,
        "code_snippets": [snippet.model_dump() for snippet in args.code_snippets],
        "trace": [step.model_dump() for step in args.trace],
        "scope_reasoning": args.scope_reasoning,
        "self_check": {
            "confidence": args.confidence,
            "violates_threat_model": args.violates_threat_model,
            "requires_non_default_config": args.requires_non_default_config,
            "input_not_controllable": args.input_not_controllable,
            "implicit_protection": args.implicit_protection,
            "exaggerated_impact": args.exaggerated_impact,
            "strong_precondition": args.strong_precondition,
        },
    }
    return PluginExecution(
        output={"recorded": True, "result": result},
        updates={},
        metrics={},
    )
