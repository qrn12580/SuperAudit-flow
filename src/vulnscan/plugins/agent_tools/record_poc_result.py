"""record_poc_result agent_tool：poc agent claim 单漏洞验证裁决的唯一入口。

在此做证据完整性校验；不通过抛异常（遵循"插件失败必抛异常"），claim 被拒， agent 收到错误反馈可重试或放弃。confirmed
必须有触发证据；false_positive/ inconclusive 必须有失败原因；输出统一为 {"recorded": true, "result":
{...}}。
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator

from vulnscan.plugins.agent_tools._json_coerce import coerce_json_object
from vulnscan.plugins.runtime import PluginContext, PluginExecution


class RecordPocResultConfig(BaseModel):
    """record_poc_result 无部署参数，仍显式提供空 config。"""

    model_config = ConfigDict(extra="forbid")


class PocEvidence(BaseModel):
    """漏洞触发成功的强制证据，防假确认。"""

    model_config = ConfigDict(extra="forbid")

    trigger_output: str
    success_markers: list[str] = Field(default_factory=list)
    environment_state: str = ""
    # 证据截图（gen_evidence 产出）相对工作副本路径；文本可转述失真， 截图由工具直接从真实命令输出渲染。
    screenshots: list[str] = Field(default_factory=list)


class SoftwareVersion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    component: str
    version: str


class PocEnvironment(BaseModel):
    """复现上下文：confirmed 必填，供报告"确保审核人员可复现"使用。

    reproduction_steps 是从零环境到触发的有序命令序列。
    """

    model_config = ConfigDict(extra="forbid")

    software_versions: list[SoftwareVersion] = Field(default_factory=list)
    dependency_chain: list[str] = Field(default_factory=list)
    configuration_requirements: str = ""
    reproduction_steps: list[str] = Field(default_factory=list)


class RecordPocResultArgs(BaseModel):
    """poc agent claim 的完整入参。"""

    model_config = ConfigDict(extra="forbid")

    source_finding_id: str
    status: Literal["confirmed", "false_positive", "inconclusive", "unverified"]
    exploit_script_path: str
    payload: str | None = None
    evidence: PocEvidence | None = None
    environment: PocEnvironment | None = None
    reasoning: str
    failure_reason: str | None = None
    # 触发条件=环境性失败（build 不可用/外部依赖不可构造/网络受限）， 证伪（false_positive）不转单测。
    verification_mode: Literal["static_argument", "unit_test"] | None = Field(
        default=None,
        description=(
            "仅 unverified 必填：降级验证模式。static_argument=静态论证；"
            "unit_test=组件级实证（必须附 unit_test_path 与 unit_test_output）"
        ),
    )
    unit_test_path: str = Field(
        default="",
        description="仅 verification_mode=unit_test：测试脚本相对工作副本路径（须实际运行通过）",
    )
    unit_test_output: str = Field(
        default="",
        description="仅 verification_mode=unit_test：测试实际运行的输出摘录（通过证据）",
    )

    # str 自动解析为 dict 后继续常规校验。
    @field_validator("evidence", "environment", mode="before")
    @classmethod
    def _coerce_nested_object(cls, v: object, info: ValidationInfo) -> object:
        return coerce_json_object(v, info.field_name or "")


def _validate_poc_evidence(args: RecordPocResultArgs) -> None:
    """证据完整性：confirmed 必须有 evidence/environment 且标记非空；unverified
    是验证环境不可用的降级产物，必须有降级原因与验证模式（unit_test 模式必须附实际运行通过的测试脚本与输出）；其余必须有 failure_reason。
    """

    if args.status == "confirmed":
        if args.evidence is None:
            raise ValueError("record_poc_result status=confirmed 但缺少 evidence")
        if not args.evidence.success_markers:
            raise ValueError("record_poc_result status=confirmed 但 evidence.success_markers 为空")
        if args.environment is None:
            raise ValueError("record_poc_result status=confirmed 但缺少 environment 复现上下文")
        if not args.environment.reproduction_steps:
            raise ValueError(
                "record_poc_result status=confirmed 但 environment.reproduction_steps 为空"
            )
    elif args.status == "unverified":
        if not args.failure_reason or not args.failure_reason.strip():
            raise ValueError(
                "record_poc_result status=unverified 但缺少失败/降级原因"
                "（应说明环境不可用及降级验证依据）"
            )
        if args.verification_mode is None:
            raise ValueError(
                "record_poc_result status=unverified 但缺少 verification_mode"
                "（static_argument=纯静态论证；unit_test=组件级实证）"
            )
        if args.verification_mode == "unit_test":
            if not args.unit_test_path.strip():
                raise ValueError(
                    "record_poc_result verification_mode=unit_test 但缺少 "
                    "unit_test_path（测试脚本须实际运行通过并落盘）"
                )
            if not args.unit_test_output.strip():
                raise ValueError(
                    "record_poc_result verification_mode=unit_test 但缺少 "
                    "unit_test_output（实际运行的通过证据）"
                )
    else:
        if not args.failure_reason or not args.failure_reason.strip():
            raise ValueError(f"record_poc_result status={args.status} 但缺少 failure_reason")


async def run_record_poc_result(
    _context: PluginContext, _config: RecordPocResultConfig, args: RecordPocResultArgs
) -> PluginExecution:
    """校验证据完整性后返回结构化 poc_result；由 poc handler 累积进 results。"""

    _validate_poc_evidence(args)
    result = {
        "source_finding_id": args.source_finding_id,
        "status": args.status,
        "exploit_script_path": args.exploit_script_path,
        "payload": args.payload,
        "evidence": args.evidence.model_dump() if args.evidence else None,
        "environment": args.environment.model_dump() if args.environment else None,
        "reasoning": args.reasoning,
        "failure_reason": args.failure_reason,
        "verification_mode": args.verification_mode,
        "unit_test_path": args.unit_test_path,
        "unit_test_output": args.unit_test_output,
    }
    return PluginExecution(
        output={"recorded": True, "result": result},
        updates={},
        metrics={},
    )
