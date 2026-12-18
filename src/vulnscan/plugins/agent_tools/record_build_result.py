"""record_build_result agent_tool：build agent claim 环境就绪状态的唯一入口。

在此做证据完整性校验；不通过抛异常（遵循"插件失败必抛异常"），claim 被拒， agent
收到错误反馈可重试或放弃。代码层只校验完整性，正确性由事后审查探索轨迹决定。输出统一为 {"recorded": true, "result": {...}}。
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator

from vulnscan.plugins.agent_tools._json_coerce import coerce_json_object
from vulnscan.plugins.runtime import PluginContext, PluginExecution


class RecordBuildResultConfig(BaseModel):
    """record_build_result 无部署参数，仍显式提供空 config。"""

    model_config = ConfigDict(extra="forbid")


class Credential(BaseModel):
    """环境暴露的默认凭据（如默认管理员账号）。"""

    model_config = ConfigDict(extra="forbid")

    role: str
    value: str


class AccessInfo(BaseModel):
    """poc agent 访问 build 环境所需的信息。"""

    model_config = ConfigDict(extra="forbid")

    ports: list[int] = Field(default_factory=list)
    base_url: str | None = None
    credentials: list[Credential] = Field(default_factory=list)
    notes: str = ""


class BuildEvidence(BaseModel):
    """环境就绪的强制证据，防假成功。"""

    model_config = ConfigDict(extra="forbid")

    startup_logs: str
    health_check: str
    container_status: str
    run_user: str
    # 证据截图（gen_evidence 产出）：L1-L4 关键验证步骤的终端风格 PNG。
    screenshots: list[str] = Field(default_factory=list)


class RecordBuildResultArgs(BaseModel):
    """build agent claim 的完整入参。"""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ready", "failed"]
    docker_compose_path: str
    project_type: Literal["web", "api", "cli", "library", "service", "microservice", "unknown"]
    verification_levels_passed: list[str] = Field(default_factory=list)
    access_info: AccessInfo | None = None
    evidence: BuildEvidence | None = None
    failed_reason: str | None = None

    # str 自动解析为 dict 后继续常规校验。
    @field_validator("access_info", "evidence", mode="before")
    @classmethod
    def _coerce_nested_object(cls, v: object, info: ValidationInfo) -> object:
        return coerce_json_object(v, info.field_name or "")


def _validate_build_evidence(args: RecordBuildResultArgs) -> None:
    """证据完整性：ready 必须有 access_info/evidence 且通过 L1；failed 必须有 failed_reason。"""

    if args.status == "ready":
        if args.access_info is None:
            raise ValueError("record_build_result status=ready 但缺少 access_info")
        if args.evidence is None:
            raise ValueError("record_build_result status=ready 但缺少 evidence")
        if "L1" not in args.verification_levels_passed:
            raise ValueError(
                "record_build_result status=ready 但 verification_levels_passed 未含 L1"
            )
    else:
        if not args.failed_reason or not args.failed_reason.strip():
            raise ValueError("record_build_result status=failed 但缺少 failed_reason")


async def run_record_build_result(
    _context: PluginContext, _config: RecordBuildResultConfig, args: RecordBuildResultArgs
) -> PluginExecution:
    """校验证据完整性后返回结构化 build_result；由 build handler 取作 stage 输出。"""

    _validate_build_evidence(args)
    result = {
        "status": args.status,
        "docker_compose_path": args.docker_compose_path,
        "project_type": args.project_type,
        "verification_levels_passed": args.verification_levels_passed,
        "access_info": args.access_info.model_dump() if args.access_info else None,
        "evidence": args.evidence.model_dump() if args.evidence else None,
        "failed_reason": args.failed_reason,
    }
    return PluginExecution(
        output={"recorded": True, "result": result},
        updates={},
        metrics={},
    )
