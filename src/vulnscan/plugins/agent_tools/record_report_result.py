"""record_report_result agent_tool：report agent 提交领域报告 manifest 的唯一入口。

manifest是 领域报告的确定性锚点：跨实验比较与 final.json 只消费它，不解析 自由文本。在此做结构与文件存在性校验——slug
格式与唯一性、目录约定、 SCAN_REPORT.md 与各漏洞目录必须真实存在于工作副本；不通过抛异常，claim 被拒，agent 可修正后重试。
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from vulnscan.plugins.runtime import PluginContext, PluginExecution

# {序号}-{类型}-{文件标识}：三位序号 + 小写字母数字段，字符安全且可排序。
_SLUG_PATTERN = re.compile(r"^\d{3}-[a-z0-9]+(?:-[a-z0-9]+)*$")


class RecordReportResultConfig(BaseModel):
    """record_report_result 无部署参数，仍显式提供空 config。"""

    model_config = ConfigDict(extra="forbid")


class ReportedFinding(BaseModel):
    """一个 CVE 级漏洞的报告条目及其产物目录。"""

    model_config = ConfigDict(extra="forbid")

    slug: str
    title: str
    directory: str
    cvss_vector: str
    cvss_score: float = Field(ge=0.0, le=10.0)
    severity: str
    severity_source: Literal["poc_confirmed", "agent_assessed"]
    source_finding_ids: list[str] = Field(default_factory=list)


class InfoItem(BaseModel):
    """一条 info 级安全提示。"""

    model_config = ConfigDict(extra="forbid")

    title: str
    description: str
    source_ids: list[str] = Field(default_factory=list)


class ReportStats(BaseModel):
    """分级统计计数；rejected/false_positive 不进正文只进统计。"""

    model_config = ConfigDict(extra="forbid")

    cve_count: int = Field(ge=0)
    info_count: int = Field(ge=0)
    rejected_count: int = Field(ge=0)
    false_positive_count: int = Field(ge=0)
    inconclusive_count: int = Field(ge=0)
    unverified_count: int = Field(ge=0)
    not_evaluated_count: int = Field(ge=0)


class RecordReportResultArgs(BaseModel):
    """report agent claim 的完整入参。"""

    model_config = ConfigDict(extra="forbid")

    scan_report_path: str
    findings: list[ReportedFinding] = Field(default_factory=list)
    info_items: list[InfoItem] = Field(default_factory=list)
    stats: ReportStats


def _validate_report_tree(context: PluginContext, args: RecordReportResultArgs) -> None:
    """slug 格式/唯一性、目录约定与文件真实存在性校验。"""

    seen_slugs: set[str] = set()
    working = context.working_path
    for finding in args.findings:
        if not _SLUG_PATTERN.match(finding.slug):
            raise ValueError(
                f"slug {finding.slug!r} 不符合格式 {{三位序号}}-{{类型}}-{{文件标识}}"
                "（如 001-rce-execcontroller）"
            )
        if finding.slug in seen_slugs:
            raise ValueError(f"slug 重复: {finding.slug}")
        seen_slugs.add(finding.slug)
        directory = (working / finding.directory).resolve()
        try:
            directory.relative_to((working / "report").resolve())
        except ValueError as exc:
            raise ValueError(f"finding 目录必须在 report/ 内: {finding.directory}") from exc
        if not directory.is_dir():
            raise FileNotFoundError(f"报告目录不存在: {finding.directory}（先写完文件再 claim）")
        if not any(directory.glob("SECURITY-*.md")):
            raise FileNotFoundError(f"报告目录缺少 SECURITY-*.md: {finding.directory}")
    scan_report = working / args.scan_report_path
    if args.scan_report_path != "report/SCAN_REPORT.md":
        raise ValueError("scan_report_path 必须为 report/SCAN_REPORT.md")
    if not scan_report.is_file():
        raise FileNotFoundError("report/SCAN_REPORT.md 不存在（先写总览再 claim）")
    expected_cve = len(args.findings)
    if args.stats.cve_count != expected_cve:
        raise ValueError(
            f"stats.cve_count={args.stats.cve_count} 与 findings 数量 {expected_cve} 不一致"
        )


async def run_record_report_result(
    context: PluginContext,
    _config: RecordReportResultConfig,
    args: RecordReportResultArgs,
) -> PluginExecution:
    """校验报告树后返回 manifest；由 report handler 封存目录树并作为 stage 输出。"""

    _validate_report_tree(context, args)
    manifest = {
        "schema": "agent_report/v2",
        "scan_report_path": args.scan_report_path,
        "findings": [item.model_dump() for item in args.findings],
        "info_items": [item.model_dump() for item in args.info_items],
        "stats": args.stats.model_dump(),
    }
    return PluginExecution(
        output={"recorded": True, "result": manifest},
        updates={},
        metrics={
            "cve_count": args.stats.cve_count,
            "info_count": args.stats.info_count,
        },
    )
