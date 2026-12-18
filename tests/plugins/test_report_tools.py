"""报告证据工具的行为测试：calc_cvss、gen_evidence、record_report_result。"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from vulnscan.plugins.agent_tools.calc_cvss import (
    CalcCvssArgs,
    CalcCvssConfig,
    run_calc_cvss,
)
from vulnscan.plugins.agent_tools.gen_evidence import (
    EvidenceCommand,
    GenEvidenceArgs,
    GenEvidenceConfig,
    run_gen_evidence,
)
from vulnscan.plugins.agent_tools.record_report_result import (
    InfoItem,
    RecordReportResultArgs,
    RecordReportResultConfig,
    ReportedFinding,
    ReportStats,
    run_record_report_result,
)


def _ctx(working: Path):
    class _Ctx:
        working_path = working

    return _Ctx()


def _finding(slug: str = "001-rce-exec") -> ReportedFinding:
    return ReportedFinding(
        slug=slug,
        title="未授权 RCE",
        directory=f"report/{slug}",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cvss_score=9.8,
        severity="critical",
        severity_source="poc_confirmed",
        source_finding_ids=["af-001"],
    )


def _report_args(tmp: Path, findings=None) -> RecordReportResultArgs:
    report_dir = tmp / "report"
    (report_dir / "001-rce-exec").mkdir(parents=True, exist_ok=True)
    (report_dir / "001-rce-exec" / "SECURITY-未授权RCE.md").write_text("# 报告", encoding="utf-8")
    (report_dir / "SCAN_REPORT.md").write_text("# 总览", encoding="utf-8")
    return RecordReportResultArgs(
        scan_report_path="report/SCAN_REPORT.md",
        findings=findings if findings is not None else [_finding()],
        info_items=[InfoItem(title="默认凭据", description="admin/admin123")],
        stats=ReportStats(
            cve_count=1,
            info_count=1,
            rejected_count=0,
            false_positive_count=0,
            inconclusive_count=0,
            unverified_count=0,
            not_evaluated_count=0,
        ),
    )


def test_calc_cvss_returns_deterministic_score() -> None:
    result = asyncio.run(
        run_calc_cvss(
            _ctx(Path(".")),
            CalcCvssConfig(),
            CalcCvssArgs(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        )
    )
    assert result.output["base_score"] == 9.8
    assert result.output["severity"] == "critical"


def test_calc_cvss_rejects_invalid_vector() -> None:
    with pytest.raises(ValueError, match="解析失败"):
        asyncio.run(
            run_calc_cvss(_ctx(Path(".")), CalcCvssConfig(), CalcCvssArgs(vector="not-a-vector"))
        )


def test_record_report_accepts_complete_tree(tmp_path: Path) -> None:
    result = asyncio.run(
        run_record_report_result(_ctx(tmp_path), RecordReportResultConfig(), _report_args(tmp_path))
    )
    assert result.output["recorded"] is True
    assert result.output["result"]["schema"] == "agent_report/v2"


def test_record_report_rejects_bad_slug(tmp_path: Path) -> None:
    args = _report_args(tmp_path, [_finding("RCE!")])
    with pytest.raises(ValueError, match="不符合格式"):
        asyncio.run(run_record_report_result(_ctx(tmp_path), RecordReportResultConfig(), args))


def test_record_report_rejects_duplicate_slugs(tmp_path: Path) -> None:
    args = _report_args(tmp_path, [_finding("001-rce-exec"), _finding("002-rce-exec2")])
    # 第二个 slug 目录不存在，但重复性校验应先行拒绝。
    args.findings[1] = ReportedFinding(
        slug="001-rce-exec",
        title="重复",
        directory="report/001-rce-exec",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
        cvss_score=5.5,
        severity="medium",
        severity_source="poc_confirmed",
    )
    with pytest.raises(ValueError, match="slug 重复"):
        asyncio.run(run_record_report_result(_ctx(tmp_path), RecordReportResultConfig(), args))


def test_record_report_rejects_missing_directory(tmp_path: Path) -> None:
    finding = _finding()
    finding.directory = "report/999-missing-dir"
    args = _report_args(tmp_path, [finding])
    with pytest.raises(FileNotFoundError, match="报告目录不存在"):
        asyncio.run(run_record_report_result(_ctx(tmp_path), RecordReportResultConfig(), args))


def test_record_report_rejects_missing_security_md(tmp_path: Path) -> None:
    args = _report_args(tmp_path)
    (tmp_path / "report" / "001-rce-exec" / "SECURITY-未授权RCE.md").unlink()
    with pytest.raises(FileNotFoundError, match="SECURITY"):
        asyncio.run(run_record_report_result(_ctx(tmp_path), RecordReportResultConfig(), args))


def test_record_report_rejects_stats_mismatch(tmp_path: Path) -> None:
    args = _report_args(tmp_path)
    args.stats.cve_count = 5
    with pytest.raises(ValueError, match="不一致"):
        asyncio.run(run_record_report_result(_ctx(tmp_path), RecordReportResultConfig(), args))


def test_gen_evidence_rejects_path_escape(tmp_path: Path) -> None:
    config = GenEvidenceConfig(script_path="/nonexistent/gen_evidence.sh", timeout_seconds=10)
    args = GenEvidenceArgs(
        title="t",
        output_path="../outside/evidence.png",
        commands=[EvidenceCommand(command="id")],
    )
    with pytest.raises(ValueError, match="路径逃逸"):
        asyncio.run(run_gen_evidence(_ctx(tmp_path), config, args))
