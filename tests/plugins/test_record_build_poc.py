"""record_build_result / record_poc_result agent_tool 单元测试：证据完整性校验。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from vulnscan.plugins.agent_tools.record_build_result import (
    AccessInfo,
    BuildEvidence,
    Credential,
    RecordBuildResultArgs,
    RecordBuildResultConfig,
    run_record_build_result,
)
from vulnscan.plugins.agent_tools.record_poc_result import (
    PocEnvironment,
    SoftwareVersion,
    PocEvidence,
    RecordPocResultArgs,
    RecordPocResultConfig,
    run_record_poc_result,
)
from vulnscan.plugins.runtime import PluginContext


def _ctx(working_path: Path) -> PluginContext:
    return PluginContext(
        stage_id="build",
        target_path=working_path,
        working_path=working_path,
        temporary_root=working_path,
        attempt_root=working_path,
        models=None,
        input_data={},
    )


def _ready_args() -> RecordBuildResultArgs:
    return RecordBuildResultArgs(
        status="ready",
        docker_compose_path="tasks/build/docker-compose.yml",
        project_type="web",
        verification_levels_passed=["L1", "L2"],
        access_info=AccessInfo(
            ports=[8080],
            base_url="http://localhost:8080",
            credentials=[Credential(role="admin", value="admin/123456")],
            notes="",
        ),
        evidence=BuildEvidence(
            startup_logs="started",
            health_check="200",
            container_status="running",
            run_user="1000:1000",
        ),
        failed_reason=None,
    )


# ── record_build_result ────────────────────────────────────────────────────


def test_build_ready_accepts_complete_evidence(tmp_path: Path) -> None:
    result = asyncio.run(
        run_record_build_result(_ctx(tmp_path), RecordBuildResultConfig(), _ready_args())
    )
    assert result.output["recorded"] is True
    assert result.output["result"]["status"] == "ready"
    assert result.output["result"]["project_type"] == "web"


def test_build_ready_without_access_info_rejected(tmp_path: Path) -> None:
    args = _ready_args()
    args.access_info = None
    with pytest.raises(ValueError, match="access_info"):
        asyncio.run(run_record_build_result(_ctx(tmp_path), RecordBuildResultConfig(), args))


def test_build_ready_without_evidence_rejected(tmp_path: Path) -> None:
    args = _ready_args()
    args.evidence = None
    with pytest.raises(ValueError, match="evidence"):
        asyncio.run(run_record_build_result(_ctx(tmp_path), RecordBuildResultConfig(), args))


def test_build_ready_without_l1_rejected(tmp_path: Path) -> None:
    args = _ready_args()
    args.verification_levels_passed = ["L2"]
    with pytest.raises(ValueError, match="L1"):
        asyncio.run(run_record_build_result(_ctx(tmp_path), RecordBuildResultConfig(), args))


def test_build_failed_without_reason_rejected(tmp_path: Path) -> None:
    args = _ready_args()
    args.status = "failed"
    args.failed_reason = None
    with pytest.raises(ValueError, match="failed_reason"):
        asyncio.run(run_record_build_result(_ctx(tmp_path), RecordBuildResultConfig(), args))


def test_build_failed_with_reason_accepted(tmp_path: Path) -> None:
    args = _ready_args()
    args.status = "failed"
    args.failed_reason = "maven build OOM"
    result = asyncio.run(run_record_build_result(_ctx(tmp_path), RecordBuildResultConfig(), args))
    assert result.output["result"]["status"] == "failed"
    assert result.output["result"]["failed_reason"] == "maven build OOM"


# ── record_poc_result ──────────────────────────────────────────────────────


def _confirmed_args() -> RecordPocResultArgs:
    return RecordPocResultArgs(
        source_finding_id="af-001",
        status="confirmed",
        exploit_script_path="tasks/poc/af-001/exploit.py",
        payload="'; id --",
        evidence=PocEvidence(
            trigger_output="uid=0(root)",
            success_markers=["uid=0"],
            environment_state="/tmp/pwned created",
            screenshots=["tasks/poc/af-001/evidence-trigger.png"],
        ),
        environment=PocEnvironment(
            software_versions=[SoftwareVersion(component="app", version="1.0")],
            dependency_chain=["nginx", "app 1.0"],
            configuration_requirements="无需鉴权",
            reproduction_steps=["docker compose up -d", "curl 'http://localhost/?cmd=id'"],
        ),
        reasoning="source→sink 无净化",
        failure_reason=None,
    )


def test_poc_confirmed_accepts_complete_evidence(tmp_path: Path) -> None:
    result = asyncio.run(
        run_record_poc_result(_ctx(tmp_path), RecordPocResultConfig(), _confirmed_args())
    )
    assert result.output["recorded"] is True
    assert result.output["result"]["status"] == "confirmed"


def test_poc_confirmed_without_evidence_rejected(tmp_path: Path) -> None:
    args = _confirmed_args()
    args.evidence = None
    with pytest.raises(ValueError, match="evidence"):
        asyncio.run(run_record_poc_result(_ctx(tmp_path), RecordPocResultConfig(), args))


def test_poc_confirmed_without_markers_rejected(tmp_path: Path) -> None:
    args = _confirmed_args()
    args.evidence = PocEvidence(trigger_output="x", success_markers=[], environment_state="")
    with pytest.raises(ValueError, match="success_markers"):
        asyncio.run(run_record_poc_result(_ctx(tmp_path), RecordPocResultConfig(), args))


def test_poc_false_positive_without_reason_rejected(tmp_path: Path) -> None:
    args = _confirmed_args()
    args.status = "false_positive"
    args.failure_reason = None
    with pytest.raises(ValueError, match="failure_reason"):
        asyncio.run(run_record_poc_result(_ctx(tmp_path), RecordPocResultConfig(), args))


def test_poc_false_positive_with_reason_accepted(tmp_path: Path) -> None:
    args = _confirmed_args()
    args.status = "false_positive"
    args.failure_reason = "参数化查询拦截"
    result = asyncio.run(run_record_poc_result(_ctx(tmp_path), RecordPocResultConfig(), args))
    assert result.output["result"]["status"] == "false_positive"


def test_build_access_info_as_json_string_coerced(tmp_path: Path) -> None:
    """access_info 传 JSON 字符串（模型序列化习惯）时自动解析并正常 claim。"""

    base = _ready_args()
    args = RecordBuildResultArgs.model_validate(
        {
            **base.model_dump(),
            "access_info": json.dumps(base.access_info.model_dump(), ensure_ascii=False),
            "evidence": json.dumps(base.evidence.model_dump(), ensure_ascii=False),
        }
    )
    result = asyncio.run(run_record_build_result(_ctx(tmp_path), RecordBuildResultConfig(), args))
    assert result.output["recorded"] is True
    assert result.output["result"]["access_info"]["base_url"] == "http://localhost:8080"


def test_build_garbage_string_rejected_with_actionable_message(tmp_path: Path) -> None:
    """非 JSON 字符串给出直白修正指示，不再报晦涩的 input_type=str。"""

    base = _ready_args()
    with pytest.raises(Exception, match="JSON 对象"):
        RecordBuildResultArgs.model_validate(
            {**base.model_dump(), "access_info": "ports: 8080（非 JSON）"}
        )


def test_poc_evidence_as_json_string_coerced(tmp_path: Path) -> None:
    """evidence/environment 传 JSON 字符串时自动解析并正常 claim。"""

    base = _confirmed_args()
    args = RecordPocResultArgs.model_validate(
        {
            **base.model_dump(),
            "evidence": json.dumps(base.evidence.model_dump(), ensure_ascii=False),
            "environment": json.dumps(base.environment.model_dump(), ensure_ascii=False),
        }
    )
    result = asyncio.run(run_record_poc_result(_ctx(tmp_path), RecordPocResultConfig(), args))
    assert result.output["recorded"] is True
    assert result.output["result"]["status"] == "confirmed"


def _unverified_args(**overrides: object) -> RecordPocResultArgs:
    base: dict[str, object] = {
        "source_finding_id": "af-001",
        "status": "unverified",
        "exploit_script_path": "tasks/poc/af-001/exploit.py",
        "reasoning": "端到端环境不可用",
        "failure_reason": "build 不可用且外部依赖（邮件回调）不可构造",
        "verification_mode": "static_argument",
    }
    base.update(overrides)
    return RecordPocResultArgs(**base)


def test_poc_unverified_requires_verification_mode(tmp_path: Path) -> None:

    args = _unverified_args()
    args.verification_mode = None
    with pytest.raises(ValueError, match="verification_mode"):
        asyncio.run(run_record_poc_result(_ctx(tmp_path), RecordPocResultConfig(), args))


def test_poc_unverified_unit_test_requires_script_and_output(tmp_path: Path) -> None:
    """unit_test 模式必须有实际运行通过的测试脚本与输出。"""

    args = _unverified_args(verification_mode="unit_test")
    with pytest.raises(ValueError, match="unit_test_path"):
        asyncio.run(run_record_poc_result(_ctx(tmp_path), RecordPocResultConfig(), args))
    args = _unverified_args(
        verification_mode="unit_test", unit_test_path="tasks/poc/af-001/test_x.py"
    )
    with pytest.raises(ValueError, match="unit_test_output"):
        asyncio.run(run_record_poc_result(_ctx(tmp_path), RecordPocResultConfig(), args))


def test_poc_unverified_unit_test_accepts_with_evidence(tmp_path: Path) -> None:
    args = _unverified_args(
        verification_mode="unit_test",
        unit_test_path="tasks/poc/af-001/test_escape.py",
        unit_test_output="1 passed: 转义输出仍含 <script>",
    )
    result = asyncio.run(run_record_poc_result(_ctx(tmp_path), RecordPocResultConfig(), args))
    out = result.output["result"]
    assert out["status"] == "unverified"
    assert out["verification_mode"] == "unit_test"
    assert out["unit_test_path"] == "tasks/poc/af-001/test_escape.py"
