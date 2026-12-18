"""反馈信号契约映射器（feedback_signals）单测：全映射表覆盖。"""

from __future__ import annotations

from vulnscan.feedback_signals import build_feedback_signals


def _task(task_id: str = "v-src/A.java:10") -> dict:
    return {
        "id": task_id,
        "source": "verification",
        "channels": ["verification"],
        "type": "java.sql_injection",
        "file": "src/A.java",
        "line": 10,
        "severity": "unknown",
        "evidence_summary": "…",
    }


def _verdict(
    verdict: str = "true_vulnerability",
    *,
    input_not_controllable: bool = False,
    implicit_protection: bool = False,
    reasoning: str = "污点直达 sink，无防护",
) -> dict:
    return {
        "finding_id": "x",
        "verdict": verdict,
        "confidence": 0.8,
        "reasoning": reasoning,
        "input_not_controllable": input_not_controllable,
        "implicit_protection_breaks_chain": implicit_protection,
        "requires_non_default_config": False,
        "violates_threat_model": False,
        "strong_precondition": False,
        "exaggerated_impact": False,
        "default_config_reachable": True,
        "chain": [
            {
                "kind": "entry",
                "file": "src/A.java",
                "line": 5,
                "evidence": "@RequestParam",
                "reachable": True,
            },
            {
                "kind": "sink",
                "file": "src/A.java",
                "line": 10,
                "evidence": "stmt.executeQuery(q)",
                "reachable": True,
            },
        ],
    }


def _result(task_id: str, status: str, *, failure_reason: str | None = None, **extra) -> dict:
    payload = {
        "source_finding_id": task_id,
        "status": status,
        "payload": "admin' OR 1=1",
        "failure_reason": failure_reason,
        "verification_mode": None,
    }
    payload.update(extra)
    return payload


def _build(tasks, verdicts, results):
    return build_feedback_signals(tasks=tasks, audit_verdicts=verdicts, results=results)


class TestVerified:
    def test_confirmed_full_exploit(self):
        out = _build([_task("t1")], {"t1": _verdict()}, [_result("t1", "confirmed")])
        assert len(out["signals"]) == 1
        s = out["signals"][0]
        assert (s["class"], s["subtype"]) == ("VERIFIED", "full_exploit")
        assert s["evidence_grade"] == "poc_observed"
        assert out["stats"]["VERIFIED"] == 1

    def test_unverified_unit_test_sink_reached(self):
        out = _build(
            [_task("t1")],
            {"t1": _verdict()},
            [_result("t1", "unverified", verification_mode="unit_test")],
        )
        s = out["signals"][0]
        assert (s["class"], s["subtype"]) == ("VERIFIED", "sink_reached")


class TestIntercepted:
    def test_framework_safe_flag(self):
        out = _build(
            [_task("t1")],
            {"t1": _verdict("false_positive", implicit_protection=True)},
            [_result("t1", "false_positive")],
        )
        s = out["signals"][0]
        assert (s["class"], s["subtype"]) == ("INTERCEPTED", "framework_safe")
        assert s["evidence_grade"] == "poc_observed"

    def test_sanitized_by_reasoning_keyword(self):
        out = _build(
            [_task("t1")],
            {"t1": _verdict("false_positive", reasoning="输入经 PreparedStatement 预编译绑定")},
            [_result("t1", "false_positive")],
        )
        s = out["signals"][0]
        assert (s["class"], s["subtype"]) == ("INTERCEPTED", "sanitized")
        assert s["evidence_grade"] == "audit_inference"


class TestPathBroken:
    def test_source_not_controllable_independent_class(self):
        """A1：PATH_BROKEN 独立成类，不得并入 NOT_TRIGGERED。"""
        out = _build(
            [_task("t1")],
            {"t1": _verdict("false_positive", input_not_controllable=True)},
            [_result("t1", "false_positive")],
        )
        s = out["signals"][0]
        assert (s["class"], s["subtype"]) == (
            "PATH_BROKEN",
            "source_not_controllable",
        )
        assert s["evidence_grade"] == "audit_inference"

    def test_not_exploitable_no_dynamic_also_path_broken(self):
        out = _build(
            [_task("t1")],
            {"t1": _verdict("not_exploitable", input_not_controllable=True)},
            [],
        )
        s = out["signals"][0]
        assert s["class"] == "PATH_BROKEN"
        assert s["evidence_grade"] == "audit_only"


class TestNotTriggered:
    def test_plain_false_positive(self):
        out = _build(
            [_task("t1")],
            {"t1": _verdict("false_positive", reasoning="未观察到触发")},
            [_result("t1", "false_positive")],
        )
        s = out["signals"][0]
        assert s["class"] == "NOT_TRIGGERED"
        assert s["subtype"] is None
        # A2：P0 无 payload 矩阵，如实标注 null（蒸馏限制提案强度）
        assert s["payload_matrix"] is None

    def test_audit_hallucination(self):
        out = _build([_task("t1")], {"t1": _verdict("hallucination")}, [])
        s = out["signals"][0]
        assert (s["class"], s["subtype"]) == (
            "NOT_TRIGGERED",
            "audit_hallucination",
        )
        assert s["evidence_grade"] == "audit_only"

    def test_not_exploitable_plain(self):
        out = _build([_task("t1")], {"t1": _verdict("not_exploitable")}, [])
        s = out["signals"][0]
        assert (s["class"], s["subtype"]) == ("NOT_TRIGGERED", "not_exploitable")


class TestEnvFail:
    def test_env_failure_recorded_not_learned(self):
        out = _build(
            [_task("t1")],
            {"t1": _verdict()},
            [_result("t1", "inconclusive", failure_reason="docker compose 环境启动失败")],
        )
        s = out["signals"][0]
        assert s["class"] == "ENV_FAIL"
        assert s["evidence_grade"] == "poc_observed"
        assert "只记录不学习" in s["note"]

    def test_non_env_inconclusive_skipped(self):
        out = _build(
            [_task("t1")],
            {"t1": _verdict()},
            [_result("t1", "inconclusive", failure_reason="语义不明")],
        )
        assert out["signals"] == []
        assert out["skipped"][0]["reason"] == "inconclusive_undetermined"


class TestSkipped:
    def test_audit_missing(self):
        out = _build([_task("t1")], {}, [])
        assert out["skipped"][0]["reason"] == "audit_missing"

    def test_true_vuln_not_selected(self):
        out = _build([_task("t1")], {"t1": _verdict()}, [])
        assert out["skipped"][0]["reason"] == "not_selected_for_poc"

    def test_static_argument_only(self):
        out = _build(
            [_task("t1")],
            {"t1": _verdict()},
            [_result("t1", "unverified", verification_mode="static_argument")],
        )
        assert out["skipped"][0]["reason"] == "static_argument_only"

    def test_security_code_defect(self):
        out = _build([_task("t1")], {"t1": _verdict("security_code_defect")}, [])
        assert out["skipped"][0]["reason"] == "security_code_defect_not_vuln"


class TestContractShape:
    def test_sink_anchor_extracted(self):
        out = _build([_task("t1")], {"t1": _verdict()}, [_result("t1", "confirmed")])
        anchor = out["signals"][0]["sink_anchor"]
        assert anchor == {
            "file": "src/A.java",
            "line": 10,
            "evidence": "stmt.executeQuery(q)",
        }

    def test_stats_consistent(self):
        out = _build(
            [_task("t1"), _task("t2"), _task("t3")],
            {"t1": _verdict(), "t2": _verdict("hallucination"), "t3": _verdict()},
            [_result("t1", "confirmed")],
        )
        assert out["stats"] == {
            "VERIFIED": 1,
            "INTERCEPTED": 0,
            "NOT_TRIGGERED": 1,
            "PATH_BROKEN": 0,
            "ENV_FAIL": 0,
            "skipped": 1,
        }
        assert out["schema"] == "feedback_signals/v2"


class TestAuditReroute:
    def test_rerouted_confirmed_carries_marker(self):
        tasks = [_task("r1"), _task("t1")]
        verdicts = {
            "r1": _verdict(verdict="not_exploitable"),
            "t1": _verdict(),
        }
        results = [
            _result("r1", "confirmed"),
            _result("t1", "confirmed"),
        ]
        out = build_feedback_signals(
            tasks=tasks,
            audit_verdicts=verdicts,
            results=results,
            reroute_task_ids={"r1"},
        )
        by_id = {s["task_id"]: s for s in out["signals"]}
        assert by_id["r1"]["class"] == "VERIFIED"
        assert by_id["r1"]["audit_rerouted"] is True
        # 非回流任务不携带该字段（v1 兼容语义：缺省 False）。
        assert "audit_rerouted" not in by_id["t1"]

    def test_rerouted_false_positive_marks_reject_confirmation(self):
        tasks = [_task("r2")]
        verdicts = {"r2": _verdict(verdict="security_code_defect")}
        out = build_feedback_signals(
            tasks=tasks,
            audit_verdicts=verdicts,
            results=[_result("r2", "false_positive", failure_reason="净化拦截")],
            reroute_task_ids={"r2"},
        )
        s = out["signals"][0]
        # 回流侧 NOT_TRIGGERED/INTERCEPTED = 深审正确拒收的确认。
        assert s["class"] in ("NOT_TRIGGERED", "INTERCEPTED")
        assert s["audit_rerouted"] is True

    def test_reroute_ids_none_keeps_v1_shape(self):
        out = _build([_task("t1")], {"t1": _verdict()}, [_result("t1", "confirmed")])
        assert "audit_rerouted" not in out["signals"][0]
