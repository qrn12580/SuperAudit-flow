"""五阶段端到端冒烟测试：prepare → autofind → build → poc → report。

使用伪 codebase-memory 脚本与伪 LLM provider/Mock ModelRegistry，零网络、零 Docker、
零真实索引二进制调用；验证精简后的合成、预检、DAG、封存与 final 汇总全链路。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from vulnscan.runner import RunnerOptions, run_experiment

_FIXTURE_TARGET = str(Path(__file__).parents[1] / "fixtures" / "java" / "rce")


def _options(log_root: Path) -> RunnerOptions:
    return RunnerOptions(
        log_root=log_root,
        require_config_in_repository=False,
        require_clean_repository=False,
        require_clean_target=False,
    )


def _fake_cbm_script(tmp_path: Path) -> Path:
    script = tmp_path / "fake-cbm"
    script.write_text(
        """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if "index_repository" in args:
    print(json.dumps({"status": "indexed", "project": "fake", "nodes": 1, "edges": 0}))
else:
    print(json.dumps({"content": [{"type": "text", "text": "fake architecture: demo"}]}))
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _configure_fake_binary(config_tree, binary: Path) -> None:
    """把临时三源模板里的 codebase-memory binary_path 指向伪脚本。"""

    catalog = config_tree.load_production_catalog("java")
    for stage in catalog["stages"]:
        for plugin in stage["config"].get("plugins", []):
            cfg = plugin.get("config") or {}
            if "binary_path" in cfg:
                cfg["binary_path"] = str(binary)
    # 缩短等待：禁用无关 GitHub 网络工具
    for stage in catalog["stages"]:
        if stage["type"] == "autonomous_discovery":
            for plugin in stage["config"].get("plugins", []):
                if plugin["id"] == "fetch_advisories":
                    plugin["enabled"] = False
    config_tree.write_catalog("java.yaml", catalog)


class _FakeProvider:
    """按工具面判断相位并回放脚本化工具调用；跨多个 stage 共用。"""

    def __init__(self) -> None:
        self.finding_claimed = False
        self.build_claimed = False
        self.audit_claimed = False
        self.poc_claimed = False
        self.review_claimed = False
        self.report_claimed = False
        self.report_writes = 0

    @staticmethod
    def _finish() -> dict[str, Any]:
        return {
            "message": {"role": "assistant", "content": "done", "reasoning_content": None},
            "tool_calls": None,
            "usage": {"total_tokens": 20},
        }

    @staticmethod
    def _call(call_id: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "message": {"role": "assistant", "content": "", "reasoning_content": None},
            "tool_calls": [
                {
                    "id": call_id,
                    "function": {"name": name, "arguments": json.dumps(args)},
                }
            ],
            "usage": {"total_tokens": 100},
        }

    def complete_with_tools(self, messages, tools, max_tokens=None):  # noqa: ANN001
        names = {tool.get("name") for tool in tools or []}
        if "record_finding" in names:
            if not self.finding_claimed:
                self.finding_claimed = True
                return self._call(
                    "autofind-1",
                    "record_finding",
                    {
                        "id": "af-1",
                        "type": "rce",
                        "file": "src/main/java/demo/ExecController.java",
                        "line": 18,
                        "severity": "high",
                        "reachability_reasoning": "HTTP 参数直达 Runtime.exec",
                        "code_snippets": [
                            {
                                "role": "source",
                                "file": "src/main/java/demo/ExecController.java",
                                "line": 14,
                                "text": "request.getParameter",
                            },
                            {
                                "role": "sink",
                                "file": "src/main/java/demo/ExecController.java",
                                "line": 18,
                                "text": "Runtime.exec",
                            },
                        ],
                        "trace": [
                            {"step": 1, "tool": "read_file", "summary": "read controller"}
                        ],
                        "confidence": 0.85,
                        "violates_threat_model": False,
                        "requires_non_default_config": False,
                        "input_not_controllable": False,
                        "implicit_protection": False,
                        "exaggerated_impact": False,
                        "strong_precondition": False,
                    },
                )
            return self._finish()
        if "record_build_result" in names:
            if not self.build_claimed:
                self.build_claimed = True
                return self._call(
                    "build-1",
                    "record_build_result",
                    {
                        "status": "ready",
                        "docker_compose_path": "tasks/build/docker-compose.yml",
                        "project_type": "web",
                        "verification_levels_passed": ["L1"],
                        "access_info": {
                            "ports": [8080],
                            "base_url": "http://127.0.0.1:8080",
                            "credentials": [],
                            "notes": "fake",
                        },
                        "evidence": {
                            "startup_logs": "started",
                            "health_check": "ok",
                            "container_status": "up",
                            "run_user": "1000:1000",
                            "screenshots": [],
                        },
                    },
                )
            return self._finish()
        if "record_review_verdict" in names:
            if not self.review_claimed:
                self.review_claimed = True
                return self._call(
                    "review-1",
                    "record_review_verdict",
                    {
                        "finding_id": "af-1",
                        "verdict": "accepted",
                        "reasoning": "读码确认控制器拼接命令，默认配置可达（ExecController.java:18）",
                        "code_verified": True,
                        "triggerable": True,
                        "attack_chain_complete": True,
                        "default_config_valid": True,
                        "design_intent": False,
                        "precondition_strength": "none",
                        "trust_boundary_impact": True,
                    },
                )
            return self._finish()
        if "record_audit_verdict" in names:
            if not self.audit_claimed:
                self.audit_claimed = True
                return self._call(
                    "audit-1",
                    "record_audit_verdict",
                    {
                        "finding_id": "af-af-1",
                        "verdict": "true_vulnerability",
                        "confidence": 0.9,
                        "reasoning": "链完整可达",
                        "violates_threat_model": False,
                        "requires_non_default_config": False,
                        "input_not_controllable": False,
                        "implicit_protection_breaks_chain": False,
                        "exaggerated_impact": False,
                        "strong_precondition": False,
                        "default_config_reachable": True,
                        "chain": [
                            {
                                "kind": "entry",
                                "file": "ExecController.java",
                                "line": 14,
                                "evidence": "req",
                                "reachable": True,
                            },
                            {
                                "kind": "sink",
                                "file": "ExecController.java",
                                "line": 18,
                                "evidence": "exec",
                                "reachable": True,
                            },
                        ],
                    },
                )
            return self._finish()
        if "record_poc_result" in names:
            if not self.poc_claimed:
                self.poc_claimed = True
                return self._call(
                    "poc-1",
                    "record_poc_result",
                    {
                        "source_finding_id": "af-af-1",
                        "status": "confirmed",
                        "exploit_script_path": "tasks/poc/af-1/exploit.py",
                        "payload": "id",
                        "evidence": {
                            "trigger_output": "uid=0(root)",
                            "success_markers": ["uid=0(root)"],
                            "environment_state": "echo ok",
                            "screenshots": [],
                        },
                        "environment": {
                            "software_versions": [{"component": "app", "version": "1.0"}],
                            "dependency_chain": [],
                            "configuration_requirements": "default",
                            "reproduction_steps": ["docker compose up -d"],
                        },
                        "reasoning": "payload 触发 Runtime.exec",
                    },
                )
            return self._finish()
        if "record_report_result" in names:
            if self.report_writes == 0:
                self.report_writes += 1
                return self._call(
                    "report-w1",
                    "write_file",
                    {"path": "report/SCAN_REPORT.md", "content": "# Scan Report\n"},
                )
            if self.report_writes == 1:
                self.report_writes += 1
                return self._call(
                    "report-w2",
                    "write_file",
                    {
                        "path": "report/001-rce-demo/SECURITY-demo.md",
                        "content": "# RCE demo\n",
                    },
                )
            if not self.report_claimed:
                self.report_claimed = True
                return self._call(
                    "report-claim",
                    "record_report_result",
                    {
                        "scan_report_path": "report/SCAN_REPORT.md",
                        "findings": [
                            {
                                "slug": "001-rce-demo",
                                "title": "未授权 RCE",
                                "directory": "report/001-rce-demo",
                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                "cvss_score": 9.8,
                                "severity": "critical",
                                "severity_source": "poc_confirmed",
                                "source_finding_ids": ["af-1"],
                            }
                        ],
                        "info_items": [],
                        "stats": {
                            "cve_count": 1,
                            "info_count": 0,
                            "rejected_count": 0,
                            "false_positive_count": 0,
                            "inconclusive_count": 0,
                            "unverified_count": 0,
                            "not_evaluated_count": 0,
                        },
                    },
                )
            return self._finish()
        return self._finish()

    def complete(self, messages):  # noqa: ANN001
        return {"content": "summary"}


class _FakeRegistry:
    def __init__(self, config, record, session_id=None) -> None:  # noqa: ANN001
        self.provider = _FakeProvider()

    def get(self, model_id: str):  # noqa: ANN001
        return self.provider


def test_full_five_stage_flow_with_fake_provider(config_tree, tmp_path: Path, monkeypatch) -> None:
    binary = _fake_cbm_script(tmp_path)
    _configure_fake_binary(config_tree, binary)
    config_path = config_tree.project(
        name="full-flow",
        target=_FIXTURE_TARGET,
        language="java",
        segments={
            "prepare": True,
            "autofind": True,
            "build": True,
            "poc": True,
            "report": True,
        },
    )
    import vulnscan.runner.service as service

    monkeypatch.setattr(service, "ModelRegistry", _FakeRegistry)

    result = run_experiment(config_path, options=_options(tmp_path / "logs"))

    assert result.status == "completed", result.final
    final = result.final
    assert set(final["stage_outputs"]) == {"prepare", "autofind", "build", "poc", "report"}
    assert final["stage_outputs"]["prepare"]["plugins"]["codebase_memory_indexer"]["indexed"] is True
    autofind = final["stage_outputs"]["autofind"]
    assert len(autofind["findings"]) == 1
    assert autofind["findings"][0]["id"] == "af-1"
    assert final["stage_outputs"]["build"]["result"]["status"] == "ready"
    poc = final["stage_outputs"]["poc"]
    assert poc["vulnerability_count"] == 1
    assert len(poc["results"]) == 1
    assert poc["results"][0]["status"] == "confirmed"
    report = final["stage_outputs"]["report"]
    assert report["schema"] == "agent_report/v2"
    assert report["stats"]["cve_count"] == 1
    assert (result.record_path / "stages" / "autofind" / "stage.json").is_file()
    assert (result.record_path / "final.json").is_file()
    assert json.loads((result.record_path / "experiment.json").read_text())["status"] == "completed"
