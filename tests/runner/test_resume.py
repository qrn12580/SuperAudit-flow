"""断点续跑的行为测试：Checkpoint、状态门槛、一致性、白名单复用。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from vulnscan.runner import resume_experiment, run_experiment
from vulnscan.runner.record import AGENT_CHECKPOINT_SCHEMA, ExperimentRecord
from vulnscan.stages.agent_runtime import AgentSettings, run_react_agent

_FIXTURE_TARGET = str(Path(__file__).parents[1] / "fixtures" / "java" / "rce")


def _options(log_root: Path):
    from vulnscan.runner import RunnerOptions

    return RunnerOptions(
        log_root=log_root,
        require_config_in_repository=False,
        require_clean_repository=False,
        require_clean_target=False,
    )


# ── Checkpoint 读写（record 层）──────────────────────────────────────────────


def test_checkpoint_roundtrip_and_corruption(tmp_path: Path) -> None:
    root = tmp_path / "exp"
    record = ExperimentRecord.create(
        root=root,
        raw_config="x: 1\n",
        experiment_id="exp",
        experiment_name="exp",
        config_schema_version=6,
        baseline={},
        target={},
    )
    writer = record.agent_checkpoint_writer("autofind", "phase1")
    writer({"messages": [{"role": "user", "content": "hi"}], "step": 3, "claims": []})

    path = root / "stages" / "autofind" / "agent_state.phase1.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["schema"] == AGENT_CHECKPOINT_SCHEMA
    assert payload["key"] == "phase1"
    assert payload["state"]["step"] == 3

    restored = record.load_agent_checkpoint("autofind", "phase1")
    assert restored == payload["state"]

    # 缺失 / 损坏 / schema 不符 → None（恢复源缺失不构成实验失败）
    assert record.load_agent_checkpoint("autofind", "phase2") is None
    path.write_text("not-json", encoding="utf-8")
    assert record.load_agent_checkpoint("autofind", "phase1") is None
    path.write_text(json.dumps({"schema": "other/v9", "state": {}}), encoding="utf-8")
    assert record.load_agent_checkpoint("autofind", "phase1") is None


# ── Agent 循环级恢复（agent_runtime 层）─────────────────────────────────────


class _ScriptProvider:
    """按脚本回放；耗尽后抛错模拟崩溃。"""

    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.requests: list[list[dict[str, Any]]] = []

    def complete_with_tools(self, messages, tools, max_tokens=None):
        self.requests.append(json.loads(json.dumps(messages)))
        if not self.responses:
            raise ConnectionError("模拟 LLM 服务超时崩溃")
        return self.responses.pop(0)

    def complete(self, messages):
        return {"content": "## 审计目标\n- t\n"}


def _tool_resp(call_id: str, name: str, arguments: dict[str, Any]):
    return {
        "message": {"role": "assistant", "content": "", "reasoning_content": None},
        "tool_calls": [
            {
                "id": call_id,
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }
        ],
        "usage": {"total_tokens": 100},
    }


def _finish_resp():
    return {
        "message": {"role": "assistant", "content": "done", "reasoning_content": None},
        "tool_calls": None,
        "usage": {"total_tokens": 100},
    }


class _FakePlugins:
    async def run_tool(self, *, stage_id, plugin, working_path, args):
        class _Out:
            output = {"content": "file-body", "truncated": False}

        return _Out()


def _agent_kwargs(provider: Any, **extra: Any) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "provider": provider,
        "tools": [{"name": "read_file", "parameters": {}}],
        "settings": AgentSettings.model_validate(
            {
                "model_id": "m",
                "max_steps": 10,
                "token_budget": 1_000_000,
                "no_progress_threshold": 3,
                "message_window": 4,
                "summary_trigger": 500_000,
                "max_tokens_per_step": 1024,
                "max_repeat_warnings": 2,
            }
        ),
        "system_prompt": "sys",
        "initial_user_message": "go",
        "plugins": _FakePlugins(),
        "plugin_map": {"read_file": type("P", (), {"id": "read_file"})()},
        "working_path": Path("."),
        "stage_id": "autofind",
        "claim_collector": lambda name, output: None,
    }
    kwargs.update(extra)
    return kwargs


def test_agent_checkpoint_written_each_step_and_resume_continues() -> None:
    # 第一次运行：两步成功，第三步 LLM 崩溃（响应耗尽）。
    snapshots: list[dict[str, Any]] = []
    crashed = _ScriptProvider(
        [
            _tool_resp("c1", "read_file", {"path": "a.py"}),
            _tool_resp("c2", "read_file", {"path": "b.py"}),
        ]
    )
    with pytest.raises(ConnectionError):
        asyncio.run(
            run_react_agent(
                **_agent_kwargs(
                    crashed,
                    checkpoint_writer=snapshots.append,
                )
            )
        )
    # plan/act 各写一次：≥2 个快照，末快照含两轮工具结果与 step 计数
    assert len(snapshots) >= 2
    last = snapshots[-1]
    assert last["step"] >= 2
    rendered = json.dumps(last["messages"], ensure_ascii=False)
    assert "file-body" in rendered

    # 恢复运行：从最后快照继续，一步完成；请求历史以快照为前缀。
    resumed = _ScriptProvider([_finish_resp()])
    result = asyncio.run(
        run_react_agent(
            **_agent_kwargs(
                resumed,
                checkpoint_writer=snapshots.append,
                resume_state=last,
                resume_notice="[续跑提示] 现场已重建",
            )
        )
    )
    assert result.terminated_reason == "agent_finished"
    # 新请求的 messages 以快照历史为前缀，且尾部追加了续跑提示（user 承载）
    first_request = resumed.requests[0]
    assert first_request[0]["role"] == "system"
    assert first_request[-1]["role"] == "user"
    assert "续跑提示" in first_request[-1]["content"]
    assert result.step >= last["step"]


# ── 实验级 Resume（runner 层）───────────────────────────────────────────────


def _disable_prepare_plugins(config_tree, language: str = "java") -> None:
    catalog = config_tree.load_production_catalog(language)
    for entry in catalog["stages"]:
        if entry["type"] == "prepare":
            for plugin in entry["config"]["plugins"]:
                plugin["enabled"] = False
    config_tree.write_catalog(f"{language}.yaml", catalog)


def _prepare_experiment(config_tree, tmp_path: Path) -> Path:
    """构造一个 prepare-only 的 completed 实验；随后可改为 zombie/running 或篡改目标测试 Resume。"""

    _disable_prepare_plugins(config_tree)
    config_path = config_tree.project(
        name="resume-test",
        target=_FIXTURE_TARGET,
        segments={"prepare": True},
    )
    result = run_experiment(config_path, options=_options(tmp_path / "logs"))
    assert result.status == "completed"
    return result.record_path


def test_resume_rejects_completed_experiment(config_tree, tmp_path: Path) -> None:
    record_path = _prepare_experiment(config_tree, tmp_path)
    with pytest.raises(ValueError, match="不可续跑"):
        resume_experiment(record_path)


def test_resume_allows_zombie_running_status_and_reruns_prepare(config_tree, tmp_path: Path) -> None:
    """进程硬崩溃后 status 停留 running（僵尸）→ 允许续跑；prepare 非白名单恒重跑。"""

    record_path = _prepare_experiment(config_tree, tmp_path)
    experiment_path = record_path / "experiment.json"
    experiment = json.loads(experiment_path.read_text(encoding="utf-8"))
    experiment["status"] = "running"
    experiment_path.write_text(json.dumps(experiment, ensure_ascii=False, indent=2), encoding="utf-8")

    result = resume_experiment(record_path, options=_options(tmp_path / "logs"))

    assert result.status == "completed"
    assert len([p for p in (record_path / "stages" / "prepare" / "attempts").iterdir() if p.is_dir()]) == 2
    resumes = json.loads(experiment_path.read_text(encoding="utf-8"))["resumes"]
    assert len(resumes) == 1
    assert resumes[0]["from_status"] == "running"
    assert resumes[0]["scanner"]["kind"] in {"git", "not_git"}
    final = json.loads((record_path / "final.json").read_text(encoding="utf-8"))
    assert final["resumed"] is True
    assert not (record_path / "resume.lock").exists()


def test_resume_rejects_mutated_non_git_target(config_tree, tmp_path: Path) -> None:
    """非 Git 目标（directory_hash 身份）：篡改目标内容 → 哈希变化拒绝续跑。"""

    record_path = _prepare_experiment(config_tree, tmp_path)
    experiment_path = record_path / "experiment.json"
    experiment = json.loads(experiment_path.read_text(encoding="utf-8"))
    experiment["status"] = "running"
    experiment_path.write_text(json.dumps(experiment, ensure_ascii=False, indent=2), encoding="utf-8")
    # 复制目标到临时目录后篡改，避免污染测试夹具
    target = tmp_path / "mutable-target"
    target.mkdir()
    (target / "Demo.java").write_text("class Demo {}", encoding="utf-8")
    config_path = record_path / "config.yaml"
    sealed = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    sealed["target"]["path"] = str(target)
    config_path.write_text(yaml.safe_dump(sealed, sort_keys=False), encoding="utf-8")
    # 重新封存目标哈希基线（模拟原实验针对该目标）后篡改
    import hashlib

    def hash_dir(root: Path) -> str:
        digest = hashlib.sha256()
        for item in sorted(p for p in root.rglob("*") if p.is_file()):
            rel = item.relative_to(root).as_posix()
            digest.update(rel.encode())
            digest.update(b"\0")
            digest.update(item.read_bytes())
            digest.update(b"\0")
        return digest.hexdigest()

    sealed_meta = json.loads(experiment_path.read_text(encoding="utf-8"))
    sealed_meta["target"] = {"kind": "directory_hash", "path": str(target), "sha256": hash_dir(target)}
    experiment_path.write_text(json.dumps(sealed_meta, ensure_ascii=False, indent=2), encoding="utf-8")
    (target / "Extra.java").write_text("class Extra {}", encoding="utf-8")

    with pytest.raises(ValueError, match="内容哈希已变化"):
        resume_experiment(record_path, options=_options(tmp_path / "logs"))


def test_resume_rejects_when_target_language_seal_broken(config_tree, tmp_path: Path) -> None:
    """封存配置的 target.path 被改指其他语言目录 → 语言复检显式拒绝。"""

    record_path = _prepare_experiment(config_tree, tmp_path)
    experiment_path = record_path / "experiment.json"
    experiment = json.loads(experiment_path.read_text(encoding="utf-8"))
    experiment["status"] = "running"
    experiment_path.write_text(json.dumps(experiment, ensure_ascii=False, indent=2), encoding="utf-8")
    config_path = record_path / "config.yaml"
    sealed = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    other_target = tmp_path / "other-lang"
    other_target.mkdir()
    (other_target / "app.py").write_text("print('hi')\n", encoding="utf-8")
    sealed["target"]["path"] = str(other_target)
    config_path.write_text(yaml.safe_dump(sealed, sort_keys=False), encoding="utf-8")

    with pytest.raises(ValueError, match="不在封存配置声明中"):
        resume_experiment(record_path, options=_options(tmp_path / "logs"))


# ── CLI 入口形态 ────────────────────────────────────────────────────────────


def test_cli_requires_exactly_one_of_config_or_resume() -> None:
    from typer.testing import CliRunner

    from vulnscan.cli import app

    runner = CliRunner()
    both = runner.invoke(app, ["--config", "x.yaml", "--resume", "logs/x"])
    assert both.exit_code != 0
    neither = runner.invoke(app, [])
    assert neither.exit_code != 0
    assert "distill" not in runner.invoke(app, ["--help"]).output
