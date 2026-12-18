"""实验边界容器清理测试。

poc 阶段不再自拆容器；runner 在图执行结束后按 build 输出的 compose 路径 幂等拆除。覆盖：正常路径调用 docker compose
down、build 失败（无 compose 路径）零调用、拆除异常不外抛。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vulnscan.runner.record import ExperimentRecord
from vulnscan.runner.service import _teardown_compose_environments


def _record_with_build(root: Path, compose_rel: str | None) -> ExperimentRecord:
    record = ExperimentRecord.create(
        root=root,
        raw_config="name: t",
        experiment_id="t",
        experiment_name="t",
        config_schema_version=7,
        baseline={"kind": "test_run", "clean": True},
        target={"kind": "test_run"},
    )
    result: dict[str, Any] = {"status": "ready"}
    if compose_rel is not None:
        result["docker_compose_path"] = compose_rel
    attempt = record.start_stage("build", "build", {})
    record.complete_stage(attempt, {"result": result}, {})
    return record


def test_teardown_invokes_compose_down(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    """build 输出携带 compose 路径 → 实验边界调用 docker compose down。"""

    working = tmp_path / "repository"
    compose = working / "tasks" / "build" / "docker-compose.yml"
    compose.parent.mkdir(parents=True)
    compose.write_text("services: {}\n", encoding="utf-8")
    record = _record_with_build(tmp_path / "record", "tasks/build/docker-compose.yml")

    calls: list[list[str]] = []
    monkeypatch.setattr(
        "vulnscan.runner.service.subprocess.run",
        lambda args, **kwargs: calls.append(list(args)) or type("R", (), {"returncode": 0})(),
    )
    _teardown_compose_environments(record, working)
    assert len(calls) == 1
    assert calls[0][:3] == ["docker", "compose", "-f"]
    assert calls[0][3].endswith("docker-compose.yml")
    assert calls[0][4:7] == ["down", "--volumes", "--remove-orphans"]


def test_teardown_skips_when_no_compose(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    """build 失败（无 compose 路径）→ 零调用（容器从未拉起）。"""

    record = _record_with_build(tmp_path / "record", None)
    calls: list[Any] = []
    monkeypatch.setattr(
        "vulnscan.runner.service.subprocess.run",
        lambda args, **kwargs: calls.append(args),
    )
    _teardown_compose_environments(record, tmp_path)
    assert calls == []


def test_teardown_swallows_docker_failure(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    """docker 命令异常（如 daemon 不可用）→ 不外抛，不阻断实验封存。"""

    working = tmp_path / "repository"
    compose = working / "tasks" / "build" / "docker-compose.yml"
    compose.parent.mkdir(parents=True)
    compose.write_text("services: {}\n", encoding="utf-8")
    record = _record_with_build(tmp_path / "record", "tasks/build/docker-compose.yml")

    def _boom(args, **kwargs):  # noqa: ANN001, ANN202
        raise RuntimeError("docker daemon unreachable")

    monkeypatch.setattr("vulnscan.runner.service.subprocess.run", _boom)
    # 不抛异常即通过；日志路径在 record.runtime.log（此处只验证不外抛）。
    _teardown_compose_environments(record, working)
    assert (tmp_path / "record" / "final.json").exists() is False  # 未写 final
    assert json.loads((tmp_path / "record" / "experiment.json").read_text())["experiment_id"] == "t"
