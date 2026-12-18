"""Experiment Record 的直接文件归档实现。"""

from __future__ import annotations

import json
import shutil
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel

# 失败隔离——实验新增 partial 状态、Stage 新增 skipped 终态与 skipped_because 字段、final.json 新增
# failed_stages/skipped_stages。：断点续跑——experiment.json 新增 resumes 数组（每次续跑 显式封存
# from_status/scanner 基线）；新增 Agent Checkpoint 文件（stages/<id>/agent_state.<key>.json，agent
# 循环每步原子快照）。：降级语义——stage.json/stage_outcomes 新增 degraded 标记与 completed_degraded 状态、static
# 输出新增 failed_plugins、候选消费 Stage 输出新增 degraded_inputs；降级 Stage 计入 partial、不复用于 Resume。：索引
# （calls 实参形态）、CG 级 filtered_out、 verification decisions（evidence_requests/dossier
# 中立区/rerun_skipped_reason）。：verification decisions（first_round_votes/dossier 两轮封存）。
RECORD_SCHEMA_VERSION = 12

# Agent Checkpoint 文件 schema：agent 循环每步写入的完整状态快照。
AGENT_CHECKPOINT_SCHEMA = "agent_checkpoint/v1"


@dataclass(frozen=True)
class PluginAttempt:
    """一次插件物理调用在实验记录中的定位信息。"""

    stage_id: str
    plugin_id: str
    plugin_kind: str
    number: int
    root: Path
    started_at: str


@dataclass(frozen=True)
class StageAttempt:
    """一次 LangGraph Node attempt 的持久化定位信息。"""

    stage_id: str
    stage_type: str
    number: int
    root: Path
    started_at: str


def utc_now() -> datetime:
    return datetime.now(UTC)


def _json_default(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"无法序列化类型: {type(value).__name__}")


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, default=_json_default) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


class ExperimentRecord:
    """管理一个实验目录中的结构化记录。

    首次运行经 ``create`` 创建；断点续跑经 ``open`` 重开 同一目录，Stage 以 attempt 递增的方式续写。
    """

    def __init__(self, root: Path, metadata: dict[str, Any]) -> None:
        self.root = root
        self._metadata = metadata
        self._lock = threading.RLock()

    @classmethod
    def open(cls, root: Path) -> "ExperimentRecord":
        """重开一个既有实验目录（Resume 入口）；目录缺失时显式失败。"""

        metadata_path = root / "experiment.json"
        if not metadata_path.is_file():
            raise ValueError(f"不是有效的实验记录目录（缺 experiment.json）: {root}")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        record = cls(root, metadata)
        record.log("实验记录已重开（Resume）")
        return record

    @property
    def status(self) -> str:
        """experiment.json 中封存的当前实验状态。"""

        return str(self._metadata.get("status", ""))

    @classmethod
    def create(
        cls,
        *,
        root: Path,
        raw_config: str,
        experiment_id: str,
        experiment_name: str,
        config_schema_version: int,
        baseline: dict[str, Any],
        target: dict[str, Any],
        config_sources: dict[str, Any] | None = None,
    ) -> "ExperimentRecord":
        root.mkdir(parents=True, exist_ok=False)
        # config.yaml 封存的是合成后的完整实验配置（schema v5），
        # 所见即所得；三个源文件的溯源在 experiment.json 的 config_sources。
        (root / "config.yaml").write_text(raw_config, encoding="utf-8")
        metadata = {
            "record_schema_version": RECORD_SCHEMA_VERSION,
            "experiment_id": experiment_id,
            "experiment_name": experiment_name,
            "config_schema_version": config_schema_version,
            "config_sources": config_sources or {},
            "status": "created",
            "created_at": utc_now().isoformat(),
            "started_at": None,
            "finished_at": None,
            "baseline": baseline,
            "target": target,
        }
        record = cls(root, metadata)
        record._flush_metadata()
        record.log("实验记录已创建")
        return record

    def set_status(self, status: str) -> None:
        with self._lock:
            self._metadata["status"] = status
            if status == "running" and self._metadata["started_at"] is None:
                self._metadata["started_at"] = utc_now().isoformat()
            if status in {"failed", "completed", "partial"}:
                self._metadata["finished_at"] = utc_now().isoformat()
            self._flush_metadata()
            self.log(f"实验状态更新为 {status}")

    def log(self, message: str) -> None:
        with self._lock:
            timestamp = utc_now().isoformat()
            with (self.root / "runtime.log").open("a", encoding="utf-8") as stream:
                stream.write(f"{timestamp} {message}\n")

    def start_stage(self, stage_id: str, stage_type: str, input_data: Any) -> StageAttempt:
        started_at = utc_now()
        stage_root = self.root / "stages" / stage_id
        attempts_root = stage_root / "attempts"
        attempts_root.mkdir(parents=True, exist_ok=True)
        numbers = [
            int(path.name)
            for path in attempts_root.iterdir()
            if path.is_dir() and path.name.isdigit()
        ]
        number = max(numbers, default=0) + 1
        attempt_root = attempts_root / f"{number:03d}"
        _write_json(stage_root / "input.json", input_data)
        _write_json(attempt_root / "input.json", input_data)
        value = {
            "id": stage_id,
            "type": stage_type,
            "attempt": number,
            "status": "running",
            "started_at": started_at,
            "finished_at": None,
            "duration_ms": None,
            "metrics": {},
        }
        _write_json(stage_root / "stage.json", value)
        _write_json(attempt_root / "stage.json", value)
        (stage_root / "output.json").unlink(missing_ok=True)
        (stage_root / "error.json").unlink(missing_ok=True)
        self.log(f"Stage 开始 id={stage_id} type={stage_type} attempt={number:03d}")
        return StageAttempt(
            stage_id=stage_id,
            stage_type=stage_type,
            number=number,
            root=attempt_root,
            started_at=started_at.isoformat(),
        )

    def complete_stage(
        self,
        attempt: StageAttempt,
        output: Any,
        metrics: dict[str, int | float],
        *,
        degraded: bool = False,
    ) -> None:
        finished_at = utc_now()
        started = datetime.fromisoformat(attempt.started_at)
        stage_root = self.root / "stages" / attempt.stage_id
        _write_json(stage_root / "output.json", output)
        _write_json(attempt.root / "output.json", output)
        value = {
            "id": attempt.stage_id,
            "type": attempt.stage_type,
            "attempt": attempt.number,
            "status": "completed_degraded" if degraded else "completed",
            "degraded": degraded,
            "started_at": started,
            "finished_at": finished_at,
            "duration_ms": round((finished_at - started).total_seconds() * 1000, 3),
            "metrics": metrics,
        }
        _write_json(stage_root / "stage.json", value)
        _write_json(attempt.root / "stage.json", value)
        self.log(
            f"Stage 完成 id={attempt.stage_id} type={attempt.stage_type} "
            f"attempt={attempt.number:03d}"
            + ("（降级：存在失败插件或降级输入）" if degraded else "")
        )
        # 提交缺失告警：以 _missing_count 结尾的指标非零 = agent 提交入口疑似系统性故障，ERROR 级落 runtime.log（阶段仍
        # completed）。
        for key, metric_value in metrics.items():
            if (
                isinstance(metric_value, (int, float))
                and key.endswith("_missing_count")
                and metric_value > 0
            ):
                self.log(
                    f"ERROR Stage id={attempt.stage_id} {key}={int(metric_value)}"
                    "（agent 提交缺失，疑似提交入口系统性故障，详见运行日志）"
                )

    def fail_stage(
        self,
        attempt: StageAttempt,
        error: BaseException,
    ) -> None:
        finished_at = utc_now()
        started = datetime.fromisoformat(attempt.started_at)
        stage_root = self.root / "stages" / attempt.stage_id
        error_value = {"type": type(error).__name__, "message": str(error)}
        _write_json(stage_root / "error.json", error_value)
        _write_json(attempt.root / "error.json", error_value)
        value = {
            "id": attempt.stage_id,
            "type": attempt.stage_type,
            "attempt": attempt.number,
            "status": "failed",
            "started_at": started,
            "finished_at": finished_at,
            "duration_ms": round((finished_at - started).total_seconds() * 1000, 3),
            "metrics": {},
        }
        _write_json(stage_root / "stage.json", value)
        _write_json(attempt.root / "stage.json", value)
        self.log(
            f"Stage 失败 id={attempt.stage_id} type={attempt.stage_type} "
            f"attempt={attempt.number:03d} error={type(error).__name__}"
        )

    def skip_stage(
        self,
        stage_id: str,
        stage_type: str,
        skipped_because: list[str],
    ) -> None:
        """封存级联跳过：未执行≠执行失败，不产生 attempt。"""

        now = utc_now()
        stage_root = self.root / "stages" / stage_id
        value = {
            "id": stage_id,
            "type": stage_type,
            "attempt": None,
            "status": "skipped",
            "started_at": now,
            "finished_at": now,
            "duration_ms": 0,
            "metrics": {},
            "skipped_because": skipped_because,
        }
        _write_json(stage_root / "stage.json", value)
        self.log(
            f"Stage 跳过 id={stage_id} type={stage_type} 因上游失败: {','.join(skipped_because)}"
        )

    def start_plugin(
        self,
        *,
        stage_id: str,
        plugin_id: str,
        plugin_kind: str,
        input_data: Any,
    ) -> PluginAttempt:
        """为一次插件调用分配顺序号，并记录它收到的完整输入。"""

        with self._lock:
            attempts_root = self.root / "stages" / stage_id / "plugins" / plugin_id / "attempts"
            attempts_root.mkdir(parents=True, exist_ok=True)
            numbers = [
                int(path.name)
                for path in attempts_root.iterdir()
                if path.is_dir() and path.name.isdigit()
            ]
            number = max(numbers, default=0) + 1
            attempt_root = attempts_root / f"{number:03d}"
            started_at = utc_now()
            _write_json(attempt_root / "input.json", input_data)
            _write_json(
                attempt_root / "plugin.json",
                {
                    "id": plugin_id,
                    "kind": plugin_kind,
                    "attempt": number,
                    "status": "running",
                    "started_at": started_at,
                    "finished_at": None,
                    "duration_ms": None,
                    "metrics": {},
                },
            )
            self.log(f"Plugin 开始 stage={stage_id} id={plugin_id} attempt={number:03d}")
            return PluginAttempt(
                stage_id=stage_id,
                plugin_id=plugin_id,
                plugin_kind=plugin_kind,
                number=number,
                root=attempt_root,
                started_at=started_at.isoformat(),
            )

    def complete_plugin(
        self,
        attempt: PluginAttempt,
        output: Any,
        metrics: dict[str, int | float],
    ) -> None:
        """封存成功插件调用的输出与小规模稳定指标。"""

        finished_at = utc_now()
        started_at = datetime.fromisoformat(attempt.started_at)
        _write_json(attempt.root / "output.json", output)
        _write_json(
            attempt.root / "plugin.json",
            {
                "id": attempt.plugin_id,
                "kind": attempt.plugin_kind,
                "attempt": attempt.number,
                "status": "completed",
                "started_at": started_at,
                "finished_at": finished_at,
                "duration_ms": round((finished_at - started_at).total_seconds() * 1000, 3),
                "metrics": metrics,
            },
        )
        self.log(
            f"Plugin 完成 stage={attempt.stage_id} id={attempt.plugin_id} "
            f"attempt={attempt.number:03d}"
        )

    def fail_plugin(self, attempt: PluginAttempt, error: BaseException) -> None:
        """记录插件失败；异常仍由调用方抛给 Stage 和 LangGraph。"""

        finished_at = utc_now()
        started_at = datetime.fromisoformat(attempt.started_at)
        _write_json(
            attempt.root / "error.json",
            {"type": type(error).__name__, "message": str(error)},
        )
        _write_json(
            attempt.root / "plugin.json",
            {
                "id": attempt.plugin_id,
                "kind": attempt.plugin_kind,
                "attempt": attempt.number,
                "status": "failed",
                "started_at": started_at,
                "finished_at": finished_at,
                "duration_ms": round((finished_at - started_at).total_seconds() * 1000, 3),
                "metrics": {},
            },
        )
        self.log(
            f"Plugin 失败 stage={attempt.stage_id} id={attempt.plugin_id} "
            f"attempt={attempt.number:03d} error={type(error).__name__}"
        )

    def write_final(self, value: dict[str, Any]) -> None:
        _write_json(self.root / "final.json", value)

    def archive_tree(self, source_root: Path, dest_name: str) -> dict[str, int]:
        """把工作副本内的产物目录树整体封存进实验记录。

        用于 report 阶段的领域报告树（reports/）。返回文件数与字节数；记录内同名树会被覆盖更新（幂等，重跑 stage 不产生重复内容）。
        """

        destination = self.root / dest_name
        if destination.exists():
            shutil.rmtree(destination)
        shutil.copytree(source_root, destination)
        file_count = 0
        total_bytes = 0
        for path in destination.rglob("*"):
            if path.is_file():
                file_count += 1
                total_bytes += path.stat().st_size
        self.log(f"归档目录树 {dest_name}/：{file_count} 个文件，{total_bytes} 字节")
        return {"file_count": file_count, "total_bytes": total_bytes}

    def completed_stage_outputs(self, *, include_degraded: bool = True) -> dict[str, Any]:
        """读取已封存 Stage 输出，供失败实验的 final.json 汇总部分结果。

        Resume 复用侧传 ``include_degraded=False`` 排除—— 降级 Stage 必须整段重跑补齐失败部分。
        """

        outputs: dict[str, Any] = {}
        stages_root = self.root / "stages"
        if not stages_root.is_dir():
            return outputs
        reusable_statuses = (
            {"completed", "completed_degraded"} if include_degraded else {"completed"}
        )
        for output_path in sorted(stages_root.glob("*/output.json")):
            stage_path = output_path.parent / "stage.json"
            if not stage_path.is_file():
                continue
            stage = json.loads(stage_path.read_text(encoding="utf-8"))
            if stage.get("status") not in reusable_statuses:
                continue
            outputs[output_path.parent.name] = json.loads(output_path.read_text(encoding="utf-8"))
        return outputs

    def stage_summaries(self) -> dict[str, dict[str, Any]]:
        """读取实际开始过的 Stage 状态与指标。"""

        summaries: dict[str, dict[str, Any]] = {}
        stages_root = self.root / "stages"
        if not stages_root.is_dir():
            return summaries
        for stage_path in sorted(stages_root.glob("*/stage.json")):
            value = json.loads(stage_path.read_text(encoding="utf-8"))
            summary = {
                "type": value.get("type"),
                "status": value.get("status"),
                "duration_ms": value.get("duration_ms"),
                "metrics": value.get("metrics", {}),
            }
            if value.get("skipped_because") is not None:
                summary["skipped_because"] = value.get("skipped_because")
            summaries[stage_path.parent.name] = summary
        return summaries

    def record_llm_interaction(self, value: dict[str, Any]) -> None:
        """按调用追加完整模型交互；凭据不会进入 value。"""

        with self._lock:
            path = self.root / "llm" / "interactions.jsonl"
            path.parent.mkdir(parents=True, exist_ok=True)
            serialized = json.dumps(
                value,
                ensure_ascii=False,
                default=_json_default,
                separators=(",", ":"),
            )
            with path.open("a", encoding="utf-8") as stream:
                stream.write(serialized + "\n")

    # ── Agent Checkpoint：agent 循环每步的状态快照 ──

    def agent_checkpoint_writer(self, stage_id: str, key: str) -> Callable[[dict[str, Any]], None]:
        """返回把 agent 状态快照原子写入 attempt 目录的回调。

        key 区分同一 stage 内的多个循环实例（如 autofind 的 phase1/phase2、 poc 的每漏洞
        agent）。写入失败只记日志不抛异常——checkpoint 是恢复 能力的保障而非实验正确性的一部分，其故障不得终止实验。
        """

        path = self.root / "stages" / stage_id / f"agent_state.{key}.json"

        def write(state: dict[str, Any]) -> None:
            try:
                _write_json(
                    path,
                    {
                        "schema": AGENT_CHECKPOINT_SCHEMA,
                        "stage_id": stage_id,
                        "key": key,
                        "updated_at": utc_now().isoformat(),
                        "state": state,
                    },
                )
            except OSError as exc:
                self.log(
                    f"WARN Agent Checkpoint 写入失败 stage={stage_id} "
                    f"key={key} error={type(exc).__name__}"
                )

        return write

    def load_agent_checkpoint(self, stage_id: str, key: str) -> dict[str, Any] | None:
        """读取该 stage/key 的最新 agent 快照；不存在或损坏时返回 None。"""

        path = self.root / "stages" / stage_id / f"agent_state.{key}.json"
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if data.get("schema") != AGENT_CHECKPOINT_SCHEMA:
            return None
        state = data.get("state")
        return state if isinstance(state, dict) else None

    def append_resume(self, info: dict[str, Any]) -> None:
        """封存一次续跑的溯源信息（experiment.json 的 resumes 数组）。"""

        with self._lock:
            resumes = self._metadata.setdefault("resumes", [])
            if not isinstance(resumes, list):
                raise TypeError("experiment.json 的 resumes 字段已损坏")
            resumes.append(info)
            self._flush_metadata()
            self.log(f"实验续跑 from_status={info.get('from_status')}")

    def _flush_metadata(self) -> None:
        _write_json(self.root / "experiment.json", self._metadata)
