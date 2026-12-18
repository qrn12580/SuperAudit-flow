"""宿主端口分配器（方案 A：放宽同仓互斥的端口隔离基座）。

同仓库多实验并发时，快路径复用的 compose 含 宿主端口映射，须为每个实验分配互不相同的宿主端口。本模块提供跨进程 唯一的端口分配：fcntl.flock 保护的
JSON 注册表 + socket bind 探测双保险。

设计要点： - 注册表条目带 pid 与时间戳：分配时惰性清理已死进程的旧条目（其端口 可能仍被残留容器占用，由 bind 探测兜底跳过）；- bind
探测是分配的权威判据：即使注册表残留脏数据，内核 bind 失败 即跳过该端口，永不分配冲突端口；- 释放是尽力而为：实验边界容器清理在别处，本模块的 release
只清注册表；残留条目由下次分配的死进程清理 + 探测兜底回收；
"""

from __future__ import annotations

import fcntl
import json
import os
import socket
import time
from pathlib import Path
from typing import Any

DEFAULT_REGISTRY_PATH = Path("/tmp/opencode/vulngym-port-registry.json")
DEFAULT_PORT_RANGE = (20000, 40000)
# 残留条目超龄且进程已死才可被惰性清理回收（秒）；防误清长实验。
STALE_OWNER_SECONDS = 24 * 3600


def _registry_path() -> Path:
    custom = os.environ.get("VULNGYM_PORT_REGISTRY")
    return Path(custom) if custom else DEFAULT_REGISTRY_PATH


def _port_range() -> tuple[int, int]:
    custom = os.environ.get("VULNGYM_PORT_RANGE")
    if custom and "-" in custom:
        lo, hi = custom.split("-", 1)
        return int(lo), int(hi)
    return DEFAULT_PORT_RANGE


def _port_bindable(port: int) -> bool:
    """探测宿主端口当前是否可 bind（未被任何进程/容器占用）。"""

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _load_unlocked(fh: Any) -> dict[str, Any]:
    try:
        data = json.load(fh)
    except (json.JSONDecodeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _prune_dead_owners(registry: dict[str, Any], now: float) -> None:
    """惰性清理：进程已死且（超龄或端口均已空闲）的旧条目。

    端口仍被占用（残留容器）→ 保守保留条目，依赖 bind 探测兜底不让 其他 owner 拿到该端口；空闲且进程已死 → 安全回收。
    """

    for owner in list(registry):
        entry = registry[owner]
        if not isinstance(entry, dict):
            del registry[owner]
            continue
        pid = entry.get("pid")
        if not isinstance(pid, int) or _pid_alive(pid):
            continue
        try:
            ports = [int(p) for p in entry.get("ports", [])]
        except (TypeError, ValueError):
            del registry[owner]  # 损坏条目：直接回收
            continue
        aged = now - float(entry.get("acquired_at", 0)) > STALE_OWNER_SECONDS
        freed = all(_port_bindable(p) for p in ports)
        if aged or freed:
            del registry[owner]


def allocate_ports(
    owner: str,
    count: int,
    *,
    registry_path: Path | None = None,
) -> list[int]:
    """为 owner 分配 count 个互不相同且当前空闲的宿主端口。

    跨进程安全（flock）；同一 owner 重复分配覆盖旧条目（实验重入语义）。端口不足时抛 RuntimeError（调用方回落同仓互斥/串行路径）。
    """

    path = registry_path or _registry_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    lo, hi = _port_range()
    now = time.time()
    with open(path, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.seek(0)
            registry = _load_unlocked(fh)
            _prune_dead_owners(registry, now)
            # 同 owner 重入：先回收旧条目
            registry.pop(owner, None)
            taken: set[int] = set()
            for entry in registry.values():
                taken.update(int(p) for p in entry.get("ports", []))
            allocated: list[int] = []
            for port in range(lo, hi + 1):
                if len(allocated) >= count:
                    break
                if port in taken or not _port_bindable(port):
                    continue
                allocated.append(port)
            if len(allocated) < count:
                raise RuntimeError(
                    f"端口段 [{lo}, {hi}] 无法为 {owner!r} 分配 {count} 个端口"
                    f"（已用 {len(taken)}，空闲不足）"
                )
            registry[owner] = {
                "ports": allocated,
                "pid": os.getpid(),
                "acquired_at": now,
            }
            fh.seek(0)
            fh.truncate()
            json.dump(registry, fh, ensure_ascii=False, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    return allocated


def release_ports(owner: str, *, registry_path: Path | None = None) -> None:
    """尽力而为释放 owner 的注册条目（不影响已占内核端口的容器）。"""

    path = registry_path or _registry_path()
    if not path.is_file():
        return
    with open(path, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.seek(0)
            registry = _load_unlocked(fh)
            if registry.pop(owner, None) is not None:
                fh.seek(0)
                fh.truncate()
                json.dump(registry, fh, ensure_ascii=False, indent=1)
                fh.flush()
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def ports_of(owner: str, *, registry_path: Path | None = None) -> list[int]:
    """查询 owner 当前持有的端口（只读，无锁竞争敏感，供诊断）。"""

    path = registry_path or _registry_path()
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    entry = data.get(owner) if isinstance(data, dict) else None
    if isinstance(entry, dict):
        return [int(p) for p in entry.get("ports", [])]
    return []
