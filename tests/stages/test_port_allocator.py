"""端口分配器测试：唯一性、重入覆盖、释放、占用跳过、死 owner 惰性清理。"""

from __future__ import annotations

import json
import os
import socket
import threading
from pathlib import Path

from vulnscan.stages.port_allocator import (
    allocate_ports,
    ports_of,
    release_ports,
)


def _registry(tmp_path: Path) -> Path:
    return tmp_path / "registry.json"


class TestAllocateAndRelease:
    def test_distinct_owners_get_distinct_ports(self, tmp_path: Path):
        reg = _registry(tmp_path)
        a = allocate_ports("owner-a", 2, registry_path=reg)
        b = allocate_ports("owner-b", 2, registry_path=reg)
        assert len(a) == 2 and len(b) == 2
        assert set(a).isdisjoint(set(b))

    def test_same_owner_realloc_overwrites(self, tmp_path: Path):
        reg = _registry(tmp_path)
        allocate_ports("owner", 1, registry_path=reg)
        second = allocate_ports("owner", 1, registry_path=reg)
        assert len(second) == 1
        # 重入后旧条目被覆盖（端口可能复用，但注册表只有一个条目）
        data = json.loads(reg.read_text())
        assert list(data) == ["owner"]

    def test_release_frees_registration(self, tmp_path: Path):
        reg = _registry(tmp_path)
        allocate_ports("owner", 1, registry_path=reg)
        release_ports("owner", registry_path=reg)
        assert ports_of("owner", registry_path=reg) == []

    def test_respects_requested_count(self, tmp_path: Path):
        reg = _registry(tmp_path)
        ports = allocate_ports("owner", 5, registry_path=reg)
        assert len(ports) == 5
        assert len(set(ports)) == 5

    def test_thread_safety(self, tmp_path: Path):
        """并发分配互斥：所有线程拿到的端口两两不重。"""
        reg = _registry(tmp_path)
        results: list[list[int]] = []
        lock = threading.Lock()

        def worker(i: int) -> None:
            ports = allocate_ports(f"t{i}", 3, registry_path=reg)
            with lock:
                results.append(ports)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        flat = [p for group in results for p in group]
        assert len(flat) == 18
        assert len(set(flat)) == 18

    def test_skips_occupied_port(self, tmp_path: Path):
        """bind 探测兜底：注册表外的真实占用端口不会被分配。"""
        reg = _registry(tmp_path)
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("0.0.0.0", 0))
        blocker.listen(1)
        occupied = blocker.getsockname()[1]
        try:
            ports = allocate_ports("owner", 2, registry_path=reg)
            assert occupied not in ports
        finally:
            blocker.close()

    def test_dead_owner_entry_pruned(self, tmp_path: Path):
        """pid 已死且端口空闲的旧条目在下次分配时被惰性回收。"""
        reg = _registry(tmp_path)
        reg.write_text(
            json.dumps(
                {
                    "ghost": {
                        "ports": [29999],
                        "pid": os.getpid(),  # 活进程：不清理
                    }
                }
            )
        )
        allocate_ports("owner", 1, registry_path=reg)
        assert "ghost" in json.loads(reg.read_text())
        # 把 ghost 的 pid 换成必然不存在的进程 → 下次分配时回收
        data = json.loads(reg.read_text())
        data["ghost"]["pid"] = 2**22  # 远超 pid_max 的死 pid
        reg.write_text(json.dumps(data))
        allocate_ports("other", 1, registry_path=reg)
        assert "ghost" not in json.loads(reg.read_text())

    def test_range_bounds_respected(self, tmp_path: Path, monkeypatch):
        monkeypatch.setenv("VULNGYM_PORT_RANGE", "30000-30010")
        reg = _registry(tmp_path)
        ports = allocate_ports("owner", 3, registry_path=reg)
        assert all(30000 <= p <= 30010 for p in ports)

    def test_exhaustion_raises(self, tmp_path: Path, monkeypatch):
        monkeypatch.setenv("VULNGYM_PORT_RANGE", "30000-30001")
        reg = _registry(tmp_path)
        allocate_ports("a", 1, registry_path=reg)
        allocate_ports("b", 1, registry_path=reg)
        import pytest

        with pytest.raises(RuntimeError, match="端口段"):
            allocate_ports("c", 1, registry_path=reg)
