"""方案 A 端口隔离测试：宿主端口解析、compose 改写、access_info 同步、 不可隔离回落（host network / 区间语法）。"""

from __future__ import annotations

import pytest

from vulnscan.stages.build_cache import (
    _HOST_PORT_REWRITE_IMPOSSIBLE,
    _host_port_of_entry,
    _host_side_of,
    isolate_host_ports,
    port_owner_for,
)
from vulnscan.stages.port_allocator import release_ports


class TestHostPortParsing:
    def test_short_syntax_host_cont(self):
        assert _host_port_of_entry("5679:5678") == 5679

    def test_short_syntax_with_proto(self):
        assert _host_port_of_entry("5679:5678/tcp") == 5679

    def test_short_syntax_with_ip(self):
        assert _host_port_of_entry("127.0.0.1:5679:5678") == 5679

    def test_short_syntax_ipv6_bracket(self):
        assert _host_port_of_entry("[::1]:5679:5678") == 5679

    def test_container_only_no_host_mapping(self):
        assert _host_port_of_entry("5678") is None
        assert _host_port_of_entry("5678/udp") is None

    def test_range_unsupported(self):
        assert _host_port_of_entry("2000-3000:2000-3000") == _HOST_PORT_REWRITE_IMPOSSIBLE

    def test_bare_ipv6_unsupported(self):
        assert _host_port_of_entry("fd00::1:5679:5678") == _HOST_PORT_REWRITE_IMPOSSIBLE

    def test_long_syntax_published(self):
        assert _host_side_of({"published": 5679, "target": 5678}) == 5679

    def test_long_syntax_no_published(self):
        assert _host_side_of({"target": 5678}) is None

    def test_long_syntax_host_mode(self):
        assert (
            _host_side_of({"published": 5679, "target": 5678, "mode": "host"})
            == _HOST_PORT_REWRITE_IMPOSSIBLE
        )


def _compose_with_ports(main_ports, secondary_ports=None):
    services = {
        "app": {"image": "node:22", "ports": list(main_ports)},
    }
    if secondary_ports is not None:
        services["db"] = {"image": "postgres:16", "ports": list(secondary_ports)}
    return {"services": services}


class TestIsolateHostPorts:
    def setup_method(self):
        self.owner = port_owner_for(__file__)

    def teardown_method(self):
        release_ports(self.owner)

    def test_no_ports_passthrough(self):
        """exec 模式（无宿主端口）零开销：compose 与 access_info 原样返回。"""
        compose = {"services": {"app": {"image": "node:24", "command": ["sleep", "infinity"]}}}
        access = {"ports": [], "base_url": ""}
        result = isolate_host_ports(compose, access, self.owner)
        assert result == (compose, access)

    def test_short_syntax_rewrite_and_access_sync(self):
        compose = _compose_with_ports(["5679:5678"])
        access = {
            "ports": [5679],
            "base_url": "http://localhost:5679",
            "notes": "REST at http://127.0.0.1:5679/rest and port 5679",
        }
        result = isolate_host_ports(compose, access, self.owner)
        assert result is not None
        new_compose, new_access = result
        rewritten = new_compose["services"]["app"]["ports"]
        assert len(rewritten) == 1
        host_side, container_side = rewritten[0].split(":")
        assert container_side == "5678"  # 容器侧不动
        new_host = int(host_side)
        assert new_host != 5679  # 宿主侧被改写
        assert new_access["ports"] == [new_host]  # access_info 严格同步
        assert new_access["base_url"] == f"http://localhost:{new_host}"
        assert f"127.0.0.1:{new_host}/rest" in new_access["notes"]
        # 带主机前缀的端口严格替换；无主机上下文的裸提及保持不动
        # （避免误伤无关数字，消费方以 ports/base_url 为准）
        assert new_access["notes"].endswith("port 5679")

    def test_main_and_secondary_share_consistent_map(self):
        compose = _compose_with_ports(["3101:3101"], secondary_ports=["5432:5432"])
        access = {"ports": [3101], "base_url": "http://localhost:3101"}
        result = isolate_host_ports(compose, access, self.owner)
        assert result is not None
        new_compose, _ = result
        assert new_compose["services"]["app"]["ports"][0] != "3101:3101"
        assert new_compose["services"]["db"]["ports"][0] != "5432:5432"

    def test_long_syntax_dict_rewrite(self):
        compose = {
            "services": {
                "app": {
                    "image": "node:22",
                    "ports": [{"published": "8080", "target": 80}],
                }
            }
        }
        result = isolate_host_ports(compose, {"ports": [8080]}, self.owner)
        assert result is not None
        new_compose, _ = result
        item = new_compose["services"]["app"]["ports"][0]
        assert item["target"] == 80
        assert int(item["published"]) != 8080

    def test_host_network_falls_back(self):
        compose = {
            "services": {"app": {"image": "n", "network_mode": "host", "ports": ["5678:5678"]}}
        }
        assert isolate_host_ports(compose, {}, self.owner) is None

    def test_range_syntax_falls_back(self):
        compose = _compose_with_ports(["2000-3000:2000-3000"])
        assert isolate_host_ports(compose, {}, self.owner) is None

    def test_container_only_port_untouched(self):
        """纯容器侧声明（无宿主映射）不触发分配。"""
        compose = _compose_with_ports(["5678"])
        access = {"ports": []}
        result = isolate_host_ports(compose, access, self.owner)
        assert result == (compose, access)

    def test_two_owners_get_distinct_ports(self):
        compose_a = _compose_with_ports(["5679:5678"])
        compose_b = _compose_with_ports(["5679:5678"])
        ra = isolate_host_ports(compose_a, {"ports": [5679]}, self.owner + "-a")
        rb = isolate_host_ports(compose_b, {"ports": [5679]}, self.owner + "-b")
        assert ra is not None and rb is not None
        port_a = int(ra[0]["services"]["app"]["ports"][0].split(":")[0])
        port_b = int(rb[0]["services"]["app"]["ports"][0].split(":")[0])
        assert port_a != port_b


@pytest.mark.parametrize("path_a,path_b", [("/tmp/w1", "/tmp/w2")])
def test_port_owner_stable_and_distinct(path_a, path_b):
    assert port_owner_for(__import__("pathlib").Path(path_a)) != port_owner_for(
        __import__("pathlib").Path(path_b)
    )
    assert port_owner_for(__import__("pathlib").Path(path_a)) == port_owner_for(
        __import__("pathlib").Path(path_a)
    )
