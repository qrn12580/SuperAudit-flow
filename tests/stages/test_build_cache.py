"""build_cache 单元测试：repo key 归一、bind 判定、lockfile 漂移、 compose 重发（缓存镜像 + 挂载替换 + 依赖回拷包装器）。"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from vulnscan.stages.build_cache import (
    _bootstrap_command,
    _is_bind,
    check_lockfiles,
    normalize_repo_url,
    render_compose,
)


def _entry(**overrides):
    base = {
        "repo_key": "github.com/n8n-io/n8n",
        "image": "vulngym-base/n8n-io/n8n:8e81f3e3",
        "main_service": "app",
        "app_dir": "/home/node/app",
        "dep_dirs": ["node_modules"],
        "base_commit": "8e81f3e3deadbeef",
        "project_type": "web",
        "access_info": {"ports": [5678], "base_url": "http://localhost:5678"},
        "lockfiles": {"package-lock.json": "a" * 64},
        "compose_main": {
            "image": "node:22",
            "user": "1000:1000",
            "command": ["npm", "run", "start"],
            "volumes": [
                "../../:/home/node/app",
                "npm_cache:/home/node/.npm",
            ],
            "ports": ["5678:5678"],
            "environment": {"N8N_PORT": "5678"},
        },
        "secondary_services": {
            "postgres": {
                "image": "postgres:16",
                "volumes": ["pgdata:/var/lib/postgresql/data"],
            }
        },
    }
    base.update(overrides)
    return base


class TestNormalizeRepoUrl:
    def test_https_with_git_suffix(self):
        assert normalize_repo_url("https://github.com/N8n-io/n8n.git") == "github.com/n8n-io/n8n"

    def test_ssh_remote(self):
        assert (
            normalize_repo_url("git@github.com:FlowiseAI/Flowise.git")
            == "github.com/flowiseai/flowise"
        )


class TestIsBind:
    def test_binds(self):
        assert _is_bind("../../:/workspace")
        assert _is_bind("./init:/docker-entrypoint-initdb.d")
        assert _is_bind("/abs/path:/x")
        assert _is_bind(".:/x")

    def test_named_volume(self):
        assert not _is_bind("npm_cache:/home/node/.npm")
        assert not _is_bind("pgdata:/var/lib/postgresql/data")


class TestCheckLockfiles:
    def test_pass(self, tmp_path: Path):
        lock = tmp_path / "package-lock.json"
        lock.write_text("{}")
        digest = hashlib.sha256(b"{}").hexdigest()
        entry = _entry(lockfiles={"package-lock.json": digest})
        assert check_lockfiles(tmp_path, entry) is None

    def test_drift(self, tmp_path: Path):
        lock = tmp_path / "package-lock.json"
        lock.write_text('{"changed": true}')
        entry = _entry(lockfiles={"package-lock.json": "a" * 64})
        reason = check_lockfiles(tmp_path, entry)
        assert reason is not None and "漂移" in reason

    def test_missing(self, tmp_path: Path):
        entry = _entry(lockfiles={"package-lock.json": "a" * 64})
        reason = check_lockfiles(tmp_path, entry)
        assert reason is not None and "缺失" in reason


class TestRenderCompose:
    def test_main_swapped_and_rebind(self, tmp_path: Path):
        compose = render_compose(_entry(), tmp_path)
        main = compose["services"]["app"]
        # 镜像换成缓存 tag
        assert main["image"] == "vulngym-base/n8n-io/n8n:8e81f3e3"
        assert f"{tmp_path}:/home/node/app" in main["volumes"]
        assert "npm_cache:/home/node/.npm" in main["volumes"]
        assert not any(str(v).startswith("../") for v in main["volumes"])
        # entrypoint 包装器：回拷 node_modules 后 exec 原命令
        assert main["entrypoint"][0] == "sh"
        assert "dep-cache/node_modules" in main["entrypoint"][2]
        assert main["entrypoint"][3:] == ["--", "npm", "run", "start"]
        assert main["command"] == []
        # 副服务原样
        assert compose["services"]["postgres"]["image"] == "postgres:16"

    def test_string_entrypoint_normalized(self, tmp_path: Path):
        entry = _entry(
            compose_main={
                "image": "python:3.12",
                "entrypoint": "python server.py --port 8000",
                "volumes": ["/old:/app"],
            },
            dep_dirs=[],
        )
        compose = render_compose(entry, tmp_path)
        main = compose["services"]["app"]
        assert main["entrypoint"][3:] == [
            "--",
            "python",
            "server.py",
            "--port",
            "8000",
        ]
        # command 保留原值（未设置则不动）
        assert "command" not in main or main.get("command") is not None


def test_bootstrap_command():
    entry = _entry(dep_dirs=["node_modules", ".venv"])
    cmd = _bootstrap_command(entry)
    assert "/opt/dep-cache/node_modules" in cmd
    assert "/opt/dep-cache/.venv" in cmd


def test_manifest_roundtrip_shape(tmp_path: Path):
    """manifest 序列化结构可被 load_manifest 读回（repos 字典）。"""

    manifest = {
        "version": 1,
        "repos": {"github.com/n8n-io/n8n": _entry()},
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    from vulnscan.stages.build_cache import load_manifest

    loaded = load_manifest(path)
    assert loaded is not None
    assert "github.com/n8n-io/n8n" in loaded["repos"]
