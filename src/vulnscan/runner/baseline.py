"""实验创建前的仓库与目标身份校验。"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Any


def _git(path: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(path), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise ValueError((completed.stderr or completed.stdout).strip())
    return completed.stdout.strip()


def find_git_root(path: Path) -> Path | None:
    """返回包含 path 的 Git 根目录；非 Git 目录返回 None。"""

    candidate = path if path.is_dir() else path.parent
    try:
        return Path(_git(candidate, "rev-parse", "--show-toplevel")).resolve()
    except ValueError:
        return None


def git_identity(path: Path, *, require_clean: bool) -> dict[str, Any]:
    """读取 Git commit，并按需拒绝脏工作区。"""

    root = find_git_root(path)
    if root is None:
        raise ValueError(f"目录不属于 Git 仓库: {path}")
    status = _git(root, "status", "--porcelain")
    if require_clean and status:
        raise ValueError(f"Git 工作区必须干净后才能创建实验: {root}")
    return {
        "kind": "git",
        "root": str(root),
        "commit": _git(root, "rev-parse", "HEAD"),
        "clean": not bool(status),
    }


def target_identity(path: Path, *, require_clean_git: bool) -> dict[str, Any]:
    """Git 目标使用 commit，非 Git 目标使用完整目录内容哈希。"""

    resolved = path.resolve()
    if not resolved.is_dir():
        raise ValueError(f"目标源码不存在或不是目录: {resolved}")
    root = find_git_root(resolved)
    if root is not None:
        identity = git_identity(resolved, require_clean=require_clean_git)
        identity["path"] = str(resolved)
        return identity
    return {
        "kind": "directory_hash",
        "path": str(resolved),
        "sha256": _hash_directory(resolved),
    }


def _hash_directory(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        relative = path.relative_to(root).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        digest.update(b"\0")
    return digest.hexdigest()
