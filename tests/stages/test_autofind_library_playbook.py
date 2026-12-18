"""autofind 库项目形态探测与审计剧本注入。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from vulnscan.stages.autonomous_discovery import (
    _detect_library_shape,
    _phase2_initial_message,
)


def _shape(tmp_path: Path, inventory_present: bool):
    return asyncio.run(_detect_library_shape(tmp_path, inventory_present))


def test_js_library_shape_detected(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "libx",
                "main": "dist/index.js",
                "dependencies": {"lodash": "^4"},
            }
        ),
        encoding="utf-8",
    )
    library_like, reasons = _shape(tmp_path, inventory_present=True)
    assert library_like is True
    assert "main/exports" in reasons or "无 Web 服务器框架依赖" in reasons


def test_js_web_app_not_library(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"express": "^4"}}), encoding="utf-8"
    )
    library_like, _ = _shape(tmp_path, inventory_present=True)
    assert library_like is False


def test_empty_inventory_is_library_signal(tmp_path: Path) -> None:
    library_like, reasons = _shape(tmp_path, inventory_present=False)
    assert library_like is True
    assert "无 HTTP 路由种子命中" in reasons


def test_java_no_web_dependency_is_library(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        "<project><artifactId>liby</artifactId></project>", encoding="utf-8"
    )
    library_like, reasons = _shape(tmp_path, inventory_present=True)
    assert library_like is True
    assert "pom.xml" in reasons


def test_phase2_message_injects_playbook() -> None:
    block = "\n\n【库/框架审计剧本】\n· test-reason\n任务 A 转义完备性：…"
    msg = _phase2_initial_message("", [], library_block=block)
    assert "库/框架审计剧本" in msg
    assert "任务 A 转义完备性" in msg


def test_phase2_message_without_playbook() -> None:
    msg = _phase2_initial_message("EP1. ...", [])
    assert "库/框架审计剧本" not in msg
