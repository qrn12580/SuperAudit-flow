"""Runner 层测试共享夹具：用生产模板在临时目录搭建三源配置树。

Test Run 纪律（CONTEXT.md）：只使用临时目录，绝不写仓库 logs/；此处仅只读引用 configs/general/ 的生产模板作为目录素材。
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
GENERAL_ROOT = REPO_ROOT / "configs" / "general"

SEGMENT_KEYS = (
    "prepare",
    "autofind",
    "build",
    "poc",
    "report",
)

# Test Run 的假库存条目：项目配置默认 model 指向它；预检密钥检查读 TEST_MODEL_API_KEY，由 session 级 fixture 注入假值。
TEST_MODEL_ID = "test-model"


@pytest.fixture(autouse=True, scope="session")
def _test_model_api_key() -> None:
    os.environ.setdefault("TEST_MODEL_API_KEY", "test-run-placeholder")


class ConfigTree:
    """在 tmp_path 下维护 configs/{general,project}/ 三源结构。"""

    def __init__(self, root: Path) -> None:
        self.root = root

    @property
    def general_dir(self) -> Path:
        return self.root / "configs" / "general"

    def copy_production_templates(self) -> None:
        """复制生产通用模板进临时树；common 覆盖为单条假库存。

        生产 common.yaml 的条目密钥 Test Run 无从提供；统一覆盖为 无真实端点的 test-model 条目，需要真实语义的测试用
        write_common 自行提供。
        """

        self.general_dir.mkdir(parents=True, exist_ok=True)
        for filename in GENERAL_ROOT.glob("*.yaml"):
            if filename.name == "common.yaml":
                continue
            shutil.copy(filename, self.general_dir / filename.name)
        self.write_common(
            {
                "schema_version": 2,
                "models": [
                    {
                        "id": TEST_MODEL_ID,
                        "provider": "openai_compatible",
                        "api_style": "chat_completions",
                        "model": "test-model",
                        "base_url": "http://127.0.0.1:1",
                        "api_key_env": "TEST_MODEL_API_KEY",
                        "timeout_seconds": 30,
                        "max_retries": 0,
                        "temperature": 0.0,
                        "seed": None,
                        "reasoning_effort": None,
                    }
                ],
            }
        )

    def write_common(self, value: Any) -> Path:
        """写入或覆盖 common.yaml；value 为 dict 或 YAML 字符串。"""

        self.general_dir.mkdir(parents=True, exist_ok=True)
        path = self.general_dir / "common.yaml"
        path.write_text(
            value if isinstance(value, str) else yaml.safe_dump(value, sort_keys=False),
            encoding="utf-8",
        )
        return path

    def write_catalog(self, filename: str, value: Any) -> Path:
        """写入或覆盖一份语言目录；value 为 dict 或 YAML 字符串。"""

        self.general_dir.mkdir(parents=True, exist_ok=True)
        path = self.general_dir / filename
        path.write_text(
            value if isinstance(value, str) else yaml.safe_dump(value, sort_keys=False),
            encoding="utf-8",
        )
        return path

    def load_production_catalog(self, language: str = "java") -> dict[str, Any]:
        """读取生产语言目录原文，供测试按需篡改个别条目。"""

        return yaml.safe_load((GENERAL_ROOT / f"{language}.yaml").read_text(encoding="utf-8"))

    def _mutate_catalog(self, language: str, mutator) -> None:
        """基于临时树中的目录现状做增量修改。"""

        path = self.general_dir / f"{language}.yaml"
        catalog = yaml.safe_load(path.read_text(encoding="utf-8"))
        mutator(catalog)
        self.write_catalog(f"{language}.yaml", catalog)

    def project(
        self,
        *,
        name: str = "runner-test",
        target: str = ".",
        language: str = "java",
        segments: dict[str, bool] | None = None,
        model: str = TEST_MODEL_ID,
    ) -> Path:
        """写一份项目配置；未给出的 Segment 一律 False。"""

        switches = {key: False for key in SEGMENT_KEYS}
        switches.update(segments or {})
        project_dir = self.root / "configs" / "project"
        project_dir.mkdir(parents=True, exist_ok=True)
        path = project_dir / f"{name}.yaml"
        path.write_text(
            yaml.safe_dump(
                {
                    "schema_version": 4,
                    "name": name,
                    "model": model,
                    "target": {"path": target, "languages": [language]},
                    "stages": switches,
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        return path


@pytest.fixture
def config_tree(tmp_path: Path) -> ConfigTree:
    tree = ConfigTree(tmp_path)
    tree.copy_production_templates()
    return tree


@pytest.fixture
def test_options_kwargs() -> dict[str, Any]:
    """Test Run 的 RunnerOptions 关闭项集合。"""

    return {
        "require_config_in_repository": False,
        "require_clean_repository": False,
        "require_clean_target": False,
    }
