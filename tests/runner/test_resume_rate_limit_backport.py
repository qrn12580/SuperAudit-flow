"""429 退避参数 resume backport测试。

旧封存配置缺 rate_limit_* 三字段时，从磁盘通用库存回填并留痕；封存已配置者严格尊重；磁盘无该模型者不动。
"""

from __future__ import annotations

from pathlib import Path

from vulnscan.runner import resume
from vulnscan.runner.config import ModelConfig
from vulnscan.runner.record import ExperimentRecord


def _record(tmp_path: Path) -> ExperimentRecord:
    return ExperimentRecord.create(
        root=tmp_path / "exp",
        raw_config="x: 1\n",
        experiment_id="exp",
        experiment_name="exp",
        config_schema_version=6,
        baseline={},
        target={},
    )


def _model(model_id: str, **kwargs) -> ModelConfig:
    defaults: dict = {
        "id": model_id,
        "provider": "openai",
        "api_style": "chat_completions",
        "model": "example-model",
        "base_url": "https://example.invalid/v1",
        "api_key_env": "EXAMPLE_KEY",
        "timeout_seconds": 60,
        "max_retries": 2,
        "temperature": None,
        "seed": None,
    }
    defaults.update(kwargs)
    return ModelConfig(**defaults)


def _disk_fields(model_id: str) -> dict:
    """读磁盘通用库存中该模型的 rate_limit 三字段（backport 的期望值）。"""
    import yaml

    repo_root = Path(__file__).resolve().parents[2]
    inventory = yaml.safe_load((repo_root / "configs" / "general" / "common.yaml").read_text())
    for entry in inventory["models"]:
        if entry["id"] == model_id:
            return {
                "rate_limit_max_retries": entry.get("rate_limit_max_retries"),
                "rate_limit_backoff_base_seconds": entry.get("rate_limit_backoff_base_seconds"),
                "rate_limit_backoff_cap_seconds": entry.get("rate_limit_backoff_cap_seconds"),
            }
    raise KeyError(model_id)


class TestBackportRateLimitRetry:
    def test_backports_missing_fields_from_disk_inventory(self, tmp_path: Path):
        """磁盘库存有值而封存缺省 → 注入三字段。"""
        from vulnscan.runner.config import ExperimentConfig

        experiment_config = ExperimentConfig.model_construct(models=[_model("longcat2.5-preview")])
        record = _record(tmp_path)
        backported = resume._backport_rate_limit_retry(record, experiment_config)
        assert backported == ["longcat2.5-preview"]
        model = experiment_config.models[0]
        expect = _disk_fields("longcat2.5-preview")
        assert model.rate_limit_max_retries == expect["rate_limit_max_retries"]
        assert model.rate_limit_backoff_base_seconds == expect["rate_limit_backoff_base_seconds"]
        assert model.rate_limit_backoff_cap_seconds == expect["rate_limit_backoff_cap_seconds"]

    def test_sealed_values_respected(self, tmp_path: Path):
        """封存已配置者严格尊重封存（所见即所得），不回填覆盖。"""
        from vulnscan.runner.config import ExperimentConfig

        experiment_config = ExperimentConfig.model_construct(
            models=[
                _model(
                    "longcat2.5-preview",
                    rate_limit_max_retries=3,
                    rate_limit_backoff_base_seconds=2.0,
                    rate_limit_backoff_cap_seconds=30.0,
                )
            ]
        )
        record = _record(tmp_path)
        assert resume._backport_rate_limit_retry(record, experiment_config) == []
        model = experiment_config.models[0]
        assert model.rate_limit_max_retries == 3
        assert model.rate_limit_backoff_base_seconds == 2.0
        assert model.rate_limit_backoff_cap_seconds == 30.0

    def test_unknown_model_untouched(self, tmp_path: Path):
        """磁盘库存没有的模型（自封存口径）保持缺省，不报错。"""
        from vulnscan.runner.config import ExperimentConfig

        experiment_config = ExperimentConfig.model_construct(
            models=[_model("totally-unknown-model")]
        )
        record = _record(tmp_path)
        assert resume._backport_rate_limit_retry(record, experiment_config) == []
        assert experiment_config.models[0].rate_limit_max_retries is None

    def test_backport_logged(self, tmp_path: Path):
        """回填不静默：runtime.log 留痕。"""
        from vulnscan.runner.config import ExperimentConfig

        experiment_config = ExperimentConfig.model_construct(models=[_model("longcat2.5-preview")])
        record = _record(tmp_path)
        resume._backport_rate_limit_retry(record, experiment_config)
        log_text = (record.root / "runtime.log").read_text()
        assert "429 退避参数回填" in log_text
        assert "longcat2.5-preview" in log_text
