"""实验配置的三源严格模型与合成入口。

三份源文件各带独立 schema 版本： - configs/project/<name>.yaml Project Schema：身份事实 + 模型选择 +
Segment 开关 - configs/general/common.yaml Common Schema：模型库存 -
configs/general/<lang>.yaml Language Schema：阶段目录（model_id 一律为 $MODEL_ID
占位符，由合成器按项目选择装配） 合成产物为 Experiment Configuration（schema_version=14），是实验行为的唯一权威来源。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PROJECT_CONFIG_SCHEMA_VERSION = 4
GENERAL_CONFIG_SCHEMA_VERSION = 3
# 精简五阶段版：移除 static/bizlogic/verification/consolidation/proliferation 相关配置；
# 合成产物 schema_version=14，项目配置 schema_version=4（五 Segment 开关）。
EXPERIMENT_CONFIG_SCHEMA_VERSION = 14

# 模型选择占位符：语言模板中所有 model_id 的值必须是它， 合成器替换为项目配置 model 字段选定的库存条目 id。
MODEL_ID_PLACEHOLDER = "$MODEL_ID"


class StrictModel(BaseModel):
    """拒绝未声明字段，避免配置拼写错误被静默忽略。"""

    model_config = ConfigDict(extra="forbid")


class TargetConfig(StrictModel):
    """待分析源码及研究者声明的语言集合。"""

    path: Path
    languages: list[str]

    @field_validator("languages")
    @classmethod
    def validate_languages(cls, value: list[str]) -> list[str]:
        normalized = [item.strip().lower() for item in value]
        if not normalized or any(not item for item in normalized):
            raise ValueError("target.languages 至少包含一种非空语言")
        if len(set(normalized)) != len(normalized):
            raise ValueError("target.languages 不允许重复")
        return normalized


class ModelConfig(StrictModel):
    """模型库存条目：纯可选对象，选谁由项目配置 model 字段决定。

    不携带 enabled——选择已是项目侧显式声明，密钥存在性由预检对 被引用模型校验兜底。
    """

    id: str
    provider: str
    api_style: Literal["responses", "chat_completions"]
    model: str
    base_url: str | None
    api_key_env: str
    timeout_seconds: int = Field(gt=0)
    max_retries: int = Field(ge=0)
    temperature: float | None
    seed: str | None
    # 思考强度：两种 api_style 均生效——responses 注入
    # request["reasoning"]={"effort":...}；chat_completions 注入顶层 reasoning_effort（DeepSeek
    # / OpenAI gpt-5 系 chat 接口原生接受）。null=不发送维持端点默认。
    reasoning_effort: Literal["low", "medium", "high"] | None = None
    # 思考开关（Qwen3 系 / llamacpp 本地引擎）：经 chat_template_kwargs.
    # enable_thinking 透传；null=不传维持端点默认（Qwen3.8 默认开）。
    # 仅 chat_completions api_style 生效，responses 配置非 null 显式报错。
    enable_thinking: bool | None = None
    # 429 传输层退避重试：SDK 内置 max_retries 之外的外层重试， 面向端点分钟级 429 波动。第 n 次失败后 sleep
    # random.uniform(base, min(cap, base*2^n))——随机化 退避防多 worker 同步重试风暴；null=不启用维持 SDK
    # 行为。三字段必须 同现（或全部缺省），cap >= base > 0，否则合成校验显式报错。
    rate_limit_max_retries: int | None = None
    rate_limit_backoff_base_seconds: float | None = None
    rate_limit_backoff_cap_seconds: float | None = None

    @model_validator(mode="after")
    def _rate_limit_retry_fields_consistent(self) -> ModelConfig:
        declared = [
            self.rate_limit_max_retries is not None,
            self.rate_limit_backoff_base_seconds is not None,
            self.rate_limit_backoff_cap_seconds is not None,
        ]
        if any(declared) and not all(declared):
            raise ValueError(
                f"模型 {self.id}: rate_limit_* 三字段必须同现或全部缺省（null=不启用）"
            )
        if self.rate_limit_max_retries is not None:
            if self.rate_limit_max_retries < 0:
                raise ValueError(f"模型 {self.id}: rate_limit_max_retries 不得为负")
            if self.rate_limit_backoff_base_seconds <= 0:
                raise ValueError(f"模型 {self.id}: rate_limit_backoff_base_seconds 须 > 0")
            if self.rate_limit_backoff_cap_seconds < self.rate_limit_backoff_base_seconds:
                raise ValueError(
                    f"模型 {self.id}: rate_limit_backoff_cap_seconds 不得小于 base_seconds"
                )
        return self


class PluginConfig(StrictModel):
    """归属于某个 Stage 的具体插件配置。"""

    id: str
    enabled: bool
    config: dict[str, Any]


class StageConfig(StrictModel):
    """YAML 到 LangGraph Node 的最小映射。"""

    id: str
    type: str
    enabled: bool
    depends_on: list[str]
    config: dict[str, Any]


class ProjectTargetConfig(StrictModel):
    """项目配置的目标声明；强制单语言以匹配一语言一模板的合成协议。"""

    path: Path
    languages: list[str]

    @field_validator("languages")
    @classmethod
    def validate_single_language(cls, value: list[str]) -> list[str]:
        normalized = [item.strip().lower() for item in value]
        if len(normalized) != 1 or not normalized[0]:
            raise ValueError("target.languages 必须恰好包含一种非空语言（v1 强制单语言）")
        return normalized


class SegmentSwitches(StrictModel):
    """精简五阶段 Pipeline Segment 的全量显式开关；键固定，禁止增删。

    仅保留 prepare + autofind + build + poc + report；static/bizlogic/prolifind
    及其派生的 verification/consolidation 已从本精简系统移除。
    """

    prepare: bool
    autofind: bool
    build: bool
    poc: bool
    report: bool


class ProjectConfig(StrictModel):
    """项目身份事实与执行意图；模型选择是身份级事实，其余行为参数 仍由通用模板携带。"""

    schema_version: Literal[4]
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    # 模型选择器：值为 common.yaml 库存条目 id；存在性由合成器跨源校验。
    model: str = Field(min_length=1)
    target: ProjectTargetConfig
    stages: SegmentSwitches


class CommonGeneralConfig(StrictModel):
    """通用配置的跨语言部分：目前只允许 models 资源区块。"""

    schema_version: Literal[2]
    models: list[ModelConfig]

    @model_validator(mode="after")
    def validate_unique_model_ids(self) -> "CommonGeneralConfig":
        model_ids = [item.id for item in self.models]
        if len(set(model_ids)) != len(model_ids):
            raise ValueError("models 中的 id 必须唯一")
        return self


class GeneralStageEntry(StrictModel):
    """语言目录中的一个物理阶段条目。

    与 StageConfig 的差异：没有 enabled 字段——启停语义完全由 Pipeline Segment
    展开决定，目录条目只提供完整行为参数。depends_on 声明该阶段可能依赖的全部上游（超集），合成器按启用集合过滤。
    """

    id: str
    type: str
    depends_on: list[str]
    config: dict[str, Any]


class LanguageGeneralConfig(StrictModel):
    """一份语言的阶段目录：收录该语言全部物理阶段的完整配置。

    static 段新增大仓稳定性必填键（规则 taint_query_shards、 template_rules 稳定性三键、settings
    探活/重启预算两键）。
    """

    schema_version: Literal[3]
    language: str

    @field_validator("language")
    @classmethod
    def validate_language(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("language 不能为空")
        return normalized

    stages: list[GeneralStageEntry]

    @staticmethod
    def _find_hardcoded_model_ids(node: Any, path: str) -> list[str]:
        """递归收集 model_id 键值不是占位符的位置（用于错误信息）。"""

        violations: list[str] = []
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "model_id" and value != MODEL_ID_PLACEHOLDER:
                    violations.append(f"{path}.model_id={value!r}")
                violations.extend(
                    LanguageGeneralConfig._find_hardcoded_model_ids(value, f"{path}.{key}")
                )
        elif isinstance(node, list):
            for index, item in enumerate(node):
                violations.extend(
                    LanguageGeneralConfig._find_hardcoded_model_ids(item, f"{path}[{index}]")
                )
        return violations

    @model_validator(mode="after")
    def validate_catalog(self) -> "LanguageGeneralConfig":
        for item in self.stages:
            violations = self._find_hardcoded_model_ids(item.config, f"stages.{item.id}")
            if violations:
                raise ValueError(
                    f"语言目录 stages.{item.id} 的 model_id 必须使用 "
                    f"{MODEL_ID_PLACEHOLDER} 占位符: {violations}"
                )
        stage_ids = [item.id for item in self.stages]
        if len(set(stage_ids)) != len(stage_ids):
            raise ValueError("stages 中的 id 必须唯一")
        type_counts: dict[str, int] = {}
        for item in self.stages:
            type_counts[item.type] = type_counts.get(item.type, 0) + 1
        duplicates = sorted(t for t, c in type_counts.items() if c > 1)
        if duplicates:
            raise ValueError(
                f"同一 Stage Type 在目录中出现多次，Segment 展开要求一型一实例: {duplicates}"
            )
        known = set(stage_ids)
        for item in self.stages:
            missing = set(item.depends_on) - known
            if missing:
                raise ValueError(f"Stage {item.id} 引用了目录中不存在的依赖: {sorted(missing)}")
            if item.id in item.depends_on:
                raise ValueError(f"Stage {item.id} 不能依赖自身")
        return self


class ExperimentConfig(StrictModel):
    """一次实验完整且自包含的五字段配置（合成产物，schema）。

    models 为无 enabled 的库存快照，各 stage 的 model_id 由合成器按项目配置 model 字段装配完成，不再是模板原生值。
    """

    schema_version: Literal[14]
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    target: TargetConfig
    models: list[ModelConfig]
    stages: list[StageConfig]

    @model_validator(mode="after")
    def validate_unique_ids_and_references(self) -> "ExperimentConfig":
        model_ids = [item.id for item in self.models]
        stage_ids = [item.id for item in self.stages]
        if len(set(model_ids)) != len(model_ids):
            raise ValueError("models 中的 id 必须唯一")
        if len(set(stage_ids)) != len(stage_ids):
            raise ValueError("stages 中的 id 必须唯一")
        known_stages = set(stage_ids)
        for stage in self.stages:
            plugin_ids = [
                str(plugin.get("id", ""))
                for plugin in stage.config.get("plugins", [])
                if isinstance(plugin, dict)
            ]
            if len(set(plugin_ids)) != len(plugin_ids):
                raise ValueError(f"Stage {stage.id} 的 plugins.id 必须唯一")
            missing = set(stage.depends_on) - known_stages
            if missing:
                raise ValueError(f"Stage {stage.id} 引用了不存在的依赖: {sorted(missing)}")
            if stage.id in stage.depends_on:
                raise ValueError(f"Stage {stage.id} 不能依赖自身")
        return self


@dataclass(frozen=True)
class LoadedProjectConfig:
    """项目配置的校验结果与原始 YAML 文本。"""

    path: Path
    raw_yaml: str
    value: ProjectConfig


@dataclass(frozen=True)
class LoadedCommonConfig:
    """common.yaml 的校验结果与原始 YAML 文本。"""

    path: Path
    raw_yaml: str
    value: CommonGeneralConfig


@dataclass(frozen=True)
class LoadedLanguageConfig:
    """语言目录的校验结果与原始 YAML 文本。"""

    path: Path
    raw_yaml: str
    value: LanguageGeneralConfig


def _read_strict_yaml(path: Path) -> tuple[str, dict[str, Any]]:
    resolved = path.resolve()
    if not resolved.is_file():
        raise ValueError(f"配置不存在或不是文件: {resolved}")
    raw_yaml = resolved.read_text(encoding="utf-8")
    raw = yaml.safe_load(raw_yaml)
    if not isinstance(raw, dict):
        raise ValueError(f"配置顶层必须是 YAML mapping: {resolved}")
    return raw_yaml, raw


def load_project_config(path: Path) -> LoadedProjectConfig:
    """读取并严格校验项目配置；相对目标路径以该文件所在目录为基准。"""

    resolved = path.resolve()
    raw_yaml, raw = _read_strict_yaml(resolved)
    value = ProjectConfig.model_validate(raw)
    if not value.target.path.is_absolute():
        value.target.path = (resolved.parent / value.target.path).resolve()
    else:
        value.target.path = value.target.path.resolve()
    return LoadedProjectConfig(path=resolved, raw_yaml=raw_yaml, value=value)


def load_common_config(configs_root: Path) -> LoadedCommonConfig:
    """按约定路径 configs/general/common.yaml 读取跨语言通用配置。"""

    resolved = (configs_root / "general" / "common.yaml").resolve()
    raw_yaml, raw = _read_strict_yaml(resolved)
    return LoadedCommonConfig(
        path=resolved,
        raw_yaml=raw_yaml,
        value=CommonGeneralConfig.model_validate(raw),
    )


def load_language_config(configs_root: Path, language: str) -> LoadedLanguageConfig:
    """按约定路径 configs/general/<language>.yaml 读取语言阶段目录。

    文件名与目录内 language 字段的一致性由合成器校验。
    """

    normalized = language.strip().lower()
    resolved = (configs_root / "general" / f"{normalized}.yaml").resolve()
    raw_yaml, raw = _read_strict_yaml(resolved)
    value = LanguageGeneralConfig.model_validate(raw)
    if value.language != normalized:
        raise ValueError(
            f"语言目录文件名 {resolved.name} 与其 language 字段 {value.language!r} 不一致"
        )
    return LoadedLanguageConfig(path=resolved, raw_yaml=raw_yaml, value=value)
