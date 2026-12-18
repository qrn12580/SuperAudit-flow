"""claim 工具入参的宽容解析。

模型的序列化习惯无法靠 prompt 纠正，此处对 dict 型字段做 str→dict 宽容 解析（治本），配合 agent runtime 的 claim
熔断（连续被拒注入结构示例） 与直白错误信息共同消灭 claim 死循环。

全基准 batch_shell 343 次、record_* 系列 392 次 ValidationError 同因；poc 58/62 因连续被拒 触发 claim
熔断而 inconclusive、build 6/20 同因失败。
"""

from __future__ import annotations

import json
from typing import Any

_ITEM_WRAPPER_KEYS = ("item", "items")


def _unwrap_single_key_dict(value: dict[str, Any]) -> Any | None:
    """单键 item/items 包裹则返回内层值，否则 None（表示不是包裹形态）。"""

    if len(value) == 1 and next(iter(value)) in _ITEM_WRAPPER_KEYS:
        return value[next(iter(value))]
    return None


def coerce_json_object(value: Any, field_name: str = "") -> Any:
    """dict 型字段收到 JSON 字符串时自动解析为对象。

    解析失败时抛出直白 ValueError；
    """

    if isinstance(value, dict):
        inner = _unwrap_single_key_dict(value)
        # 仅内层确为 dict 时解包（object 字段语义）；其他形态交给 pydantic。
        return inner if isinstance(inner, dict) else value
    if not isinstance(value, str):
        return value
    where = f" {field_name}" if field_name else ""
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"你把{where or '该参数'}传成了字符串，但它必须是 JSON 对象（如 "
            '{"ports": [], "base_url": ""}），不是字符串。请直接传对象，不要加引号。'
            f"（字符串内容无法解析为 JSON: {exc.msg}）"
        ) from exc
    if not isinstance(parsed, dict):
        raise ValueError(
            f"你把{where or '该参数'}传成了字符串，但它必须是 JSON 对象（如 "
            '{"ports": [], "base_url": ""}）。解析结果不是对象，请直接传对象。'
        )
    return parsed


def coerce_json_array(value: Any, field_name: str = "") -> Any:
    """list 型字段收到 JSON 字符串时自动解析为数组（同 coerce_json_object 的动机）。

    空串/None 归一为空列表（模型表达"空"的病态形态）。
    """

    if isinstance(value, dict):
        inner = _unwrap_single_key_dict(value)
        if inner is not None:
            return inner if isinstance(inner, list) else [inner]
        return value
    if value == "" or value is None:
        return []
    if not isinstance(value, str):
        return value
    where = f" {field_name}" if field_name else ""
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"你把{where or '该参数'}传成了字符串，但它必须是 JSON 数组（如 "
            "[{...}, {...}]），不是字符串。请直接传数组，不要加引号。"
            f"（字符串内容无法解析为 JSON: {exc.msg}）"
        ) from exc
    if not isinstance(parsed, list):
        raise ValueError(
            f"你把{where or '该参数'}传成了字符串，但它必须是 JSON 数组（如 "
            "[{...}, {...}]）。解析结果不是数组，请直接传数组。"
        )
    return parsed


def normalize_args_against_schema(args: Any, schema: dict[str, Any]) -> tuple[Any, int]:
    """按 args_model 的 JSON schema 递归整形 LLM 病态入参。

    返回 (整形后值, 整形次数)。

    1. array 位置收到单键 {"item": v}/{"items": v} → v（list）或 [v]（标量） 2. array 位置收到
    ""/None → []（模型表达空列表的病态） 3. object 位置收到单键 {"item": {...}} → 内层 dict

    其余输入原样返回，由 pydantic（extra="forbid"）严格拒绝——归一化只消灭 确定性序列化噪声，不掩盖模型的其他传参错误。
    """

    defs = schema.get("$defs", {})
    fixed = 0

    def _resolve(prop: dict[str, Any]) -> dict[str, Any]:
        ref = prop.get("$ref")
        if isinstance(ref, str):
            name = ref.rsplit("/", 1)[-1]
            node = defs.get(name)
            if isinstance(node, dict):
                return node
        return prop

    def _normalize(value: Any, prop: dict[str, Any]) -> Any:
        nonlocal fixed
        prop = _resolve(prop)

        # Optional 字段（anyOf 含 null 分支）：None 原样放行；否则取首个
        # 非 null 分支整形。args 模型不存在多非空分支 union，取首个即可。
        if "anyOf" in prop:
            branches = [b for b in prop["anyOf"] if isinstance(b, dict)]
            if value is None:
                return value
            for branch in branches:
                if branch.get("type") == "null":
                    continue
                return _normalize(value, branch)
            return value

        expected = prop.get("type")
        if expected == "array":
            if value == "" or value is None:
                fixed += 1
                return []
            if isinstance(value, str):
                # 解析失败原样返回交 pydantic。
                try:
                    parsed = json.loads(value)
                except json.JSONDecodeError:
                    return value
                if isinstance(parsed, list):
                    fixed += 1
                    value = parsed
                else:
                    return value
            if isinstance(value, dict):
                inner = _unwrap_single_key_dict(value)
                if inner is not None:
                    fixed += 1
                    unwrapped = inner if isinstance(inner, list) else [inner]
                else:
                    # 多键 dict 顶替数组（如 search_code include 收到文件名映射）
                    # 无安全归一化方式，交回 pydantic 拒绝并指导模型重试。
                    return value
            elif isinstance(value, list):
                unwrapped = value
            else:
                return value
            item_schema = prop.get("items")
            if isinstance(item_schema, dict):
                return [_normalize(el, item_schema) for el in unwrapped]
            return unwrapped

        if expected == "object":
            if isinstance(value, str):
                try:
                    parsed = json.loads(value)
                except json.JSONDecodeError:
                    return value
                if isinstance(parsed, dict):
                    fixed += 1
                    value = parsed
                else:
                    return value
            if isinstance(value, dict):
                inner = _unwrap_single_key_dict(value)
                if inner is not None and isinstance(inner, dict):
                    fixed += 1
                    value = inner
                properties = prop.get("properties")
                if not isinstance(properties, dict):
                    return value
                return {
                    key: (_normalize(val, properties[key]) if key in properties else val)
                    for key, val in value.items()
                }
            return value

        return value

    normalized = _normalize(args, schema)
    return normalized, fixed
