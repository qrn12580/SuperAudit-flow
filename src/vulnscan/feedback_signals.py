"""反馈信号契约映射器：poc 阶段产物 → feedback_signals。

poc 阶段结束时的**确定性后处理**（零 LLM），把深审裁决（record_audit_ verdict 四值 + 六维自检 + 证据链）与 PoC
执行结果（record_poc_result） 映射为标准化反馈信号——经验蒸馏（--distill）的唯一学习输入。

信号可携带 audit_rerouted 标记；记录无该字段，读取方按缺省 False 语义消费。

信号分类： - VERIFIED（subtype: full_exploit / sink_reached）→ 正向经验；- INTERCEPTED（subtype:
framework_safe / sanitized）→ 三重写入候选；- NOT_TRIGGERED → 误报主信号（P0 无 Hook
观测，payload_matrix=null， evidence_grade 如实标注；蒸馏据此限制提案强度——单 payload 未触发只许
降置信/转人工类提案，A2）；- PATH_BROKEN → 指向查询资产自身缺陷（source 误锚/污点模型过宽）， 不得并入
NOT_TRIGGERED（A1）；- ENV_FAIL → 只记录不学习（防污染）。

证据分级 evidence_grade（A1-R1a 诚实分层）： - ``poc_observed``：动态执行观测（最高，P0 内为 PoC 判定级）；-
``audit_inference``：深审 LLM 推断（含 sanitize 关键词归类）；- ``audit_only``：仅深审、无动态验证。

不可判定的任务进 ``skipped``（留痕不学习）：audit_missing / 未入选名额 / static_argument_only /
security_code_defect 等——映射器不猜测。
"""

from __future__ import annotations

from typing import Any

FEEDBACK_SIGNAL_SCHEMA = "feedback_signals/v2"

# 环境失败关键词表（版本化契约常量）：命中任一 → ENV_FAIL。ENV_FAIL 绝不进入学习信号。
_ENV_FAILURE_KEYWORDS: tuple[str, ...] = (
    "环境",
    "容器",
    "docker",
    "compose",
    "构建",
    "编译",
    "启动",
    "超时",
    "timeout",
    "连接",
    "connection",
    "network",
    "端口",
    "port",
    "依赖",
    "dependency",
    "unreachable",
    "refused",
)

# 净化/拦截关键词表（版本化契约常量，v1 收窄集）：深审 reasoning 命中
# 任一且 PoC 判 false_positive → INTERCEPTED/sanitized（audit_inference）。
# 表过宽会把普通误报误归类为拦截模式——扩张必须经归因质量抽检。
_SANITIZER_KEYWORDS: tuple[str, ...] = (
    "escape",
    "sanitize",
    "sanitize",
    "预编译",
    "参数化",
    "prepared",
    "placeholder",
    "占位",
    "转义",
    "白名单",
    "allowlist",
    "whitelist",
    "绑定",
    "bind",
    "ORM",
    "参数校验",
    "validation",
    "类型转换",
    "强转",
)


def _reasoning_mentions_sanitizer(reasoning: str) -> bool:
    text = str(reasoning).lower()
    return any(keyword.lower() in text for keyword in _SANITIZER_KEYWORDS)


def _failure_reason_is_env(failure_reason: str) -> bool:
    text = str(failure_reason).lower()
    return any(keyword.lower() in text for keyword in _ENV_FAILURE_KEYWORDS)


def _verdict_flags(verdict: dict[str, Any]) -> dict[str, bool]:
    """提取六维自检中影响信号分类的标志（其余维度进 verdict_summary 供归因）。"""

    return {
        "input_not_controllable": bool(verdict.get("input_not_controllable")),
        "implicit_protection_breaks_chain": bool(verdict.get("implicit_protection_breaks_chain")),
        "requires_non_default_config": bool(verdict.get("requires_non_default_config")),
        "violates_threat_model": bool(verdict.get("violates_threat_model")),
        "strong_precondition": bool(verdict.get("strong_precondition")),
        "exaggerated_impact": bool(verdict.get("exaggerated_impact")),
    }


def _chain_sink_anchor(verdict: dict[str, Any]) -> dict[str, Any] | None:
    """从证据链提取 sink 环锚点（file/line/evidence），供蒸馏锚点核验。"""

    chain = verdict.get("chain")
    if not isinstance(chain, list):
        return None
    for node in reversed(chain):
        if isinstance(node, dict) and node.get("kind") == "sink":
            return {
                "file": str(node.get("file", "")),
                "line": int(node.get("line", 0) or 0),
                "evidence": str(node.get("evidence", "")),
            }
    return None


def _signal(
    *,
    task: dict[str, Any],
    verdict: dict[str, Any] | None,
    signal_class: str,
    subtype: str | None,
    evidence_grade: str,
    poc_status: str | None = None,
    failure_reason: str | None = None,
    payload: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    """构造单条信号记录（锚点齐全，供 distill 锚点核验与资产提案溯源）。"""

    record: dict[str, Any] = {
        "task_id": str(task.get("id", "")),
        "source": str(task.get("source", "")),
        "type": str(task.get("type", "")),
        "file": str(task.get("file", "")),
        "line": int(task.get("line", 0) or 0),
        "class": signal_class,
        "subtype": subtype,
        "evidence_grade": evidence_grade,
        # P0 无 Hook 观测与多 payload 矩阵（P2 poc 插桩能力）——
        # 如实标注 null，蒸馏对 payload_matrix=null 的 NOT_TRIGGERED
        # 只许产出降置信/转人工类提案（A2）。
        "payload_matrix": None,
        "verdict_summary": None,
        "poc_status": poc_status,
        "failure_reason": failure_reason,
        "payload": payload,
        "sink_anchor": _chain_sink_anchor(verdict) if verdict else None,
    }
    if verdict is not None:
        record["verdict_summary"] = {
            "verdict": str(verdict.get("verdict", "")),
            "confidence": verdict.get("confidence"),
            "flags": _verdict_flags(verdict),
            "default_config_reachable": bool(verdict.get("default_config_reachable")),
        }
    if note:
        record["note"] = note
    return record


def build_feedback_signals(
    *,
    tasks: list[dict[str, Any]],
    audit_verdicts: dict[str, dict[str, Any]],
    results: list[dict[str, Any]],
    reroute_task_ids: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """把 poc 双子相位产物映射为 feedback_signals 结构（纯函数）。

    映射表（契约核心，单测全覆盖）见模块 docstring 与 tests/ stages/test_feedback_signals.py；不可判定任务进
    skipped 留痕。None = 无回流。
    """

    reroute_id_set = frozenset(reroute_task_ids or ())

    results_by_task: dict[str, dict[str, Any]] = {}
    for result in results:
        if isinstance(result, dict):
            key = str(result.get("source_finding_id", ""))
            if key:
                results_by_task[key] = result

    signals: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    stats: dict[str, int] = {
        "VERIFIED": 0,
        "INTERCEPTED": 0,
        "NOT_TRIGGERED": 0,
        "PATH_BROKEN": 0,
        "ENV_FAIL": 0,
        "skipped": 0,
    }

    def _skip(task: dict[str, Any], reason: str) -> None:
        skipped.append({"task_id": str(task.get("id", "")), "reason": reason})
        stats["skipped"] += 1

    for task in tasks:
        task_id = str(task.get("id", ""))
        verdict = audit_verdicts.get(task_id)
        if verdict is None:
            _skip(task, "audit_missing")
            continue
        result = results_by_task.get(task_id)

        if result is not None:
            status = str(result.get("status", ""))
            if status == "confirmed":
                signals.append(
                    _signal(
                        task=task,
                        verdict=verdict,
                        signal_class="VERIFIED",
                        subtype="full_exploit",
                        evidence_grade="poc_observed",
                        poc_status=status,
                        payload=(
                            str(result.get("payload"))
                            if result.get("payload") is not None
                            else None
                        ),
                    )
                )
                stats["VERIFIED"] += 1
                continue
            if status == "false_positive":
                flags = _verdict_flags(verdict)
                if flags["implicit_protection_breaks_chain"]:
                    signal_class, subtype, grade = (
                        "INTERCEPTED",
                        "framework_safe",
                        "poc_observed",
                    )
                elif _reasoning_mentions_sanitizer(str(verdict.get("reasoning", ""))):
                    signal_class, subtype, grade = (
                        "INTERCEPTED",
                        "sanitized",
                        "audit_inference",
                    )
                elif flags["input_not_controllable"]:
                    signal_class, subtype, grade = (
                        "PATH_BROKEN",
                        "source_not_controllable",
                        "audit_inference",
                    )
                else:
                    signal_class, subtype, grade = (
                        "NOT_TRIGGERED",
                        None,
                        "poc_observed",
                    )
                signals.append(
                    _signal(
                        task=task,
                        verdict=verdict,
                        signal_class=signal_class,
                        subtype=subtype,
                        evidence_grade=grade,
                        poc_status=status,
                        failure_reason=(
                            str(result.get("failure_reason"))
                            if result.get("failure_reason") is not None
                            else None
                        ),
                    )
                )
                stats[signal_class] += 1
                continue
            if status == "unverified":
                mode = result.get("verification_mode")
                if mode == "unit_test":
                    signals.append(
                        _signal(
                            task=task,
                            verdict=verdict,
                            signal_class="VERIFIED",
                            subtype="sink_reached",
                            evidence_grade="poc_observed",
                            poc_status=status,
                        )
                    )
                    stats["VERIFIED"] += 1
                else:
                    _skip(task, "static_argument_only")
                continue
            if status == "inconclusive":
                failure_reason = (
                    str(result.get("failure_reason"))
                    if result.get("failure_reason") is not None
                    else ""
                )
                if _failure_reason_is_env(failure_reason):
                    signals.append(
                        _signal(
                            task=task,
                            verdict=verdict,
                            signal_class="ENV_FAIL",
                            subtype=None,
                            evidence_grade="poc_observed",
                            poc_status=status,
                            failure_reason=failure_reason or None,
                            note="只记录不学习（防污染）",
                        )
                    )
                    stats["ENV_FAIL"] += 1
                else:
                    _skip(task, "inconclusive_undetermined")
                continue
            _skip(task, f"unknown_poc_status:{status}")
            continue

        # ── 无动态验证（未入选名额 / 未执行）──
        verdict_value = str(verdict.get("verdict", ""))
        flags = _verdict_flags(verdict)
        if verdict_value == "true_vulnerability":
            _skip(task, "not_selected_for_poc")
        elif verdict_value == "hallucination":
            signals.append(
                _signal(
                    task=task,
                    verdict=verdict,
                    signal_class="NOT_TRIGGERED",
                    subtype="audit_hallucination",
                    evidence_grade="audit_only",
                )
            )
            stats["NOT_TRIGGERED"] += 1
        elif verdict_value == "not_exploitable":
            if flags["input_not_controllable"]:
                signal_class, subtype = (
                    "PATH_BROKEN",
                    "source_not_controllable",
                )
            elif flags["implicit_protection_breaks_chain"]:
                signal_class, subtype = (
                    "INTERCEPTED",
                    "framework_safe",
                )
            else:
                signal_class, subtype = ("NOT_TRIGGERED", "not_exploitable")
            signals.append(
                _signal(
                    task=task,
                    verdict=verdict,
                    signal_class=signal_class,
                    subtype=subtype,
                    evidence_grade="audit_only",
                )
            )
            stats[signal_class] += 1
        elif verdict_value == "security_code_defect":
            _skip(task, "security_code_defect_not_vuln")
        else:
            _skip(task, f"unknown_verdict:{verdict_value}")

    for signal in signals:
        if str(signal.get("task_id", "")) in reroute_id_set:
            signal["audit_rerouted"] = True

    return {
        "schema": FEEDBACK_SIGNAL_SCHEMA,
        "signals": signals,
        "skipped": skipped,
        "stats": stats,
    }
