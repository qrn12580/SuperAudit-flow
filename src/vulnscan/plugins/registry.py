"""源码内置 Plugin ID 的集中注册入口（精简五阶段版）。

只注册 prepare + autofind + build + poc + report 需要的插件：
- 工具插件：codebase_memory_indexer（prepare 索引）
- agent_tool：文件/检索/命令/codebase-memory/技能/笔记/记录/证据/报告工具

static_discovery / verification / proliferation / Joern 相关插件已移除。
"""

from __future__ import annotations

from vulnscan.plugins.runtime import PluginDefinition, PluginRegistry
from vulnscan.plugins.agent_tools.calc_cvss import (
    CalcCvssArgs,
    CalcCvssConfig,
    run_calc_cvss,
)
from vulnscan.plugins.agent_tools.gen_evidence import (
    GenEvidenceArgs,
    GenEvidenceConfig,
    run_gen_evidence,
)
from vulnscan.plugins.agent_tools.read_file import (
    ReadFileArgs,
    ReadFileConfig,
    run_read_file,
)
from vulnscan.plugins.agent_tools.search_code import (
    SearchCodeArgs,
    SearchCodeConfig,
    run_search_code,
)
from vulnscan.plugins.agent_tools.run_shell import (
    RunShellArgs,
    RunShellConfig,
    run_run_shell,
)
from vulnscan.plugins.agent_tools.codebase_memory import (
    CodebaseMemoryArgs,
    CodebaseMemoryConfig,
    run_codebase_memory,
)
from vulnscan.plugins.agent_tools.skill_loader import (
    SkillLoaderArgs,
    SkillLoaderConfig,
    run_skill_loader,
)
from vulnscan.plugins.agent_tools.record_finding import (
    RecordFindingArgs,
    RecordFindingConfig,
    run_record_finding,
)
from vulnscan.plugins.agent_tools.write_file import (
    WriteFileArgs,
    WriteFileConfig,
    run_write_file,
)
from vulnscan.plugins.agent_tools.record_build_result import (
    RecordBuildResultArgs,
    RecordBuildResultConfig,
    run_record_build_result,
)
from vulnscan.plugins.agent_tools.record_poc_result import (
    RecordPocResultArgs,
    RecordPocResultConfig,
    run_record_poc_result,
)
from vulnscan.plugins.agent_tools.record_report_result import (
    RecordReportResultArgs,
    RecordReportResultConfig,
    run_record_report_result,
)
from vulnscan.plugins.agent_tools.record_review_verdict import (
    RecordReviewVerdictArgs,
    RecordReviewVerdictConfig,
    run_record_review_verdict,
)
from vulnscan.plugins.agent_tools.record_audit_verdict import (
    RecordAuditVerdictArgs,
    RecordAuditVerdictConfig,
    run_record_audit_verdict,
)
from vulnscan.plugins.agent_tools.batch_shell import (
    BatchShellArgs,
    BatchShellConfig,
    run_batch_shell,
)
from vulnscan.plugins.agent_tools.notebook import (
    NotebookArgs,
    NotebookConfig,
    run_notebook,
)
from vulnscan.plugins.agent_tools.fetch_advisories import (
    FetchAdvisoriesArgs,
    FetchAdvisoriesConfig,
    run_fetch_advisories,
)
from vulnscan.plugins.agent_tools.trace_path import (
    TracePathArgs,
    TracePathConfig,
    run_trace_path,
)
from vulnscan.plugins.codebase_memory_indexer import (
    CodebaseMemoryIndexerConfig,
    run_codebase_memory_indexer,
)


def build_plugin_registry() -> PluginRegistry:
    """构造精简五阶段的内置插件目录。"""

    registry = PluginRegistry()
    registry.register(
        PluginDefinition(
            id="read_file",
            kind="agent_tool",
            config_model=ReadFileConfig,
            handler=run_read_file,
            args_model=ReadFileArgs,
            tool_description=(
                "读取工作副本内指定文件的内容片段。入参 path 为相对工作副本的路径，"
                "可选 start_line/end_line 限定行号区间。路径不可逃出工作副本。"
                "防循环按精确行号区间计数：同区间重读会被硬拦，读同文件其他区间"
                "不受限（跨区间累计另有硬顶）——先用 search_code 定位行号再定范围精读。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="search_code",
            kind="agent_tool",
            config_model=SearchCodeConfig,
            handler=run_search_code,
            args_model=SearchCodeArgs,
            tool_description=(
                "结构化内容搜索：用正则或字面量在代码库中定位匹配行，返回 "
                "[{file, line, content}] 结构化命中列表（非 grep 原始文本）。"
                "入参 pattern 为搜索模式；mode=regex 用扩展正则(如 'exec\\\\(|eval\\\\(')，"
                "mode=fixed 搜字面量子串；path 限定子目录或文件；include 为文件名 glob"
                "过滤如 ['*.java', '*.kt']；case_insensitive 大小写不敏感；"
                "max_results 限制返回条数(默认50，超限设 truncated=true)。"
                "**与 read_file 配合：先 search_code 定位 file:line，再 read_file 用 "
                "start_line/end_line 精读上下文。比 run_shell+grep 更省 token（结构化输出，"
                "无需 LLM 自行解析 file:line）。**"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="run_shell",
            kind="agent_tool",
            config_model=RunShellConfig,
            handler=run_run_shell,
            args_model=RunShellArgs,
            tool_description=(
                "在工作副本目录执行白名单内的 shell 命令(ls/find/git/file/wc 等目录与"
                "杂项操作)。入参 command 必须在白名单内，args 为参数列表。"
                "**不要用它做代码搜索或追调用链**——定位代码/字面量用 search_code，"
                "调用链/上下游/数据流用 codebase_memory(trace_path)；"
                "grep/rg 仅保留给 search_code 无法表达的罕见组合场景。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="codebase_memory",
            kind="agent_tool",
            config_model=CodebaseMemoryConfig,
            handler=run_codebase_memory,
            args_model=CodebaseMemoryArgs,
            tool_description=(
                "查询 codebase-memory-mcp 知识图谱,获取调用链、函数签名、架构概览、"
                "代码片段、死代码、可达性等结构化信息。入参 tool 为查询类型"
                "(search_graph/trace_path/get_architecture/get_code_snippet/query_graph/"
                "get_graph_schema/search_code/list_projects/index_status),params 为该"
                "查询的参数对象。**追调用链/数据流/谁调用了谁 首选 trace_path**——"
                "一次查询返回整条链路(含调用方/被调方/参数传递),"
                "比多轮 grep+read_file 拼 chain 省 5~10 倍 token 且不漏间接调用。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="skill_loader",
            kind="agent_tool",
            config_model=SkillLoaderConfig,
            handler=run_skill_loader,
            args_model=SkillLoaderArgs,
            tool_description=(
                "按需加载安全审计方法论 skill 文本作为领域知识。入参 skill_name 为"
                "方法论名称(如 data_flow/taint_analysis/anti_hallucination)。"
                "在需要某类漏洞的挖掘方法论时调用。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="record_finding",
            kind="agent_tool",
            config_model=RecordFindingConfig,
            handler=run_record_finding,
            args_model=RecordFindingArgs,
            tool_description=(
                "提交一个已确认的漏洞发现(Autonomous Finding)。这是 claim 漏洞的唯一"
                "入口。必须提供完整证据链:reachability_reasoning(漏洞推理——可以是"
                "source→sink 可达性,也可以是'端点缺少认证/授权检查'的缺失型推理)、"
                "code_snippets(至少一个代码片段,role 自由填写:数据流漏洞用"
                "source/transfer/sink,访问控制用 endpoint/expected_guard/comparison)、"
                "trace(探索步骤序列)。证据不完整将被拒绝。"
            ),
            claim_example=(
                'record_finding(id="af-001", type="SQL_INJECTION", file="src/a.py", '
                'line=42, severity="high", reachability_reasoning="...", '
                'code_snippets=[{"role":"source","file":"src/a.py","line":10,'
                '"text":"..."}], trace=[{"step":1,"tool":"read_file","summary":"..."}], '
                "confidence=0.8, violates_threat_model=false, "
                "requires_non_default_config=false, input_not_controllable=false, "
                "implicit_protection=false, exaggerated_impact=false, "
                "strong_precondition=false"
                "——注意 code_snippets/trace 必须直接传 JSON 数组，不能传字符串；"
                "六维自检布尔为可选参考信号，建议填写"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="write_file",
            kind="agent_tool",
            config_model=WriteFileConfig,
            handler=run_write_file,
            args_model=WriteFileArgs,
            tool_description=(
                "向工作副本内允许的目录写入文件(默认禁用)。仅当配置的 "
                "allowed_write_dirs 非空且目标在其内时可用,用于生成临时分析产物。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="record_build_result",
            kind="agent_tool",
            config_model=RecordBuildResultConfig,
            handler=run_record_build_result,
            args_model=RecordBuildResultArgs,
            tool_description=(
                "提交 build 阶段的环境就绪状态(build_result)。这是 build agent claim"
                "的唯一入口。status=ready 时必须提供 access_info(端口/URL/凭据)与"
                "evidence(启动日志/健康检查/容器状态/运行用户),且 verification_levels_passed"
                "含 L1;status=failed 时必须提供 failed_reason。"
            ),
            claim_example=(
                'record_build_result(status="ready", '
                'docker_compose_path="tasks/build/docker-compose.yml", '
                'project_type="library", verification_levels_passed=["L1","L2"], '
                'access_info={"ports": [], "base_url": "", "credentials": [], '
                '"notes": "长驻验证容器"}, '
                'evidence={"startup_logs": "...", "health_check": "...", '
                '"container_status": "...", "run_user": "1000:1000", '
                '"screenshots": []})'
                "——注意 access_info/evidence 必须直接传 JSON 对象，不能传字符串"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="record_poc_result",
            kind="agent_tool",
            config_model=RecordPocResultConfig,
            handler=run_record_poc_result,
            args_model=RecordPocResultArgs,
            tool_description=(
                "提交单个漏洞的 PoC 验证裁决(poc_result)。这是 poc agent claim 的唯一"
                "入口。status=confirmed 时必须提供 evidence(触发输出/成功标记/环境状态"
                "变化/截图)与 environment(实测软件版本/依赖链/配置要求/复现步骤);"
                "status=false_positive、inconclusive 或 unverified 时必须提供 "
                "failure_reason(unverified 为 build 失败时的降级产物)。"
            ),
            claim_example=(
                'record_poc_result(source_finding_id="af-001", '
                'status="confirmed", exploit_script_path="tasks/poc/af-001/exploit.py", '
                "payload=\"x' OR '1'='1\", "
                'evidence={"trigger_output": "...", "success_markers": ["响应含..."], '
                '"environment_state": "...", "screenshots": []}, '
                'environment={"software_versions": [{"component": "app", '
                '"version": "1.0"}], "dependency_chain": [], '
                '"configuration_requirements": "...", '
                '"reproduction_steps": ["docker compose up -d", "curl ..."]}, '
                'reasoning="source→sink 无净化")'
                "——注意 evidence/environment 必须直接传 JSON 对象，不能传字符串"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="record_report_result",
            kind="agent_tool",
            config_model=RecordReportResultConfig,
            handler=run_record_report_result,
            args_model=RecordReportResultArgs,
            tool_description=(
                "提交领域报告 manifest(report manifest)。这是 report agent claim 的唯一"
                "入口,必须在 report/SCAN_REPORT.md 与全部漏洞目录(含 SECURITY-*.md)"
                "写完之后调用。入参 scan_report_path 固定为 report/SCAN_REPORT.md;"
                "findings 为 CVE 级条目(slug 格式 {三位序号}-{类型}-{文件标识},目录、"
                "CVSS 向量与得分来自 calc_cvss 实际输出);info_items 为 info 级提示;"
                "stats 为分级统计(cve_count 必须等于 findings 数)。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="record_review_verdict",
            kind="agent_tool",
            config_model=RecordReviewVerdictConfig,
            handler=run_record_review_verdict,
            args_model=RecordReviewVerdictArgs,
            tool_description=(
                "提交对一个候选漏洞的审查裁决(Review Verdict)。审查员"
                " sub agent 的唯一 claim 入口。verdict 三选一:accepted(受理进正文)/"
                "rejected(驳回——误报/by design/已弃用)/downgraded(真实安全相关缺陷"
                "但非可利用漏洞)。必须先读源码核实再裁决;reasoning 引用 file:line"
                " 证据。唯一硬口径:未读码证真(code_verified=false)不得受理;其余"
                "维度是参考信号,综合论证后裁决。"
            ),
            claim_example=(
                'record_review_verdict(finding_id="af-001", verdict="accepted", '
                'reasoning="JdbcTemplate 直接拼接用户输入...", code_verified=true, '
                "triggerable=true, attack_chain_complete=true, "
                "default_config_valid=true, design_intent=false, "
                'precondition_strength="none", trust_boundary_impact=true)'
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="record_audit_verdict",
            kind="agent_tool",
            config_model=RecordAuditVerdictConfig,
            handler=run_record_audit_verdict,
            args_model=RecordAuditVerdictArgs,
            tool_description=(
                "提交 poc 前静态深审裁决(Audit Verdict)。深审 sub agent 的"
                "唯一 claim 入口。verdict 四选一:true_vulnerability(综合六维参考信号与"
                "攻击链证据后裁定为真实漏洞——某维命中不自动否决,需在 reasoning 论证)"
                "/security_code_defect(真实安全代码缺陷但不足以判定可利用漏洞,需可指认"
                "依据)/not_exploitable(不可利用,需可指认依据——六维任一命中或链断裂)"
                "/hallucination(代码或路径不存在、证据编造)。chain 必须逐环贴 file:line"
                "证据(source 开头、sink 结尾);拒收无据或 true 链格式不良将被拒绝。"
            ),
            claim_example=(
                'record_audit_verdict(finding_id="PIG-CODEGEN-002", '
                'verdict="true_vulnerability", confidence=0.85, '
                'reasoning="模板路径拼接未归一化,默认启用代码生成模块...", '
                "violates_threat_model=false, requires_non_default_config=false, "
                "input_not_controllable=false, "
                "implicit_protection_breaks_chain=false, exaggerated_impact=false, "
                "strong_precondition=false, default_config_reachable=true, "
                'chain=[{"kind":"source","file":"Controller.java","line":88,'
                '"evidence":"@GetMapping genTable(String tableName)",'
                '"reachable":true},{"kind":"sink","file":"GeneratorService.java",'
                '"line":200,"evidence":"new File(dir + tableName)",'
                '"reachable":true}])'
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="batch_shell",
            kind="agent_tool",
            config_model=BatchShellConfig,
            handler=run_batch_shell,
            args_model=BatchShellArgs,
            tool_description=(
                "一次批量执行多个白名单命令(最多10条),聚合输出。对应 ctx_batch_execute。"
                "用于高效批量探索:一条 tool_call 同时跑多个 rg 搜不同漏洞类型的 sink,"
                "或同时 ls 多个目录。每条命令复用 run_shell 的白名单。入参 commands 为"
                "[{command, args}] 列表。比逐个 run_shell 省 ReAct 轮次。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="notebook",
            kind="agent_tool",
            config_model=NotebookConfig,
            handler=run_notebook,
            args_model=NotebookArgs,
            tool_description=(
                "agent 工作记忆,记录/搜索已探索区域、已确认或排除的假设、关键 file:line、"
                "漏洞证据链。对应 ctx_index/ctx_search。解决 message window 摘要丢失细节"
                "和避免重复读同一文件。action=add 时提供 key+content+tags(可选)记录一条"
                "笔记;action=search 时 key 为搜索词(搜 key/content/tags);"
                "action=list 列出全部;action=clear 清空。强烈建议:每确认一个 sink 的"
                "可达性(无论是否 claim)都用 notebook 记下,避免重复探索。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="fetch_advisories",
            kind="agent_tool",
            config_model=FetchAdvisoriesConfig,
            handler=run_fetch_advisories,
            args_model=FetchAdvisoriesArgs,
            tool_description=(
                "查 GitHub Security Advisories(GHSA),获取指定包/生态系统的已知漏洞公告"
                "列表。对应 ctx_fetch_and_index。用于对照确认发现是否对应已知 CVE/GHSA,"
                "或发现未公开的原创漏洞。入参 package 为包名(如 mongoose/request),"
                "ecosystem 为 npm/pip/maven/composer/go。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="trace_path",
            kind="agent_tool",
            config_model=TracePathConfig,
            handler=run_trace_path,
            args_model=TracePathArgs,
            tool_description=(
                "追踪指定函数的 source→sink 调用链+参数流+风险分级。一次查询等价于读十几个"
                "文件,直接告诉你用户输入(source)能否到达危险函数(sink)、中间经过哪些函数、"
                "参数如何流动。入参 function_name 为要追踪的函数名(从 rg/grep 命中的 file:line"
                "附近读出);mode=data_flow 追参数流(推荐),mode=calls 仅调用关系;direction=both"
                "查 caller+callee;risk_labels=true 给每跳标 CRITICAL/HIGH/MEDIUM。"
                "**这是追 source→sink 可达性的最高效工具,比逐文件 read_file 快 10 倍。**"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="calc_cvss",
            kind="agent_tool",
            config_model=CalcCvssConfig,
            handler=run_calc_cvss,
            args_model=CalcCvssArgs,
            tool_description=(
                "计算 CVSS 3.1 向量的基础得分与严重等级（确定性计算，非估算）。"
                "入参 vector 为完整向量字符串，如 "
                "'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'。"
                "在报告的影响章节引用其输出。向量非法时调用失败。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="gen_evidence",
            kind="agent_tool",
            config_model=GenEvidenceConfig,
            handler=run_gen_evidence,
            args_model=GenEvidenceArgs,
            tool_description=(
                "把验证命令及其真实输出渲染为终端风格 PNG 截图（证据固化）。"
                "入参 title 为页面标题；output_path 为输出 PNG 相对工作副本路径；"
                "commands 为有序命令列表 [{command, cwd?}]，cwd 相对工作副本。"
                "命令会真实执行并捕获 stdout+stderr，非零退出码附加标注。"
                "用于固化容器就绪、健康检查、payload 触发、副作用确认等关键证据。"
            ),
        )
    )
    registry.register(
        PluginDefinition(
            id="codebase_memory_indexer",
            kind="tool",
            config_model=CodebaseMemoryIndexerConfig,
            handler=run_codebase_memory_indexer,
        )
    )
    return registry


__all__ = ["PluginDefinition", "PluginRegistry", "build_plugin_registry"]
