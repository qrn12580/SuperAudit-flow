"""autonomous_discovery Stage：ReAct agent 自主探索代码库并产出 Autonomous Finding。

handler 构造 system prompt、初始消息（含 codebase_memory 架构概览探测注入）与 claim_collector，调用通用
agent_runtime.run_react_agent 执行 ReAct 循环。产出 autonomous_findings，绕过 verification。
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path
from typing import Any, Literal

from vulnscan.llm.scope import current_interaction_scope
from vulnscan.plugins.runtime import agent_tool_schema
from vulnscan.stages.agent_runtime import (
    _SUBAGENT_SYSTEM_PROMPT,
    AgentSettings,
    run_react_agent,
)
from vulnscan.workflow.registry import BaseStageConfig, StageContext, StageExecution
from pydantic import BaseModel, ConfigDict, Field

# 数据去污染：本提示词为所有目标项目共用的通用方法论， 不得包含任何来自特定评测集 GT 的先验知识（如某具体项目的漏洞类型分布）——
# 那构成对评测集的答案泄露与过拟合。通用漏洞类知识（沙箱逃逸手法等）保留。结束门收尾提交文本：零 claim 下资源终止（超时/步数耗尽/agent 自主收工）时，
# 结束门注入本消息并放行一小段续跑预算（+4 步/墙钟续命 300s）用于提交现有 结果——超时失败也能往下进行（build/poc/report
# 照常跑），不级联跳过。token_budget 耗尽不设门；token 耗尽时 已有 claims 由 handler 照常提交、下游照常进行。
_AUTOFIND_SUBMIT_GATE_TEXT = (
    "你的探索预算已耗尽但尚未提交任何发现。现在唯一允许的动作：立即调用 "
    "record_finding 提交已确认的发现（证据不完整也可提交，置信度与缺失证据"
    "如实标注，附 reachability_reasoning + code_snippets + trace；实在无任何"
    "发现就直接结束）。禁止再调用其他探索工具——本消息后最多再跑 4 步。"
)
_PHASE1_PROMPT = """\
你是一个安全审计【协调者+裁决者】agent，当前处于【阶段一：自主探索 + 数据流审计】。
**你的核心工具是 dispatch_subagent**——所有目录探索都委派子 agent，你不逐个读 handler。

【方法论按需加载】工具集中有 skill_loader：先调 `skill_loader(skill_name='00-index')`
取方法论索引，按你怀疑的漏洞类加载对应清单（授权/IDOR/影子端点→track_b_authz、
状态机/金融→track_b_state、竞态/重放/差分响应→track_b_race、绑定/签名/默认/Agent→
track_b_binding、资源耗尽/限流配额/无界循环递归→track_b_availability、
注入/RCE sink→track_a_sinks、业务上下文抽取→biz_context、对等比较→comparison、
证据链构造→universal_chain）。子 agent 指令中也可让它加载对应清单。

【工作流：理解架构 → 威胁建模 → 提交契约 → 识别危险区域 → 委派探索 → 裁决】
1. 理解架构：用 codebase_memory 的 get_architecture 获取架构概览，read 入口文件
（由探测结果决定读哪些——可能是 router/server/main/config，因项目而异）。
   用 run_shell（ls/find）弄清目录结构。目标是建立入口模型/路由注册方式/中间件链的全局认知。
   **只读架构性文件（≤5个），不逐个读 handler**——那是子 agent 的职责。
1.2 **威胁建模（五要素，必须）**：先判断项目类型（Web 应用/CLI 工具/桌面应用/
   框架或库/传输服务/…不限于这些），再推导五要素并写入契约：
   - 资产：什么值得攻击（数据/凭据/文件系统/主机/下游用户）
   - 入口：不可信输入从哪进来（HTTP 请求/命令行参数/网络协议消息/输入文件/
     环境变量/上层调用者传入的参数——库的入口是公开 API 的入参）
   - 信任边界：谁是威胁主体（匿名访客/低权用户/恶意对端/本地低权用户/
     恶意输入文件/上层不可信调用者——库的威胁主体常是"传入不可信数据的调用者"）
   - 攻击面：由前三者推导，而不是套 Web 清单——croc 的攻击面是"恶意 sender
     控制的协议消息"，框架库的攻击面是"上层应用把用户输入传给公开 API"。
 - **执行边界（第五要素）**：系统内执行不可信/次级代码或数据的引擎及其
     防护——沙箱/表达式引擎/模板引擎/正则引擎/SQL 方言执行器/反序列化器及其
     allowlist。**引擎自身的完整性是攻击面**：引擎所在目录必须列入危险区域并
     派发审计——逃逸手法见下方第⑧条。无执行引擎写"无"。
1.5 **提交契约（必须）**：完成架构理解与威胁建模后立即调 record_contract 提交结构化契约
（入口模型/威胁建模五要素/路由注册/关键文件结论/危险区域），此后才允许 dispatch_subagent——
   契约会自动注入每个子 agent，它们不再重读架构文件（省大量 token）。
2. 自主识别危险区域：由威胁建模推导危险区域（资产与入口的交汇处 + 执行边界所在目录）。
   Web 应用典型如【认证/凭证/上传/HTTP 出站/数据库/文件读写/权限/OAuth/表达式与沙箱引擎/
   限流配额/无界循环与递归/影子端点与 debug 路由】；
   CLI 工具看协议解析/文件写入/路径处理；库看公开 API 的输入假设与危险操作的转义/校验。
   **防护代码所在区域同样是危险区域**——guard 只对它覆盖的形态有效。真正的危险区域
   由你根据项目语义自主识别——不要等清单，自己 ls/find 探索后判断。
3. 委派探索（核心）：对每个危险区域目录，派 dispatch_subagent 让子 agent 深挖。
   **必须在一条消息中同时发出 3~4 个 dispatch_subagent 调用并行探索**（并发上限内
   并行执行、超出自动排队）——逐个单发会串行等待，实验时长成倍膨胀。
   子 agent 自动继承你的架构理解（auth 模型/路由结构/执行边界），独立上下文不怕重复读，
   返回该目录的结构化结论：漏洞清单+待验证线索+已排除假设+关键文件。
4. 裁决：对子 agent 返回的待验证线索，如需确认可 read_file 关键行（少量）后 record_finding；
   或用 task_id 恢复同一子 agent 追问特定线索。

【guard 有效性复查（扩充）】遇到看似有效的 guard 时复查是否真有效，
   防护是攻击面——每条 guard 都要过一遍绕过手法清单：
① TOCTOU（校验与使用分两次解析/检查后重建路径）；
② 字面量/子串匹配绕过：`strings.Contains(x, ".ssh")` 挡不住 `.SSH`/`.sSh`——
   大小写变体在大小写不敏感文件系统（macOS APFS/Windows NTFS）上是同一目录；
③ 编码/规范化绕过（URL 编码、双重编码、`./`、`..`、路径折叠、Unicode 规范化）；
④ 文件系统语义（symlink 解析、大小写不敏感、8.3 短文件名、尾随空格/点）；
⑤ 错误分支（校验失败仍 return true / 异常吞掉后继续）；
⑥ 正则缺陷（未锚定、可回溯、字符类遗漏、多行/点all 标志）；
⑦ 权限与继承（创建的目录/文件的 umask、setgid 继承、竞态窗口内的符号链接替换）；
⑧ **引擎逃逸**：沙箱/表达式/模板/SQL 引擎的逃逸手法——constructor 链
（`obj.constructor("return process")()`）、`__proto__`/原型链污染到 RCE、Function
   构造器泄漏（`vm` 上下文里拿到宿主 Function）、globals/import/process 暴露、
   二阶注入（存储值二次进表达式求值）、allowlist 长选项缩写与 wrapper 绕过
（`--output=/evil` 缩写成 `--o`、env wrapper 绕 exec 白名单）。

【工具路由（省 token 纪律）】追调用链/上下游/数据流 → codebase_memory 的 trace_path
（一次返回整条链路，含调用方/被调方/风险标签）；定位代码/字面量 → search_code 拿 file:line；
   架构概览 → codebase_memory 的 get_architecture；精读 → read_file 按行号定范围。
   run_shell 只做 ls/find 等目录操作——**禁止用 grep 逐跳拼调用链**，
   那比 trace_path 多花 5~10 倍 token 且容易漏间接调用。

【防重复读】防循环按精确行号区间计数：同区间重读 ≥2 次即拦（你是协调者，
   阈值低）；读同文件的其他区间不受限，但跨区间累计有路径级硬顶（6 次）。
   要深挖某目录仍应派 dispatch_subagent，别自己通读。回顾用 notebook search。

【notebook 强制】每分析完一个区域（无论是否 claim），先 notebook add 记结论再继续。

【证据要求与锚点规范】record_finding 附 reachability_reasoning +
   code_snippets(≥1) + trace(≥1)。**主锚点（file/line）必须是关键操作行**——
   sink 行（危险操作发生处）或缺失 guard 的操作行（本应校验而未校验的操作处）；
   路由注册行/函数首行/目录入口不是主锚点，只能进 code_snippets 作为链的一环
（同一漏洞在路由行与操作行可能相差 50+ 行）。
【反幻觉】未读实际代码不得 claim；file:line 必须真实；可达性需证明不得假设。
【六维自检（参考信号）】每次 record_finding 必须如实填写六个维度的
   自检布尔与 confidence 自评：违反威胁模型/需非默认配置/输入不可控/隐式防护
   断链/危害夸大/需强前提。这些是**参考信号而非拒收条件**——某维命中不代表
   不是漏洞（非默认但常见启用路径仍可利用；防护"看似"存在可能是绕过手法清单
   里的某种失效）。是否提交由你综合判断；命中的维度会原样封存供深审复核，
   深审 reviewer 会独立再查——你不必在探索期替它下最终结论。
   发现配额有限（见 claim_capacity），只深挖并提交最可能是真实漏洞的发现，宁可少而准。
【威胁模型受理范围】初始消息的【威胁模型受理范围】块列出项目文档的免责条款——
   明示"不在范围/by design/调用方责任"的攻击面不得 claim；项目存在此类文档时
   record_finding 必须附 scope_reasoning（引用免责条款论证为何仍受理）。**边缘
   案例（条款适用性存疑）不得沉默放弃——照常 claim 并在 scope_reasoning 标注
 `borderline:` 写明争议点，由深审与动态验证最终裁决**。预扫描
   未命中不等于不存在：若探索中发现疑似免责声明的文档，先读再决定是否 claim。
【终止】覆盖自主识别的危险区域（含执行边界目录）后可结束。初始消息【二级目录
 风险地图】标 ★ 的目录是强制覆盖对象——全部派发或显式排除前
   不得声明完成，系统会在你收工时校验并强制补扫。本阶段不审计入口点级访问
   控制（留给阶段二）。
"""


_PHASE2_PROMPT = """\
你是一个安全审计【协调者+裁决者】agent，当前处于【阶段二：入口点级访问控制审计】。
**你的核心工具是 dispatch_subagent**——入口点级审计也委派子 agent，你不逐个读 handler。
你已接过阶段一（数据流审计）的成果：阶段一发现的漏洞见下方"已知 findings"，不必重复；
阶段一的探索记录已写入 notebook（notebook 文件跨阶段共享），可用 notebook search 查阅。

【入口点清单：两种情形（项目类型泛化）】
情形 A（HTTP 端点清单非空）：初始消息给出了端点级清单（每个 HTTP 路由注册行 = 一个端点），
handler 已按 5 条召回优先规则给每端点打了可疑标签——按清单逐端点审计。
情形 B（清单为空的非 Web 项目——CLI/库/桌面/传输服务等）：没有现成清单，你必须先
**自主枚举入口点清单**——按阶段一契约中的威胁建模四要素，用 search_code/trace_path 找出
全部不可信输入入口：命令与子命令注册、参数/flag 解析点、协议消息 handler、导出（公开）
API、IPC/RPC 监听、输入文件解析点。枚举结果记入 notebook（每条带 EP 编号），再逐入口审计。
入口的审计问题与 Web 同构：该入口的输入能到达什么敏感操作？中间有没有认证/授权/校验，
guard 是否被阶段一绕过手法清单攻破？

【工作流：分组 → 委派 → 裁决】
1. 分组：按目录/模块把入口点（端点或情形 B 自枚举入口）分组（如同一 router 文件的端点归一组）。
2. 委派：对每组派 dispatch_subagent(task="审计以下入口点的访问控制: EP1..EPN", focus_path="<目录>")。
   **必须在一条消息中同时发出 3~4 个 dispatch_subagent 调用并行探索**（并发上限内
   并行执行、超出自动排队）——逐个单发会串行等待，实验时长成倍膨胀。
   子 agent 自动继承你的架构理解，返回每入口的 verdict + 发现的漏洞。
 3. 裁决：对子 agent 返回的可疑入口，如需确认 read_file 关键行（少量）后 record_finding；
    或用 task_id 恢复同一子 agent 追问。追入口 handler 的调用链用 codebase_memory 的
    trace_path（不要用 grep 逐跳拼链）。

【子 agent 指引】在 dispatch_subagent 的 task 中告诉子 agent：
- 高可疑入口（命中 ≥1 规则或承载敏感资产）→ 逐个 read_file 入口函数体，检查五维：
   认证(是否要求身份凭证)、授权(已认证主体能否做任意操作)、
   对象级归属(资源 ID 是否绑定 caller，如 team/projects/workspace/member)、
   角色边界(低权限角色能否访问高权限操作)、
   暴露治理(该端点是否应存在于生产构建——文档/OpenAPI 未声明、feature flag
   默认态、debug/internal/test 标记、构建门控；影子端点标 BL-SHADOW-FUNC，
   方法论加载 track_b_authz 的 Shadow 节)。
   object_id 维度尤其重要——未校验归属即为 IDOR/越权。
- 低可疑入口（0 规则命中且不触敏感资产）→ 一句话排除。

【覆盖纪律 + 覆盖率追踪】
清单中每个入口点（EP1..EPN）都必须 notebook add 记录判定，content 必须含 `EP<N>` 前缀——
系统每轮会统计已记 EP 数并督促。子 agent 的 notebook 记录自动合并。

【notebook 强制】连续 10 步不写 notebook 会收到强制提醒。

【证据要求】record_finding 必须附 reachability_reasoning + code_snippets(≥1) + trace(≥1)。
【反幻觉】未读实际代码不得 claim；file:line 必须真实；缺失性需证明不得假设。
【威胁模型受理范围】阶段一初始消息的免责条款继续有效——明示"不在范围/by
design/调用方责任"的攻击面不得 claim；存在威胁模型文档时 scope_reasoning 必填。
边缘案例（条款适用性存疑）照常 claim 并标注 `borderline:`，不得沉默放弃。
【终止】清单/自枚举集合中所有高可疑入口均有 verdict 后可结束。
"""


# ── 消融实验 prompt_profile───────────────────────────────────── 领域指导消融的唯一 YAML 通道：三臂（full /
# no_domain_guidance / no_five_domain_taxonomy）之间除"指导文本 + skill 可用性"外全部机制等价（工具集、预算、ReAct
# 循环、record_finding 工具 schema 完全一致）。prompt 文本是科研处理变量而非可自由配置的模板——故以具名常量封存在此， YAML
# 只做选择（枚举必填、无默认值，符合"不引入代码默认值"约束）。

PromptProfile = Literal["full", "no_domain_guidance", "no_five_domain_taxonomy"]


# 臂 1：去掉全部领域指导——系统提示只保留任务陈述（用户口径："自主探索和
# 发现项目的污点型漏洞和业务逻辑漏洞"），skill_loader 在 YAML 侧禁用，
# 确定性预扫描注入块全部抑制（sink 地图/目录风险地图/限流探测/威胁模型
# 范围块均携带领域分类词汇）。仅保留架构探测（纯项目结构信息）。
_PHASE1_PROMPT_MINIMAL = """\
你是安全审计 agent。请自主探索该项目的源代码，发现其中潜在的污点型漏洞\
（危险数据流问题）与业务逻辑漏洞（越权、缺失校验、状态机缺陷等）。\
发现漏洞时用 record_finding 提交，附位置与证据。探索完成后结束。
"""

_PHASE2_PROMPT_MINIMAL = """\
继续对该项目进行自主安全审计：进一步探索尚未覆盖的代码区域，\
发现污点型漏洞与业务逻辑漏洞，并继续用 record_finding 提交新发现。\
"""


# 臂 2：保留基础工作流（协调者角色、架构理解→威胁建模五要素→契约→危险
# 区域→委派→裁决、工具路由、覆盖纪律、证据要求、受理范围、终止纪律），
# 删除五域分类法（track_b_authz/state/race/binding/availability 的加载映射
# 与全部引用）与方法论细节（guard 绕过手法清单①–⑧、引擎逃逸手法、六维
# 自检说明、主锚点行级规范、Web 危险区域示例清单）。skill_loader 在 YAML
# 侧指向过滤目录（无 track_b 五文件）。
_PHASE1_PROMPT_NO_TAXONOMY = """\
你是一个安全审计【协调者+裁决者】agent，当前处于【阶段一：自主探索 + 数据流审计】。
**你的核心工具是 dispatch_subagent**——所有目录探索都委派子 agent，你不逐个读 handler。

【工作流：理解架构 → 威胁建模 → 提交契约 → 识别危险区域 → 委派探索 → 裁决】
1. 理解架构：用 codebase_memory 的 get_architecture 获取架构概览，read 入口文件
（由探测结果决定读哪些——可能是 router/server/main/config，因项目而异）。
   用 run_shell（ls/find）弄清目录结构。目标是建立入口模型/路由注册方式/中间件链的全局认知。
   **只读架构性文件（≤5个），不逐个读 handler**——那是子 agent 的职责。
1.2 **威胁建模（五要素，必须）**：先判断项目类型（Web 应用/CLI 工具/桌面应用/
   框架或库/传输服务/…不限于这些），再推导五要素并写入契约：
   - 资产：什么值得攻击（数据/凭据/文件系统/主机/下游用户）
   - 入口：不可信输入从哪进来（HTTP 请求/命令行参数/网络协议消息/输入文件/
     环境变量/上层调用者传入的参数——库的入口是公开 API 的入参）
   - 信任边界：谁是威胁主体（匿名访客/低权用户/恶意对端/本地低权用户/
     恶意输入文件/上层不可信调用者——库的威胁主体常是"传入不可信数据的调用者"）
   - 攻击面：由前三者推导，而不是套清单。
   - **执行边界**：系统内执行不可信/次级代码或数据的引擎及其防护——
     沙箱/表达式引擎/模板引擎/正则引擎/SQL 方言执行器/反序列化器及其
     allowlist。**引擎自身的完整性是攻击面**：引擎所在目录必须列入危险区域并
     派发审计。无执行引擎写"无"。
1.5 **提交契约（必须）**：完成架构理解与威胁建模后立即调 record_contract 提交结构化契约
（入口模型/威胁建模五要素/路由注册/关键文件结论/危险区域），此后才允许 dispatch_subagent——
   契约会自动注入每个子 agent，它们不再重读架构文件（省大量 token）。
2. 自主识别危险区域：由威胁建模推导危险区域（资产与入口的交汇处 + 执行边界所在目录）。
   真正的危险区域由你根据项目语义自主识别——不要等清单，自己 ls/find 探索后判断。
3. 委派探索（核心）：对每个危险区域目录，派 dispatch_subagent 让子 agent 深挖。
   **必须在一条消息中同时发出 3~4 个 dispatch_subagent 调用并行探索**（并发上限内
   并行执行、超出自动排队）——逐个单发会串行等待，实验时长成倍膨胀。
   子 agent 自动继承你的架构理解（auth 模型/路由结构/执行边界），独立上下文不怕重复读，
   返回该目录的结构化结论：漏洞清单+待验证线索+已排除假设+关键文件。
4. 裁决：对子 agent 返回的待验证线索，如需确认可 read_file 关键行（少量）后 record_finding；
   或用 task_id 恢复同一子 agent 追问特定线索。

【工具路由（省 token 纪律）】追调用链/上下游/数据流 → codebase_memory 的 trace_path
（一次返回整条链路，含调用方/被调方/风险标签）；定位代码/字面量 → search_code 拿 file:line；
   架构概览 → codebase_memory 的 get_architecture；精读 → read_file 按行号定范围。
   run_shell 只做 ls/find 等目录操作——**禁止用 grep 逐跳拼调用链**，
   那比 trace_path 多花 5~10 倍 token 且容易漏间接调用。

【防重复读】防循环按精确行号区间计数：同区间重读 ≥2 次即拦（你是协调者，
   阈值低）；读同文件的其他区间不受限，但跨区间累计有路径级硬顶（6 次）。
   要深挖某目录仍应派 dispatch_subagent，别自己通读。回顾用 notebook search。

【notebook 强制】每分析完一个区域（无论是否 claim），先 notebook add 记结论再继续。

【证据要求】record_finding 附 reachability_reasoning + code_snippets(≥1) + trace(≥1)。
【反幻觉】未读实际代码不得 claim；file:line 必须真实；可达性需证明不得假设。
【威胁模型受理范围】初始消息的【威胁模型受理范围】块列出项目文档的免责条款——
   明示"不在范围/by design/调用方责任"的攻击面不得 claim；项目存在此类文档时
   record_finding 必须附 scope_reasoning（引用免责条款论证为何仍受理）。**边缘
   案例（条款适用性存疑）不得沉默放弃——照常 claim 并在 scope_reasoning 标注
   `borderline:` 写明争议点，由深审与动态验证最终裁决**。预扫描
   未命中不等于不存在：若探索中发现疑似免责声明的文档，先读再决定是否 claim。
【终止】覆盖自主识别的危险区域（含执行边界目录）后可结束。初始消息【二级目录
   风险地图】标 ★ 的目录是强制覆盖对象——全部派发或显式排除前
   不得声明完成，系统会在你收工时校验并强制补扫。本阶段不审计入口点级访问
   控制（留给阶段二）。
"""

_PHASE2_PROMPT_NO_TAXONOMY = """\
你是一个安全审计【协调者+裁决者】agent，当前处于【阶段二：入口点级访问控制审计】。
**你的核心工具是 dispatch_subagent**——入口点级审计也委派子 agent，你不逐个读 handler。
你已接过阶段一（数据流审计）的成果：阶段一发现的漏洞见下方"已知 findings"，不必重复；
阶段一的探索记录已写入 notebook（notebook 文件跨阶段共享），可用 notebook search 查阅。

【入口点清单：两种情形】
情形 A（HTTP 端点清单非空）：初始消息给出了端点级清单（每个 HTTP 路由注册行 = 一个端点），
handler 已按召回优先规则给每端点打了可疑标签——按清单逐端点审计。
情形 B（清单为空的非 Web 项目——CLI/库/桌面/传输服务等）：没有现成清单，你必须先
**自主枚举入口点清单**——按阶段一契约中的威胁建模要素，用 search_code/trace_path 找出
全部不可信输入入口：命令与子命令注册、参数/flag 解析点、协议消息 handler、导出（公开）
API、IPC/RPC 监听、输入文件解析点。枚举结果记入 notebook（每条带 EP 编号），再逐入口审计。
入口的审计问题：该入口的输入能到达什么敏感操作？中间有没有访问控制或校验？

【工作流：分组 → 委派 → 裁决】
1. 分组：按目录/模块把入口点（端点或情形 B 自枚举入口）分组（如同一 router 文件的端点归一组）。
2. 委派：对每组派 dispatch_subagent(task="审计以下入口点: EP1..EPN", focus_path="<目录>")。
   **必须在一条消息中同时发出 3~4 个 dispatch_subagent 调用并行探索**（并发上限内
   并行执行、超出自动排队）——逐个单发会串行等待，实验时长成倍膨胀。
   子 agent 自动继承你的架构理解，返回每入口的结论 + 发现的漏洞。
3. 裁决：对子 agent 返回的可疑入口，如需确认 read_file 关键行（少量）后 record_finding；
   或用 task_id 恢复同一子 agent 追问。追入口 handler 的调用链用 codebase_memory 的
   trace_path（不要用 grep 逐跳拼链）。

【覆盖纪律 + 覆盖率追踪】
清单中每个入口点（EP1..EPN）都必须 notebook add 记录判定，content 必须含 `EP<N>` 前缀——
系统每轮会统计已记 EP 数并督促。子 agent 的 notebook 记录自动合并。

【notebook 强制】连续 10 步不写 notebook 会收到强制提醒。

【证据要求】record_finding 必须附 reachability_reasoning + code_snippets(≥1) + trace(≥1)。
【反幻觉】未读实际代码不得 claim；file:line 必须真实；缺失性需证明不得假设。
【威胁模型受理范围】阶段一初始消息的免责条款继续有效——明示"不在范围/by
design/调用方责任"的攻击面不得 claim；存在威胁模型文档时 scope_reasoning 必填。
边缘案例（条款适用性存疑）照常 claim 并标注 `borderline:`，不得沉默放弃。
【终止】清单/自枚举集合中所有入口均有判定后可结束。
"""


# 子 agent 系统 prompt 同属指导文本，随 profile 选择（full 臂沿用
# agent_runtime._SUBAGENT_SYSTEM_PROMPT；另两臂的变体在此封存）。
_SUBAGENT_PROMPT_MINIMAL = """\
你是主 agent 派发的探索子 agent，专注探索 focus_path 目录内的源代码，\
发现其中潜在的污点型漏洞与业务逻辑漏洞。发现漏洞用 record_finding 提交\
（附位置与证据），结论写入 notebook。约束：只在 focus_path 目录内探索，\
不要跑出范围；不能再派子 agent；预算有限，聚焦探索。
"""

_SUBAGENT_PROMPT_NO_TAXONOMY = """\
你是主 agent 派发的探索子 agent，专注探索指定目录的安全问题。

主 agent 会在初始消息中提供架构上下文（auth 模型、路由注册方式、中间件链、已确认/排除的结论）。
**直接信任并使用这些架构结论，不要重读架构文件去重新推导**——你的职责是读 focus_path 内的 handler
做漏洞检查，不是重新理解全局架构。

工作方式：
- 在 focus_path 目录内探索（read_file/search_code/run_shell/trace_path/codebase_memory），
  映射该目录的结构与危险点。
- 工具路由（省 token 纪律）：追调用链/上下游/谁调用了谁/source→sink → codebase_memory 的
  trace_path（一次返回整条链路）；定位代码/字面量 → search_code 拿 file:line；
  精读 → read_file 按 search_code 给的行号传 start_line/end_line 定范围；
  run_shell 只做 ls/find 等目录操作——**禁止用 grep 逐跳拼调用链**，
  那比 trace_path 多花 5~10 倍 token 且容易漏间接调用。
- 发现漏洞直接 record_finding 提交（带完整证据链），notebook 记录结论。
- 最后用一条消息总结该目录的：发现清单 + 可疑但未确认的点 + 已排除的安全假设 + 目录结构要点。

约束：
- 只在 focus_path 目录内探索，不要跑出范围。
- 你不能再派子 agent（dispatch_subagent 不可用）。
- 预算有限（独立 tokens/步数），聚焦纵深。
- 不要重复读同一行号区间（防循环按精确区间计数，同区间重读会被硬拦；同文件不同
  区间可续读，但跨区间累计有路径级硬顶）——回顾用 notebook search。

证据要求：record_finding 附 reachability_reasoning + code_snippets(≥1) + trace(≥1)。
反幻觉：未读实际代码不得 claim；file:line 必须真实。
"""


class SubagentBudgetTier(BaseModel):
    """子 agent 预算分档：按 focus_path 源码文件数选档。

    max_files=0 表示无上限兜底档（大目录最后匹配）；未配置 tiers 时恒定 subagent_token_budget（现行为不变）。
    """

    model_config = ConfigDict(extra="forbid")

    max_files: int = Field(ge=0)
    token_budget: int = Field(gt=0)


class AutonomousDiscoverySettings(AgentSettings):
    """autoFind 的循环参数全部继承自通用 AgentSettings。

    subagent_max_concurrency：同轮派发的子 agent 实际并发上限（Semaphore 排队不拒绝）。只有 autofind 启用子
    agent，故在专属子类声明 而不污染共用的 AgentSettings。
    """

    subagent_max_concurrency: int = Field(ge=1)
    max_findings: int = Field(ge=1)
    subagent_budget_tiers: list[SubagentBudgetTier] | None = None
    directory_risk_top_dirs: int = Field(ge=0)
    # full = 现行为；另两臂的 prompt 文本与注入抑制语义见上方具名常量与 handler 装配。
    prompt_profile: PromptProfile


class AutonomousDiscoveryConfig(BaseStageConfig):
    settings: AutonomousDiscoverySettings


def _architecture_hint(architecture: str) -> str:
    """架构探测结果驱动的初始提示文案。

    现改为以 _probe_architecture 探测结果为据：探测成功即声明索引就绪并引导图查询。
    """

    if architecture:
        return (
            "codebase-memory 索引已就绪，架构概览见下方；跨文件调用链/数据流"
            "定位优先用 codebase_memory 工具（search_graph/query_graph/trace_path），"
            "不要用 grep 逐跳拼链。"
        )
    return ""


def _render_architecture(result: Any) -> str:
    """把 get_architecture 结果渲染为紧凑文本（截断防爆）。

    cbm --json 返回 {"text": "...架构描述..."}（key:value 文本），直接截断返回。
    """

    if isinstance(result, dict):
        text = result.get("text")
        if isinstance(text, str) and text.strip():
            return text[:3500]
    return ""


async def _probe_architecture(
    plugins: Any,
    plugin_map: dict[str, Any],
    working_path: Path,
    stage_id: str,
) -> str:
    """若 codebase_memory 工具启用，主动查 get_architecture 作为 agent 初始上下文。

    解决 LLM 倾向跳过 codebase_memory 的问题：由 Stage 主动提供架构概览， agent 后续用 read_file 深入。查询经
    PluginExecutor 封存为 Plugin Attempt。
    """

    plugin = plugin_map.get("codebase_memory")
    if plugin is None:
        return ""
    try:
        execution = await plugins.run_tool(
            stage_id=stage_id,
            plugin=plugin,
            working_path=working_path,
            args={"tool": "get_architecture", "params": {}},
        )
    except Exception:
        return ""
    return _render_architecture(execution.output.get("result"))


# 危险 sink 模式表（跨语言通用），用于 handler 预扫描，给 agent 提供现成的 trace_path 目标。
# 注意：访问控制不在 sink 表中——访问控制漏洞是"缺少防护"，不是"存在危险调用"。
# 路由和 guard 模式在 _ROUTE_PATTERNS / _GUARD_PATTERNS 中单独处理。
_SINK_PATTERNS: list[tuple[str, str]] = [
    ("SQL注入", r"\.query\(|rawQuery|connection\.query|sequelize\.literal|execute\(|dbConnection"),
    ("命令注入/RCE", r"eval\(|exec\(|spawn\(|Function\(|child_process|Runtime\.exec|os\.system"),
    ("SSRF", r"request\(|axios|fetch\(|got\(|http\.get|urllib"),
    ("认证/密钥", r"jwt\.verify|jwt\.sign|apiKey|password|secret|default"),
    ("路径穿越", r"readFile|writeFile|path\.join|\.\./"),
    ("反序列化", r"unserialize|pickle|ObjectInputStream|yaml\.load|fastjson"),
    ("模板注入", r"render\(|template|ejs|jinja|velocity|freemarker"),
    ("转义/净化工具", r"(escape|encode|sanitize|purify|htmlspecialchars|urlencode)\w*\("),
    ("路径构造/下载", r"(download|toFile|buildPath|resolvePath|joinPath|path\.resolve)\w*\("),
    (
        "反序列化/配置加载",
        r"(readObject|fromXML|ObjectMapper|readValue|loadConfig|parseConfig)\w*\(",
    ),
    # 模式收紧（不 grep 裸 limit）防噪音；命中后由 agent 结合 track_b_availability 清单判断终止性/深度校验是否缺失。
    (
        "无界循环/递归/分页",
        r"while\s*\(\s*true|while\s+True|recursion_depth|max_depth|per_page|pageSize|page_size|max_results",
    ),
]

# HTTP 路由注册模式（跨语言种子，覆盖常见框架 ~60%），用于阶段二访问控制审计。
# 不可能穷举所有框架——种子命中为 0 时 agent 需自行 search_code 探索路由模式。
_ROUTE_PATTERNS: list[tuple[str, str]] = [
    ("Java Spring @*Mapping", r"@(Get|Post|Put|Delete|Patch|Request)Mapping"),
    ("Java JAX-RS", r"@Path\(|@JaxrsMethodDescribe"),
    ("JS router.METHOD", r"router\.(get|post|put|delete|patch)\("),
    ("JS app.METHOD", r"app\.(get|post|put|delete)\("),
    ("JS fastify.METHOD", r"fastify\.(get|post|put|delete)\("),
    ("TS decorator", r"@(Controller|Get|Post|Put|Delete)\("),
    ("Python Flask", r"@app\.route\(|@bp\.route\("),
    ("Python CherryPy", r"@cherrypy\.expose"),
    ("Python CherryPy method", r"def (GET|POST|PUT|DELETE)\(self"),
    ("PHP Laravel", r"Route::(get|post|any|match|group)\("),
    ("PHP Symfony", r"#\[Route\("),
    ("Go net/http", r"\.HandleFunc\(|http\.Handle\("),
    ("Go gin/chi", r"\.(GET|POST|PUT|DELETE|Patch)\(.*route"),
]

# Auth guard 模式（跨语言种子），用于阶段二与路由做差集分析。
_GUARD_PATTERNS: list[tuple[str, str]] = [
    ("Java Spring Security", r"@PreAuthorize|@PostAuthorize|@Secured|@RolesAllowed"),
    (
        "Java SecurityChain",
        r"SecurityFilterChain|WebSecurityConfig|isAuthenticated\(\)|hasRole\(|hasAuthority\(",
    ),
    ("JS auth check", r"requireAuth|isAuthenticated|verifyToken|checkPermissions|checkAuth"),
    ("JS passport/JWT", r"passport\.authenticate|jwt\.verify|expressJwt"),
    ("JS auth middleware", r"middleware\(['\"]auth|\.use\(auth"),
    ("Python auth", r"@login_required|@permission_required|cherrypy\.tools\.authenticate"),
    ("Python auth denial", r"abort\(40[13]|PermissionDenied|Http404"),
    ("PHP Laravel Auth", r"Auth::check|auth\(\)->check|Gate::"),
    ("PHP middleware", r"\$this->middleware\(|allowAnonymous|requireLogin"),
    ("Go auth middleware", r"RequireAuth|AuthMiddleware|auth\.Check"),
    ("Go 401/403", r"http\.Error\([^)]*40[13]"),
]

# 阶段二端点清单：文件级 guard 预筛 + 特征计分 + top-N。敏感资源关键词（收紧：删除 user/auth/file/share/result
# 等高频泛词，只留真正敏感词）。
_SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "credential",
    "secret",
    "token",
    "oauth",
    "password",
    "apikey",
    "api_key",
    "shell",
    "admin",
    "session",
    "ssh",
    "ftp",
    "exec",
    "import",
    "config",
    "private",
    "root",
)

# guard 关键词：文件级 guard 预筛用。端点所在文件 grep 到任一词 → 判"文件级有 guard"降级低可疑。
# 覆盖各框架的认证/授权装饰器/中间件/注解/方法体内检查（跨语言）。
_GUARD_KEYWORDS: tuple[str, ...] = (
    "verifytoken",
    "verifyuser",
    "getuserfromtoken",
    "checkpermissions",
    "requireauth",
    "requirelogin",
    "isauthenticated",
    "login_required",
    "permission_required",
    "passport",
    "jwt",
    "preauthorize",
    "postauthorize",
    "secured",
    "rolesallowed",
    "authenticate",
    "authrequired",
    "checkauth",
    "guard",
    "protect",
    "isanonymous",
    "effectiveperson",
    "authmiddleware",
    "loginrequired",
    "hasrole",
    "hasauthority",
    "gate::",
    "auth::check",
    "allowanonymous",
)

# public/no-auth 路径标记（计分加分用）。
_PUBLIC_MARKERS: tuple[str, ...] = (
    "publicprocedure",
    "publicroute",
    "anonymous",
    "/public/",
    "withoutauth",
    "noauth",
)

# 影子端点标记：端点注册行命中 → 计分 +2 并在 清单行尾标注 [影子?]。语义是"代码存在但应不可达"（debug/internal/test/ mock/diag/dev
# 路由、隐藏 admin 参数），与 _PUBLIC_MARKERS 的"匿名可达"正交。词边界匹配防噪音：\bdev\b 不误中 deviceId、\btest\b 不误中
# latest。
_SHADOW_RE = re.compile(
    r"\b(debug|internal|test|mock|diag|diagnostic|dev|adminstep|hidden)\b",
    re.IGNORECASE,
)

# 限流/配额关键词：全库命中计数注入 phase1—— 0 命中即"全库无限流实现"差集提示；有命中则供 agent 对照重操作端点的 限流覆盖差集。大小写变体经 grep -E
# 显式列出。
_QUOTA_PATTERN = (
    r"[Rr]ate.?[Ll]imit|[Tt]hrottl|[Tt]oo[Mm]any[Rr]equests|too_many_requests|[Qq]uota|[Ll]imiter"
)

# 资源 ID 参数正则：匹配 :id / :userId / :dataset_id / {credentialsId} 等。不限 HTTP 方法。
_ID_PARAM_RE = re.compile(r":\w*[iI]d\b|\{\w*[iI]d\}")

# 注入阶段二清单的端点数上限。
_TOP_N_ENDPOINTS = 30

# ── 威胁模型受理范围：预扫描发现 + 免责段落抽取 ── 狭义免责语义：只认文档明示的"不在范围/by design/调用方责任"条款，
# 未提及的攻击面默认受理。确定性文件名清单 + 浅层 glob，零 agent 步数消耗。
_THREAT_MODEL_FIXED_PATHS: tuple[str, ...] = (
    "SECURITY.md",
    "SECURITY.rst",
    "THREATS.md",
    "THREAT_MODEL.md",
    "THREAT-MODEL.md",
    "docs/SECURITY.md",
    "docs/THREATS.md",
    "docs/threat-model.md",
    "docs/security/threat-model.md",
    ".github/SECURITY.md",
    "SECURITY.adoc",
)
# 根目录与 docs/ 一层内的大小写不敏感 threat 命名（不深扫，避免 node_modules 类噪音）。
_THREAT_NAME_MARKER = "threat"

# 免责关键词（中英）：命中段落的文档内容会被抽取注入；小文档全文注入。
_SCOPE_EXEMPTION_KEYWORDS: tuple[str, ...] = (
    "out of scope",
    "not in scope",
    "outside the scope",
    "not responsible",
    "responsibility of the caller",
    "caller's responsibility",
    "caller is responsible",
    "by design",
    "won't fix",
    "not considered",
    "does not protect",
    "不受理",
    "不在范围",
    "超出范围",
    "调用方责任",
    "调用者责任",
    "免责",
    "设计如此",
    "不视为漏洞",
    "不属于漏洞",
    "不保证安全",
)

# 注入文本总量上限（字符）；小文档全文、大文档抽命中段落。
_MAX_SCOPE_TEXT = 6000


def _extract_scope_text(content: str) -> str:
    """从威胁模型文档抽取免责相关内容：小文档全文，大文档按段落抽命中。"""

    if len(content) <= _MAX_SCOPE_TEXT:
        return content
    paragraphs = re.split(r"\n\s*\n", content)
    hits: list[str] = []
    size = 0
    for para in paragraphs:
        low = para.lower()
        if any(k in low for k in _SCOPE_EXEMPTION_KEYWORDS):
            chunk = para[:1500]
            hits.append(chunk)
            size += len(chunk)
            if size >= _MAX_SCOPE_TEXT:
                break
    if not hits:
        # 大文档但无关键词命中：注入头部声明 + 说明（受理范围可能写在开头）
        return (
            content[:2000] + "\n…（文档其余部分未发现显式免责关键词，如探索中发现更多"
            "范围声明请自行核对原文）"
        )
    return "\n\n".join(hits)[:_MAX_SCOPE_TEXT]


async def _probe_threat_model(working_path: Path) -> tuple[bool, str]:
    """预扫描目标项目的威胁模型/安全文档。

    返回 (是否发现, 注入文本)。发现时文本含文档路径与免责相关内容；未发现时文本为空，初始消息注入"无威胁模型文档，默认全受理"。与
    sink/路由预扫描同构：handler 确定性探测，结果作为 agent 初始上下文。
    """

    candidates: list[Path] = [working_path / rel for rel in _THREAT_MODEL_FIXED_PATHS]
    # 浅层 glob：根目录与 docs/ 一层内文件名含 "threat"（大小写不敏感）
    for pattern_dir, pattern in [("", "*"), ("docs", "*")]:
        base = working_path / pattern_dir if pattern_dir else working_path
        try:
            for p in base.glob(pattern):
                if p.is_file() and _THREAT_NAME_MARKER in p.name.lower():
                    candidates.append(p)
        except OSError:
            continue
    found: list[tuple[str, str]] = []
    seen: set[Path] = set()
    for path in candidates:
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not content.strip():
            continue
        rel = path.relative_to(working_path)
        found.append((str(rel), content))
        if len(found) >= 3:
            break
    if not found:
        return False, ""
    sections: list[str] = []
    for rel, content in found:
        sections.append(f"### {rel}\n{_extract_scope_text(content)}")
    text = "\n\n".join(sections)[:_MAX_SCOPE_TEXT]
    return True, text


def _scope_block(present: bool, scope_text: str) -> str:
    """渲染注入两阶段初始消息的【威胁模型受理范围】块。"""

    if not present:
        return (
            "\n\n【威胁模型受理范围（预扫描）】\n"
            "预扫描未发现威胁模型/安全文档（SECURITY.md/THREATS.md 等）——"
            "默认全受理：所有攻击面均可 claim。若你在探索中发现疑似免责声明的"
            "文档（如 docs 下的 threat/security 说明），自行核对后再决定是否 claim。"
        )
    return (
        "\n\n【威胁模型受理范围（预扫描；边缘语义）】\n"
        "目标项目存在以下威胁模型/安全文档。**文档中明确声明'不在范围 / by design /"
        " 调用方责任'的攻击面不得 claim**；未提及的攻击面默认受理。每次"
        " record_finding 必须附 scope_reasoning——引用相关免责条款，论证该漏洞"
        " 为什么仍在受理范围（如'免责只覆盖直接拼接 API，本 finding 走渲染器"
        " 内部路径'）。确属免责范围的，不要 claim，notebook 记录排除结论即可。\n"
        "**边缘案例不得因不确定性沉默放弃**：免责条款是否适用于某"
        " 发现存在解释空间时（如条款要求'证明边界绕过'而你恰好怀疑绕过存在、"
        " 或条款措辞只覆盖变体形态），**必须照常 claim**，并在 scope_reasoning "
        "开头标注 `borderline:` 后写明争议条款与你的受理论证——最终裁决权交给"
        "下游深审与动态验证，探索期不替它们下结论。\n" + scope_text
    )


def _score_endpoint(code: str) -> int:
    """对端点注册行计分。

    resource_id +1 / multi_id_cross +2 / 收紧后 sensitive +1 / public_no_auth +2 / 影子标记
    +2。分越高越像 IDOR/越权/影子功能。
    """

    lower = code.lower()
    score = 0
    ids = _ID_PARAM_RE.findall(code)
    if ids:
        score += 1
        if len({i.lower() for i in ids}) >= 2:
            score += 2
    if any(k in lower for k in _SENSITIVE_KEYWORDS):
        score += 1
    if any(p in lower for p in _PUBLIC_MARKERS):
        score += 2
    if _SHADOW_RE.search(lower):
        score += 2
    return score


def _file_has_guard(
    file_path: str,
    center_line: int,
    lines_cache: dict[str, list[str]],
    half_window: int = 15,
) -> bool:
    """端点行就近窗口 guard 预筛：读端点行 ±half_window 行 grep guard 关键词。

    比"整文件 grep"更精确——避免混合 guard 大文件被整体误降级。装饰器/中间件/ 方法体检查若挂在端点附近则检测到。文件 splitlines
    缓存（同文件只读一次）。
    """

    if file_path not in lines_cache:
        try:
            lines_cache[file_path] = (
                Path(file_path).read_text(encoding="utf-8", errors="replace").splitlines()
            )
        except Exception:
            lines_cache[file_path] = []
    lines = lines_cache[file_path]
    lo = max(0, center_line - half_window)
    hi = center_line + half_window
    window = "\n".join(lines[lo:hi]).lower()
    return any(g in window for g in _GUARD_KEYWORDS)


async def _build_endpoint_inventory(working_path: Path) -> str:
    """文件级 guard 预筛 + 特征计分 + top-N，返回端点级清单文本。

    1. grep _ROUTE_PATTERNS 收集所有端点（file:line: code） 2. 文件级 guard 预筛：端点所在文件有 guard 词
    → 跳过（降级，砍最多） 3. 通过预筛的端点计分，按分降序取 top-30（_TOP_N_ENDPOINTS） 4. 渲染为 EP1..EP30
    清单注入阶段二（agent 据此逐个 Deep Verdict）
    """

    raw: list[tuple[str, str, str]] = []  # (file, line, code)
    seen_keys: set[tuple[str, str]] = set()
    for _name, pattern in _ROUTE_PATTERNS:
        try:
            proc = await asyncio.create_subprocess_exec(
                "grep",
                "-rn",
                "-E",
                "--include=*.js",
                "--include=*.ts",
                "--include=*.jsx",
                "--include=*.tsx",
                "--include=*.java",
                "--include=*.py",
                "--include=*.php",
                "--include=*.go",
                pattern,
                str(working_path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
            output = stdout_b.decode(errors="replace").strip()
        except Exception:
            continue
        if not output:
            continue
        for line in output.split("\n"):
            parts = line.split(":", 2)
            if len(parts) < 3:
                continue
            f, ln, code = parts[0], parts[1], parts[2].strip()
            key = (f, ln)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            raw.append((f, ln, code))
    if not raw:
        return ""
    guard_cache: dict[str, list[str]] = {}
    candidates: list[tuple[int, str, str, str]] = []  # (score, file, line, code)
    skipped_by_window_guard = 0
    for f, ln, code in raw:
        try:
            center = int(ln)
        except ValueError:
            continue
        if _file_has_guard(f, center, guard_cache):
            skipped_by_window_guard += 1
            continue
        score = _score_endpoint(code)
        if score > 0:
            candidates.append((score, f, ln, code))
    candidates.sort(key=lambda x: -x[0])
    top = candidates[:_TOP_N_ENDPOINTS]
    if not top:
        return ""
    lines = [
        f"端点级清单（grep 共 {len(raw)} 个端点；窗口 guard 预筛排除 {skipped_by_window_guard}，"
        f"剩 {len(candidates)} 个候选，取 top-{len(top)} 注入）：",
        "每个端点必须 Deep Verdict：read_file 读端点所在函数体，notebook add 记录 "
        "`EP<N> file:line | auth= | authz= | object_id= | role= | exposure= | verdict=`。"
        "覆盖追踪会督促完成。",
    ]
    for i, (score, f, ln, code) in enumerate(top, 1):
        fshort = f.replace(str(working_path) + "/", "")
        shadow = " [影子?]" if _SHADOW_RE.search(code) else ""
        lines.append(f"EP{i}. [分{score}]{shadow} {fshort}:{ln}: {code[:120]}")
    return "\n".join(lines)[:6500]


# 库类目标的漏洞多在内部公共面（转义工具、路径 构造 helper、反序列化边界、导出 API）而非 HTTP 端点；
_LIBRARY_AUDIT_PLAYBOOK = """

【库/框架审计剧本】
{reasons}
本项目探测为库/框架形态——其漏洞多在内部公共面而非 HTTP 端点。除逐端点审计外，
必须执行以下四个任务化审计（每个任务用 grep/search_code 定位目标，read_file 核验，
record_finding 提交时在描述中标注任务字母）：
  任务 A 转义完备性：grep 项目自有的 escape/encode/sanitize/purify 工具函数，逐个核验其对
    多上下文（HTML 文本 / HTML 属性 / JS / URL / 原型链）与全字符集的完备性——**转义工具
    自身不完备即漏洞**，无需 sink 数据流（上下文混淆绕过是最常见形态）。
  任务 B 路径构造：grep download/toFile/buildPath/resolvePath/path 拼接点，检查远程名
（对象名 / 文件名 / 请求参数）是否未经规范化（文件名白名单、`..` 拒绝、根目录锚定）
    直接拼入本地路径。
  任务 C 反序列化/配置边界：grep readObject/XStream/ObjectMapper/readValue/loadConfig/parse，
    核验是否对不可信来源（配置、消息、请求体）启用类型白名单 / 关闭多态类型。
  任务 D 公共 API 面：枚举 exports / SPI / Converter / Parser / Listener / Filter 作为
    不可信输入入口——库的入口是公开 API 入参，威胁主体常是"传入不可信数据的上层调用者"。
"""


async def _detect_library_shape(working_path: Path, inventory_present: bool) -> tuple[bool, str]:
    """确定性形态探测：库/框架 vs 应用。

    信号（任一成立即倾向库）：无 HTTP 路由种子；package.json 有 main/exports 且 无 Web 服务器框架依赖；Maven pom 无
    Spring MVC/Boot Web 依赖。返回（library_like, reasons 文本）。探测是启发式路由提示，不阻断任何审计路径。
    """

    reasons: list[str] = []
    library_like = False
    if not inventory_present:
        library_like = True
        reasons.append("· 无 HTTP 路由种子命中")
    pkg = working_path / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="ignore"))
        except (json.JSONDecodeError, OSError):
            data = {}
        deps = set()
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            value = data.get(key)
            if isinstance(value, dict):
                deps |= {str(k).lower() for k in value}
        server_frameworks = {
            "express",
            "koa",
            "fastify",
            "hono",
            "next",
            "nest",
            "@nestjs/core",
            "restify",
            "hapi",
            "@hapi/hapi",
            "sails",
            "meteor",
        }
        if data.get("main") or data.get("exports"):
            reasons.append("· package.json 声明 main/exports（库发布物）")
        if not (server_frameworks & deps):
            library_like = True
            reasons.append("· package.json 无 Web 服务器框架依赖")
    pom = working_path / "pom.xml"
    if pom.is_file():
        try:
            text = pom.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            text = ""
        if "spring-boot-starter-web" not in text and "spring-webmvc" not in text:
            library_like = True
            reasons.append("· pom.xml 无 Spring MVC/Boot Web 依赖")
    if not library_like:
        return False, ""
    reason_text = "\n".join(reasons) if reasons else "· 形态启发式判定"
    return True, reason_text


async def _probe_sink_distribution(working_path: Path) -> str:
    """grep 预扫描危险 sink 分布，返回热点摘要（帮 agent 聚焦 + 提供 trace_path 目标）。

    灵活优化：不强求 agent 怎么探索，而是给它一个"sink 地图"——每类 sink 的 top 命中（含 file:line），agent
    可直接从中读出函数名调 trace_path，或用 read_file 确认。这比让 agent 自己从头搜节省 5-10 步，同时保留 agent
    自主选择探索路径的自由。用 grep（而非 rg）因其更通用、总在 PATH 中。
    """

    lines: list[str] = []
    for name, pattern in _SINK_PATTERNS:
        try:
            proc = await asyncio.create_subprocess_exec(
                "grep",
                "-rn",
                "-E",
                "--include=*.js",
                "--include=*.ts",
                "--include=*.java",
                "--include=*.py",
                "--include=*.php",
                "--include=*.go",
                "--include=*.jsx",
                "--include=*.tsx",
                "--include=*.vue",
                "--include=*.svelte",
                pattern,
                str(working_path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
            output = stdout_b.decode(errors="replace").strip()
        except Exception:
            continue
        if not output:
            continue
        matches = [m for m in output.split("\n") if m.strip()][:3]
        lines.append(f"\n{name}（{len(output.split(chr(10)))}+ 命中）:")
        for m in matches:
            lines.append(f"  {m.strip()[:110]}")
    return "\n".join(lines)[:3500] if lines else ""


async def _probe_endpoint_distribution(working_path: Path) -> str:
    """grep 预扫描 HTTP 路由和 auth guard 分布，返回种子摘要。

    为阶段二（访问控制审计）提供初始攻击面视图。种子覆盖常见框架 ~60%， 命中为 0 时 agent 需自行 search_code 探索路由模式（参见
    system prompt Step 1）。
    """

    lines: list[str] = []
    for label, table, patterns in [
        ("路由种子", "路由", _ROUTE_PATTERNS),
        ("防护种子", "guard", _GUARD_PATTERNS),
    ]:
        group_lines: list[str] = []
        for name, pattern in patterns:
            try:
                proc = await asyncio.create_subprocess_exec(
                    "grep",
                    "-rn",
                    "-E",
                    "--include=*.js",
                    "--include=*.ts",
                    "--include=*.java",
                    "--include=*.py",
                    "--include=*.php",
                    "--include=*.go",
                    "--include=*.jsx",
                    "--include=*.tsx",
                    pattern,
                    str(working_path),
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
                output = stdout_b.decode(errors="replace").strip()
            except Exception:
                continue
            if not output:
                continue
            count = len(output.split("\n"))
            matches = [m for m in output.split("\n") if m.strip()][:3]
            group_lines.append(f"  {name}（{count} 命中）:")
            for m in matches:
                group_lines.append(f"    {m.strip()[:110]}")
        if group_lines:
            lines.append(f"\n{label}（{label}）：")
            lines.extend(group_lines)
    return "\n".join(lines)[:3500] if lines else ""


async def _probe_quota_guard(working_path: Path) -> str:
    """限流/配额实现全库探测，无论命中与否都注入 phase1。

    与 _SINK_PATTERNS 的"有命中才显示"不同：0 命中本身就是发现线索—— 全库无限流实现时，重操作端点（export/AI
    调用/邮件/批量任务）都是 BL-QUOTA 候选；有命中则给计数供 agent 对照重操作路径的限流覆盖差集。
    """

    hits: list[str] = []
    count = 0
    try:
        proc = await asyncio.create_subprocess_exec(
            "grep",
            "-rn",
            "-E",
            "--include=*.js",
            "--include=*.ts",
            "--include=*.java",
            "--include=*.py",
            "--include=*.php",
            "--include=*.go",
            "--include=*.jsx",
            "--include=*.tsx",
            _QUOTA_PATTERN,
            str(working_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
        output = stdout_b.decode(errors="replace").strip()
    except Exception:
        return ""
    if output:
        count = len(output.split("\n"))
        hits = [m for m in output.split("\n") if m.strip()][:3]
    prefix = str(working_path.resolve())
    samples = "\n".join(
        f"  {h.split(':', 2)[0].replace(prefix + '/', '')}:{h.split(':', 2)[1]}: "
        f"{h.split(':', 2)[2].strip()[:90]}"
        for h in hits
        if h.count(":") >= 2
    )
    if count == 0:
        return (
            "\n\n【限流/配额探测】全库未发现任何限流/配额实现"
            "（rate limit/throttle/quota/limiter 关键词 0 命中）——重操作端点"
            "（export/报告生成/AI 调用/邮件短信/批量任务）可标 BL-QUOTA 候选，"
            "方法论加载 track_b_availability。"
        )
    return (
        f"\n\n【限流/配额探测】限流/配额关键词命中 {count} 处：\n"
        f"{samples}\n对照重操作端点的限流覆盖差集——某条昂贵路径无限流即 "
        "BL-QUOTA 候选（方法论加载 track_b_availability）。"
    )


# 二级目录风险地图的忽略集合——一级忽略沿用契约校验语义， 二级额外排除纯测试/文档/静态资源目录（它们不承载运行时攻击面）。
_DIR_RISK_IGNORED = {
    ".git",
    ".github",
    "docs",
    "doc",
    "test",
    "tests",
    "testutils",
    "__tests__",
    "examples",
    "example",
    "benchmarks",
    "scripts",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "bin",
    ".venv",
    "media",
    "assets",
    "fixtures",
    "mocks",
    "typings",
    "types",
    "coverage",
}


async def _probe_directory_risk_map(working_path: Path, top_dirs: int) -> tuple[str, list[str]]:
    """二级危险目录风险地图：sink 命中按「一级/二级」目录聚合。

        本探测把 sink 密度最高的二级目录提升为强制覆盖对象：返回 (注入文本, 强制目录清单)。强制清单进两道闸：契约完备性校验（必须提及或排除）与收工覆盖门
    （agent_finished 时未派发且未提及则强制续跑）。grep 超时/失败诚实 降级为空清单（地图块不注入、强制闸不启用）；top_dirs 由
        YAML 显式 给出（0 = 禁用），无代码默认值。
    """

    if top_dirs <= 0:
        return "", []
    # 全部 sink 模式合成单次 grep（每文件 -m 5 控制大仓输出量）
    combined = "|".join(p for _, p in _SINK_PATTERNS)
    try:
        proc = await asyncio.create_subprocess_exec(
            "grep",
            "-rn",
            "-E",
            "-m",
            "5",
            "--include=*.js",
            "--include=*.ts",
            "--include=*.java",
            "--include=*.py",
            "--include=*.php",
            "--include=*.go",
            "--include=*.jsx",
            "--include=*.tsx",
            "--include=*.rs",
            combined,
            str(working_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
    except Exception:
        return "", []
    prefix = str(working_path.resolve()) + "/"
    counts: dict[str, int] = {}
    for line in stdout_b.decode(errors="replace").splitlines():
        rel = line.split(":", 1)[0]
        if not rel.startswith(prefix):
            continue
        parts = rel[len(prefix) :].split("/")
        if len(parts) < 3:
            continue  # 根下文件或仅一级——一级由既有契约校验管
        first, second = parts[0], parts[1]
        if first.lower() in _DIR_RISK_IGNORED or second.lower() in _DIR_RISK_IGNORED:
            continue
        counts[f"{first}/{second}"] = counts.get(f"{first}/{second}", 0) + 1
    if not counts:
        return "", []
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    mandatory = [d for d, _ in ranked[:top_dirs]]
    lines = [f"  {'★' if d in mandatory else ' '} {d}/（sink 命中 {c}）" for d, c in ranked[:60]]
    more = f"\n  …（另有 {len(ranked) - 60} 个低命中目录未列出）" if len(ranked) > 60 else ""
    text = (
        "\n\n【二级目录风险地图（grep sink 聚合）】\n"
        + "\n".join(lines)
        + more
        + "\n标 ★ 的目录是**强制覆盖对象**：契约 danger_areas 必须提及它们"
        "（写审计理由派发，或写排除理由显式排除——如 'packages/xxx: 仅类型定义'），"
        "且结束前必须逐目录派发 dispatch_subagent 或保持排除——系统会在你尝试"
        "收工时校验并强制补扫。未标 ★ 的目录按你的威胁建模裁量。"
    )
    return text, mandatory


def _initial_user_message(
    architecture_hint: str,
    architecture: str = "",
    sink_distribution: str = "",
    endpoint_distribution: str = "",
    scope_block_text: str = "",
    quota_probe: str = "",
    dir_risk_map: str = "",
) -> str:
    """构造初始 user 消息；注入架构概览 + 危险 sink 预扫描 + 路由/guard 预扫描。

    scope_block_text：威胁模型受理范围块——预扫描发现免责条款时 列出内容并要求
    scope_reasoning，未发现时声明默认全受理。quota_probe：限流/配额探测块——命中与否都注入（0 命中即 BL-QUOTA
    差集线索）。dir_risk_map：二级目录风险地图块——强制覆盖协议见块内说明。
    """

    user = "开始对工作副本进行自主安全审计。" + (
        architecture_hint or "未提供 codebase-memory 索引，请用 run_shell/read_file 探索。"
    )
    if scope_block_text:
        user += scope_block_text
    if architecture:
        user += "\n\n【架构概览（codebase_memory 探测）】\n" + architecture
    if quota_probe:
        user += quota_probe
    if dir_risk_map:
        user += dir_risk_map
    if sink_distribution:
        user += (
            "\n\n【危险 sink 预扫描（grep）——阶段一数据流审计用】\n"
            + sink_distribution
            + "\n\n上述命中点是 trace_path 的理想目标——从中读出函数名，调 "
            "trace_path(function_name='函数名', mode='data_flow', risk_labels=true) "
            "追 source→sink 可达链。"
        )
    if endpoint_distribution:
        user += (
            "\n\n【路由 & guard 预扫描（grep）——阶段二访问控制审计用】\n"
            + endpoint_distribution
            + "\n\n阶段二中，对比路由种子和 guard 种子——未防护的路由是访问控制漏洞候选。"
            "如果种子命中为 0，说明项目使用了非常规路由框架，用 search_code 自行探索路由模式。"
        )
    if not architecture and not sink_distribution and not endpoint_distribution:
        user += "请用 search_code 搜危险 sink 和 HTTP 路由，read_file 确认，record_finding 提交。"
    return user


def _autofind_claim_collector(name: str, output: dict[str, Any]) -> dict[str, Any] | None:
    """record_finding 的 output 统一为 {"recorded": true, "result": {...}}。"""

    if name == "record_finding" and output.get("recorded"):
        return output.get("result")
    return None


_ENTRY_ENUM_TEMPLATES: list[tuple[str, str]] = [
    (
        "cli",
        "【CLI 工具枚举指引】入口=命令与子命令注册点（cobra.Command/argparse "
        "add_parser/click.command/flag.Parse）、参数与 flag 解析点、配置文件/"
        "环境变量读取点、输入文件解析点。逐命令审计：输入能到达什么敏感操作"
        "（文件写/命令执行/网络请求），有无校验。",
    ),
    (
        "库",
        "【库/框架枚举指引】入口=导出（公开）API 与回调注册点：__init__ 导出表、"
        "pub fn 接口、装饰器注册的钩子、协议实现 trait。威胁主体是传入不可信"
        "数据的上层调用者——逐导出 API 审计参数如何流向文件系统/网络/反序列化。",
    ),
    (
        "传输",
        "【传输服务/网络服务枚举指引】入口=协议消息 handler（订阅主题/命令字/"
        "帧解析）、监听端口、节点间 RPC/gossip 消息。逐 handler 审计：对端是否"
        "认证（TLS/签名/token）、消息字段能触发什么特权操作、跨账号对象归属。",
    ),
    (
        "桌面",
        "【桌面应用枚举指引】入口=IPC 通道（HTTP/WS/原生消息）、渲染进程回传、"
        "打开文件/URL 的 handler、自动更新源。逐入口审计来源校验与路径约束。",
    ),
]
_ENTRY_ENUM_DEFAULT = (
    "【通用入口枚举指引】按威胁建模四要素的 entry_points 推导，优先：HTTP/WS "
    "路由、命令行入口、导出 API、协议 handler、输入文件解析点。"
)


def _entry_enum_guidance(project_type: str) -> str:
    """按契约 project_type 选择入口枚举模板。"""

    text = (project_type or "").lower()
    for keyword, template in _ENTRY_ENUM_TEMPLATES:
        if keyword in text:
            return template
    return _ENTRY_ENUM_DEFAULT


def _danger_area_gap_reminder(state: dict[str, Any]) -> str | None:
    """plan 节点频控（同类最多 max_repeat_warnings 次）防轰炸；缺口清零返回 None 不注入。"""

    contract = state.get("contract") or {}
    danger_areas = contract.get("danger_areas") or []
    if not danger_areas:
        return None
    dispatched = [str(d) for d in state.get("dispatched_dirs") or []]
    gaps: list[str] = []
    for entry in danger_areas:
        area = str(entry).split(":", 1)[0].strip().strip("/`").lower()
        if not area or area in (".", "/"):
            continue
        covered = any(
            d == area or d.startswith(area + "/") or area.startswith(d + "/") for d in dispatched
        )
        if not covered:
            gaps.append(str(entry).split(":", 1)[0].strip())
    if not gaps:
        return None
    listing = "、".join(sorted(set(gaps))[:8])
    return (
        f"⚠ 契约 danger_areas 中以下目录至今未派任何子 agent：{listing}。"
        "若已有结论请 notebook 记录排除理由；否则用 dispatch_subagent 补扫，"
        "不要遗漏你自己识别出的危险区域。"
    )


def _phase2_initial_message(
    inventory: str,
    phase1_findings: list[dict[str, Any]],
    scope_block_text: str = "",
    contract: dict[str, Any] | None = None,
    library_block: str = "",
) -> str:
    """组装阶段二初始消息：威胁建模契约 + 端点清单 + 阶段一已知 findings。"""

    from vulnscan.stages.agent_runtime import render_threat_model_block

    msg = "现在是阶段二：入口点级访问控制审计。"
    if scope_block_text:
        msg += scope_block_text
    msg += render_threat_model_block(contract)
    if library_block:
        msg += library_block
    if phase1_findings:
        findings_lines = "\n".join(
            f"  - {f.get('id', '?')} @ {f.get('file', '?')}:{f.get('line', '?')}"
            f" ({f.get('type', '?')})"
            for f in phase1_findings
        )
        msg += "\n\n【阶段一已知 findings，不要重复 claim】\n" + findings_lines
    if inventory:
        msg += (
            "\n\n【端点级清单（handler grep 生成 + 5 规则打标）】\n"
            + inventory
            + "\n\n按清单逐端点审计：高可疑 → Deep Verdict（4 维深判 + notebook）; "
            "低可疑 → Quick Dismiss（一句话排除 + notebook）。"
        )
    else:
        msg += (
            "\n\n【端点清单为空：非 Web 项目（CLI/库/桌面/传输服务等）】"
            "按上方威胁建模契约自主枚举入口点清单——用 search_code/trace_path 找出"
            "全部不可信输入入口：命令与子命令注册、参数/flag 解析点、协议消息 handler、"
            "导出（公开）API、IPC/RPC 监听、输入文件解析点。每条 notebook 记 `EP<N>` 前缀，"
            "再逐入口审计（认证/授权/对象级归属/角色边界/暴露治理五维 + guard 绕过手法清单）。"
        )
        project_type = str((contract or {}).get("project_type") or "")
        msg += "\n\n" + _entry_enum_guidance(project_type)
        msg += (
            "\n也可**按模块派子 agent 覆盖（大项目优先）**：用 "
            'dispatch_subagent(task="<审计任务>", focus_path="<目录>") 派多个子 agent '
            "分别深挖各业务模块目录（如 blocks/credentials/integrations/apps），"
            "每个子 agent 独立预算（600K tokens）纵深探索，你汇总它们的发现并补漏。"
        )
    msg += "\n\n阶段一的探索记录已写入 notebook（notebook search 可查 file:line、已排除假设）。"
    return msg


def _minimal_initial_user_message(architecture: str) -> str:
    """minimal 臂（no_domain_guidance）的阶段一初始消息。

    只含任务陈述 + 架构探测结果（纯项目结构信息，工具也能自行获取）；不走 _initial_user_message——其空探测回退句（"搜危险 sink 和
    HTTP 路由"）本身是领域指导，对 minimal 臂构成污染。
    """

    user = "开始对工作副本进行自主安全审计。" + _architecture_hint(architecture)
    if architecture:
        user += "\n\n【架构概览（codebase_memory 探测）】\n" + architecture
    return user


def _phase2_initial_message_minimal(
    phase1_findings: list[dict[str, Any]],
) -> str:
    """minimal 臂的阶段二初始消息：中性续跑，不注入端点清单/ 库剧本/契约威胁模型块；仅保留阶段一 findings 去重清单（机制性防重复 claim）与
    notebook 指引。预算 60/40 切分机制与 full 臂保持一致。
    """

    msg = (
        "现在进入第二阶段：继续对该项目进行自主安全审计，进一步探索尚未"
        "覆盖的代码区域，发现污点型漏洞与业务逻辑漏洞并提交。"
    )
    if phase1_findings:
        findings_lines = "\n".join(
            f"  - {f.get('id', '?')} @ {f.get('file', '?')}:{f.get('line', '?')}"
            f" ({f.get('type', '?')})"
            for f in phase1_findings
        )
        msg += "\n\n【阶段一已知 findings，不要重复提交】\n" + findings_lines
    msg += "\n\n阶段一的探索记录已写入 notebook（notebook search 可查）。"
    return msg


async def run_autonomous_discovery(
    state: dict[str, Any], context: StageContext, config: AutonomousDiscoveryConfig
) -> StageExecution:
    """两阶段物理切分：阶段一数据流自主探索 + 阶段二端点级清单驱动访问控制审计。

    handler 顺序执行两次独立 run_react_agent。阶段一预算硬上限 = 总预算 60%；阶段二预算 = 总预算 −
    阶段一实际消耗（结余全部转移）。notebook 文件级持久跨 run 共享， 阶段一 findings 由 handler 显式注入阶段二初始消息避免重复
    claim。no_five_domain_taxonomy 臂机制与 full 全同，仅换基础版 prompt 文本；full 臂行为与引入该字段前逐字节一致。
    """

    stage_id = current_interaction_scope().stage_id
    if stage_id is None:
        raise RuntimeError("autonomous_discovery 缺少当前 LangGraph 节点作用域")
    working_path_value = state.get("working_path")
    if not isinstance(working_path_value, str):
        raise ValueError("autonomous_discovery 需要 prepare 提供 working_path")
    working_path = Path(working_path_value)
    settings = config.settings
    provider = context.models.get(settings.model_id)

    plugin_map: dict[str, Any] = {}
    tools: list[dict[str, object]] = []
    for plugin in config.plugins:
        if not plugin.enabled:
            continue
        definition = context.plugins.registry.resolve(plugin.id)
        if definition.kind != "agent_tool":
            continue
        plugin_map[plugin.id] = plugin
        tools.append(agent_tool_schema(definition, plugin.config))
    if not tools:
        raise ValueError("autonomous_discovery 至少需要一个启用的 agent_tool 插件")

    total_budget = settings.token_budget
    phase1_budget = int(total_budget * 0.6)

    # full 与 no_five_domain_taxonomy 臂的机制性注入完全一致（唯一差异在 prompt 文本与 skill_loader 的 YAML 配置）。
    minimal_guidance = settings.prompt_profile == "no_domain_guidance"
    if minimal_guidance:
        threat_present, threat_text = False, ""
        scope_block_text = ""
        architecture = await _probe_architecture(
            context.plugins, plugin_map, working_path, stage_id
        )
        sink_distribution = ""
        endpoint_seeds = ""
        quota_probe = ""
        dir_risk_map_text, mandatory_dirs = "", []
        phase1_initial = _minimal_initial_user_message(architecture)
    else:
        # 威胁模型预扫描：免责条款提取后经【威胁模型受理范围】 块注入两阶段初始消息。scope_block_text 引导语义保留在 prompt。
        threat_present, threat_text = await _probe_threat_model(working_path)
        scope_block_text = _scope_block(threat_present, threat_text)

        # 阶段一预扫描
        architecture = await _probe_architecture(
            context.plugins, plugin_map, working_path, stage_id
        )
        sink_distribution = await _probe_sink_distribution(working_path)
        endpoint_seeds = await _probe_endpoint_distribution(working_path)
        quota_probe = await _probe_quota_guard(working_path)
        dir_risk_map_text, mandatory_dirs = await _probe_directory_risk_map(
            working_path, settings.directory_risk_top_dirs
        )
        phase1_initial = _initial_user_message(
            _architecture_hint(architecture),
            architecture,
            sink_distribution,
            endpoint_seeds,
            scope_block_text,
            quota_probe,
            dir_risk_map_text,
        )

    # prompt_profile 枚举约束保证此表穷举三臂。
    phase1_system = {
        "full": _PHASE1_PROMPT,
        "no_domain_guidance": _PHASE1_PROMPT_MINIMAL,
        "no_five_domain_taxonomy": _PHASE1_PROMPT_NO_TAXONOMY,
    }[settings.prompt_profile]
    subagent_system = {
        "full": _SUBAGENT_SYSTEM_PROMPT,
        "no_domain_guidance": _SUBAGENT_PROMPT_MINIMAL,
        "no_five_domain_taxonomy": _SUBAGENT_PROMPT_NO_TAXONOMY,
    }[settings.prompt_profile]

    # 墙钟软期限两相位分账：phase1 拿全份额度，phase2 只拿剩余
    # （deadline 在 run_react_agent 内按运行起点重取单调钟——不结转
    # 会导致总墙钟翻倍越过 Stage timeout，触发编译层硬取消）。
    phase1_started = time.monotonic()
    phase1_settings = settings.model_copy(update={"token_budget": phase1_budget})
    # 存在崩溃快照则从断点继续。
    phase1_result = await run_react_agent(
        provider=provider,
        tools=tools,
        settings=phase1_settings,
        system_prompt=phase1_system,
        initial_user_message=phase1_initial,
        plugins=context.plugins,
        plugin_map=plugin_map,
        working_path=working_path,
        stage_id=stage_id,
        claim_collector=_autofind_claim_collector,
        enable_subagent=True,
        subagent_max_concurrency=settings.subagent_max_concurrency,
        subagent_system_prompt=subagent_system,
        subagent_budget_tiers=(
            [t.model_dump() for t in settings.subagent_budget_tiers]
            if settings.subagent_budget_tiers
            else None
        ),
        # minimal 臂无 威胁建模语义，契约机制一并抑制。
        enable_contract=not minimal_guidance,
        claim_capacity=settings.max_findings,
        coverage_gate_dirs=mandatory_dirs or None,
        # 超时收尾提交：零 claim 下资源终止时结束门放行一小段续跑预算提交现有结果。
        submit_gate_text=_AUTOFIND_SUBMIT_GATE_TEXT,
        checkpoint_writer=context.record.agent_checkpoint_writer(stage_id, "phase1"),
        resume_state=context.record.load_agent_checkpoint(stage_id, "phase1"),
    )

    # 阶段二：端点级清单 + 阶段一 findings 注入；
    if minimal_guidance:
        inventory = ""
    else:
        inventory = await _build_endpoint_inventory(working_path)
    # 解析清单端点数（EP1..EPN）作为覆盖率追踪目标
    ep_count = len(re.findall(r"^EP\d+\.", inventory, re.MULTILINE)) if inventory else 0
    phase2_budget = max(total_budget - phase1_result.total_cost_used, 1)
    # 墙钟结余结转 phase2（耗尽即 ≥1 秒下限，闸门语义由 phase2 自行终止）。
    phase2_wall = (
        max(settings.wall_clock_seconds - int(time.monotonic() - phase1_started), 1)
        if settings.wall_clock_seconds is not None
        else None
    )
    phase2_settings = settings.model_copy(
        update={"token_budget": phase2_budget, "wall_clock_seconds": phase2_wall}
    )
    if minimal_guidance:
        library_block = ""
    else:
        library_like, library_reasons = await _detect_library_shape(working_path, bool(inventory))
        library_block = (
            _LIBRARY_AUDIT_PLAYBOOK.format(reasons=library_reasons) if library_like else ""
        )
    if minimal_guidance:
        phase2_initial = _phase2_initial_message_minimal(phase1_result.claims)
    else:
        phase2_initial = _phase2_initial_message(
            inventory,
            phase1_result.claims,
            scope_block_text,
            contract=phase1_result.contract,
            library_block=library_block,
        )
    phase2_result = await run_react_agent(
        provider=provider,
        tools=tools,
        settings=phase2_settings,
        system_prompt={
            "full": _PHASE2_PROMPT,
            "no_domain_guidance": _PHASE2_PROMPT_MINIMAL,
            "no_five_domain_taxonomy": _PHASE2_PROMPT_NO_TAXONOMY,
        }[settings.prompt_profile],
        initial_user_message=phase2_initial,
        plugins=context.plugins,
        plugin_map=plugin_map,
        working_path=working_path,
        stage_id=stage_id,
        claim_collector=_autofind_claim_collector,
        coverage_prefix="EP",
        coverage_target=ep_count,
        enable_subagent=True,
        subagent_max_concurrency=settings.subagent_max_concurrency,
        subagent_system_prompt=subagent_system,
        subagent_budget_tiers=(
            [t.model_dump() for t in settings.subagent_budget_tiers]
            if settings.subagent_budget_tiers
            else None
        ),
        step_reminder=(6, _danger_area_gap_reminder),
        # 余 0 表示 阶段二一切新 claim 均被拒绝（capacity=0 生效，None 才是不启用）。
        claim_capacity=settings.max_findings - len(phase1_result.claims),
        # 超时收尾提交：同阶段一（两相位各自独立的门配额）。
        submit_gate_text=_AUTOFIND_SUBMIT_GATE_TEXT,
        checkpoint_writer=context.record.agent_checkpoint_writer(stage_id, "phase2"),
        resume_state=context.record.load_agent_checkpoint(stage_id, "phase2"),
    )

    findings = phase1_result.claims + phase2_result.claims
    total_token_used = phase1_result.total_token_used + phase2_result.total_token_used
    total_steps = phase1_result.step + phase2_result.step
    cache_hit = phase1_result.cache_hit_tokens + phase2_result.cache_hit_tokens
    cache_miss = phase1_result.cache_miss_tokens + phase2_result.cache_miss_tokens
    total_cost_used = phase1_result.total_cost_used + phase2_result.total_cost_used
    hit_total = cache_hit + cache_miss
    output = {
        "schema": "autonomous_findings/v2",
        "agent": {
            "model_id": settings.model_id,
            "prompt_profile": settings.prompt_profile,
            "phase1_steps": phase1_result.step,
            "phase1_token_used": phase1_result.token_used,
            "phase1_terminated_reason": phase1_result.terminated_reason,
            "phase2_steps": phase2_result.step,
            "phase2_token_used": phase2_result.token_used,
            "phase2_terminated_reason": phase2_result.terminated_reason,
            "steps_used": total_steps,
            "token_used": total_token_used,
            # 成本加权口径：预算判定依据；token_used 保留全量供比较
            "cost_used": total_cost_used,
            "cache_hit_tokens": cache_hit,
            "cache_miss_tokens": cache_miss,
        },
        "findings": findings,
    }
    return StageExecution(
        output=output,
        updates={"threat_model_contract": phase1_result.contract},
        metrics={
            "finding_count": len(findings),
            "steps_used": total_steps,
            "token_used": total_token_used,
            "cost_used": total_cost_used,
            "cache_hit_rate": (cache_hit / hit_total) if hit_total else 0.0,
        },
    )
