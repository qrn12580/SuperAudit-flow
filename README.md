# SuperAudit Flow（prepare + autofind + build + poc + report 精简独立部署版）

本文件夹是从 `SuperAudit-clean` 提取出的**五阶段独立版本**：只保留

```
prepare → autofind → build → poc → report
```

并移除了 `static`（规则/restatic）、`bizlogic`（业务逻辑三段）、`verification`、
`consolidation`、`proliferation`、`distill`、`tree_sitter_indexer` 以及**全部 Joern 相关
代码/配置/工具依赖**。`codebase-memory-mcp` 保留并已随文件夹提供静态可执行文件。

---

## 1. 目录结构

```text
SuperAudit-flow/
  vulnscan                         Linux x86_64 单文件便携程序（PyInstaller，独立运行，无需 Python）
  src/vulnscan/                    系统源码；gen_evidence.sh 证据截图脚本在此
  configs/general/                 通用模板：common.yaml（模型库存）+ <language>.yaml（五阶段目录）
  configs/project/                 项目配置示例（schema_version: 4，五个 Segment 开关）
  skill/                           方法论：autoFind / build / poc / poc-audit / report
  tools/codebase-memory-mcp/
    codebase-memory-mcp            随包提供的静态链接 x86_64 二进制（约 270MB）
  packaging/                       重新构建便携程序的脚本
  tests/                           自动化测试（伪 LLM/伪 codebase-memory，不写仓库 logs/）
  README.md
```

> 支持语言模板：JavaScript、Python、Java、Go、PHP、Rust。
> 本文件夹已初始化本地 Git 仓库用于正式实验预检；`tools/` 下的二进制与 `vulnscan` 便携程序
> 由 `.gitignore` 忽略，因此**请整体拷贝/打包整个文件夹**（包含 `tools/`、`.git` 与 `vulnscan`），
> 不要只做 `git archive`。

---

## 2. 部署（目标内网主机）

### 2.1 方式 A：直接拷贝文件夹运行（推荐，无需 Python/uv）

1. 将整个 `SuperAudit-flow/` 文件夹拷贝到目标主机（如 `/opt/SuperAudit-flow`）。
2. 确认可执行权限：

```bash
cd /opt/SuperAudit-flow
chmod +x vulnscan tools/codebase-memory-mcp/codebase-memory-mcp
./vulnscan --help
```

3. 目标主机需要具备的系统条件：

| 条件 | 用途 | 说明 |
|---|---|---|
| Linux x86_64 | 运行便携程序 | 与构建机同架构；旧版 glibc 无法启动时改用源码方式运行 |
| Docker Engine（含 `docker compose`） | `build` / `poc` 阶段 | 创建/启动目标项目容器并验证；内网需预置基础镜像或配置私有 registry/mirror |
| Git | 正式实验预检 | 本文件夹已带 `.git`；目标项目若本身是 Git 仓库需干净已提交 |
| `bash`、`python3`、`grep` | 证据截图脚本、预扫描/检索 | `rg`、`git` 等为白名单可选项；缺 `grep` 会导致预扫描降级、`search_code` 失败 |
| Chrome/Chromium | `gen_evidence` 截图 | 需 `google-chrome`/`chromium`/`chromium-browser` 之一，或用 `CHROME=/path/to/chrome` 指定 |
| 可达的 LLM API | 所有 agent 阶段 | OpenAI 兼容端点（内网本地服务或可访问的外网端点） |
| 目标项目工具链（按需） | `build` / `poc` | 语言模板 `run_shell` 白名单含 `docker/node/npm/python3/go/mvn/cargo/...` 等；按目标项目准备 |

4. 配置模型与密钥（见第 3 节），然后运行（见第 4 节）。

> 内网完全离线时：在 `configs/general/<language>.yaml` 把 `fetch_advisories` 设为
> `enabled: false`；为 Docker 配置私有镜像/离线基础镜像；LLM 端点必须从目标主机可达。

### 2.2 方式 B：源码运行（需要 Python ≥ 3.11 + uv）

```bash
cd SuperAudit-flow
uv sync --extra dev
uv run vulnscan --help
```

> 源码方式需要从 PyPI 或公司 PyPI 镜像安装 Python 依赖（`langgraph`、`openai`、`pydantic`、
> `pyyaml`、`cvss`、`typer`、`socksio`）。如果目标主机完全无外网，请使用方式 A 的便携程序。

---

## 3. 配置

所有行为参数都在 `configs/` 中显式声明，CLI 不提供行为覆盖参数。

### 3.1 配置模型端点与密钥

编辑 `configs/general/common.yaml` 中的模型库存条目（`id` / `model` / `base_url` /
`api_key_env` 等）：

```yaml
models:
- id: my-model
  provider: openai_compatible
  api_style: chat_completions
  model: your-model-id
  base_url: http://your-llm-endpoint/v1
  api_key_env: MY_MODEL_API_KEY
  timeout_seconds: 180
  max_retries: 4
  temperature: null
  seed: null
  reasoning_effort: low
```

密钥只通过环境变量名引用（不要写入 YAML）：

```bash
export MY_MODEL_API_KEY=sk-...
```

### 3.2 语言模板

`configs/general/<language>.yaml` 已裁剪为五阶段；通常无需修改，按需检查：

- `codebase_memory_indexer` / `codebase_memory` / `trace_path` 的
  `binary_path: tools/codebase-memory-mcp/codebase-memory-mcp`；
- `gen_evidence` 的 `script_path: src/vulnscan/gen_evidence.sh`；
- `skill_loader` / `skill_path` 指向 `skill/...`；
- `fetch_advisories` 在内网无 GitHub 访问时建议设为 `enabled: false`
  （Java/Go/PHP/Rust 模板默认启用，JS/Python 默认禁用）；
- `run_shell` / `batch_shell` 的 `allowed_commands` 白名单按目标项目工具链调整。

> 语言模板中的路径均按**当前工作目录**解析，因此请始终从本文件夹根目录启动程序。

### 3.3 项目配置

在 `configs/project/` 新建或修改 YAML（示例见同目录）：

```yaml
schema_version: 4
name: my-project
model: my-model
target:
  path: /abs/path/to/target-project     # 也可相对本配置文件目录
  languages:
  - javascript                          # 单语言：javascript/python/java/go/php/rust
stages:
  prepare: true
  autofind: true
  build: true
  poc: true
  report: true
```

- `schema_version` 固定为 `4`；只接受 `prepare/autofind/build/poc/report` 五个开关，
  旧的 `static` / `bizlogic` / `prolifind` 字段会被显式拒绝。
- 若开启 `poc`，必须同时开启 `autofind`（唯一漏洞来源）与 `build`（环境依赖）。
- `target.path` 建议写绝对路径；`languages` 只声明一种。

---

## 4. 运行

从 `SuperAudit-flow` 根目录执行：

```bash
export MY_MODEL_API_KEY=sk-...

# 新实验（三源合成 → 预检 → 执行 → 封存）
./vulnscan --config configs/project/my-project.yaml

# 修改了扫描器目录内配置/文件但未提交时（仅跳过扫描器仓库干净性检查）
./vulnscan --config configs/project/my-project.yaml --allow-dirty

# 断点续跑既有实验
./vulnscan --resume logs/<experiment-id>
```

源码方式对应为 `uv run vulnscan ...`。

### 预检要求

- 项目配置必须位于 Git 仓库的 `configs/project/` 下。本文件夹自带 `.git`；如修改了
  `common.yaml` 或项目配置，建议 `git add -A && git commit -m "config"`，或加 `--allow-dirty`。
- 目标源码目录若本身是 Git 仓库，必须已提交且工作区干净；非 Git 目录按目录内容哈希校验，
  无需干净状态。
- 运行时必须存在项目所选模型的 `api_key_env` 环境变量。
- `autofind` 启用时，`prepare` 必须启用 `codebase_memory_indexer`；已随模板配置并内置二进制。

### 流程与封存产物

```
prepare  → 准备工作副本 + codebase-memory-mcp 索引
autofind → 阶段一数据流探索 + 阶段二入口点访问控制审计（ReAct 协调者+子代理），
           产出 autonomous_findings/v2
build    → agent 搭建 docker-compose 环境并分层验证，产出 build_results/v2
poc      → 深审 reviewer + 精选 PoC 动态验证（消费 autofind findings），产出 poc_results/v7
report   → 审查员裁决 + 领域报告撰写（report/SCAN_REPORT.md 等），产出 agent_report/v2
```

每次实验封存到 `logs/<experiment-id>/`：

```text
logs/<experiment-id>/
  config.yaml          合成后的完整实验配置（schema_version: 14）
  experiment.json      基线、目标身份、状态、resume 记录
  stages/<stage-id>/   阶段输入输出、插件 attempts、Agent Checkpoint
  llm/                 模型交互记录
  final.json           最终汇总（stage_outputs / stages / failed_stages / skipped_stages）
  runtime.log
```

Resume 时：`autofind` / `report` 的 completed 输出可按白名单复用；`prepare` / `build` / `poc`
恒重跑，agent 循环经 Agent Checkpoint 续跑。

---

## 5. 开发、测试与重新打包

```bash
uv sync --extra dev
uv run pytest -q                 # 自动化测试（仅临时目录，不写仓库 logs/）
uv run ruff check src tests

# 重新构建便携可执行程序 ./vulnscan（需要网络安装 PyInstaller）
bash packaging/build.sh
```

便携程序由 PyInstaller onefile 构建，内置 Python 运行时与全部源码；外部工具
`tools/codebase-memory-mcp/codebase-memory-mcp` 与 `src/vulnscan/gen_evidence.sh` 随文件夹提供。

---

## 6. 常见问题

- **`experiment_not_created ... 所需环境变量未提供`**：导出 `common.yaml` 中
  `api_key_env` 指定的环境变量。
- **`正式实验配置必须位于 Git 仓库的 configs/project/ 中`**：从本文件夹根目录运行，
  并确保 `.git` 存在；若被删除可执行 `git init && git add -A && git commit -m init`。
- **`Git 工作区必须干净后才能创建实验`**：提交扫描器目录修改，或加 `--allow-dirty`
  （仅跳过扫描器检查）；目标 Git 仓库需自行提交干净。
- **`docker: not found` / build 端口冲突 / Chrome 缺失**：安装 Docker 及 compose 插件、
  预置镜像；安装 Chromium 或设置 `CHROME`；`gen_evidence` 失败不会终止阶段，但会返回工具错误给 agent。
- **codebase-memory 失败**：确认从根目录运行、二进制有可执行权限、架构为 Linux x86_64；
  可用 `./tools/codebase-memory-mcp/codebase-memory-mcp --version` 自检。索引缓存在
  `~/.cache/codebase-memory-mcp/`。
- **便携程序在旧系统无法启动（glibc）**：在兼容机器上用 `packaging/build.sh` 重建，或使用
  方式 B 源码运行（Python ≥ 3.11）。
- **内网抓取 GitHub Advisories 失败**：在语言模板中关闭 `fetch_advisories`。
