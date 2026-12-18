#!/usr/bin/env bash
# 构建 Linux x86_64 单文件便携可执行程序（PyInstaller onefile），无需目标机安装 Python。
# 依赖：uv、Python 3.11（uv 自动管理）。构建产物：dist/vulnscan；本脚本同步复制到仓库根目录 ./vulnscan。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

uv sync --frozen --no-dev --python 3.11
uv pip install --python .venv/bin/python pyinstaller

.venv/bin/pyinstaller \
  --noconfirm --clean --onefile --name vulnscan --specpath build \
  --paths src \
  --collect-submodules langgraph \
  --collect-submodules langchain_core \
  --collect-submodules openai \
  --hidden-import cvss \
  packaging/entry.py

cp "$ROOT/dist/vulnscan" "$ROOT/vulnscan"
chmod +x "$ROOT/vulnscan"

# 部署包需要的资源已全部位于本文件夹内：
#   configs/ skill/ src/vulnscan/gen_evidence.sh tools/codebase-memory-mcp/codebase-memory-mcp
echo "构建完成：$ROOT/vulnscan（与本文件夹内的 configs/ skill/ src/vulnscan/gen_evidence.sh tools/ 一起拷贝即可部署）"
