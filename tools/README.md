# tools/

本目录随文件夹一起部署，内含 autofind/build/poc/report 所需的 `codebase-memory-mcp` 外部工具：

```
tools/
  codebase-memory-mcp/
    codebase-memory-mcp     # 静态链接 Linux x86_64 二进制（约 270MB，已随包提供）
  README.md
```

语言模板 `configs/general/<language>.yaml` 使用相对路径
`tools/codebase-memory-mcp/codebase-memory-mcp`，因此请从本文件夹根目录启动
`./vulnscan`（或 `uv run vulnscan`），或把各模板里的 `binary_path` 改成绝对路径。

验证：

```bash
./tools/codebase-memory-mcp/codebase-memory-mcp --version
```

说明：本精简版不包含 Joern，也不再需要 `tools/joern-cli/`。索引缓存位于
`~/.cache/codebase-memory-mcp/`，可随时重建。
