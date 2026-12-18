# 主机已有环境清单（build agent 的第一优先级事实）

> 本文件描述扫描执行主机上**已存在**的工具链、运行时与缓存。原则：
> **优先使用已有环境**——宿主已有且版本匹配的工具链可直接进入 run_shell
> 白名单使用（配置已按语言放行）；容器方案优先复用已有本地镜像避免重复
> 拉取；宿主用户级依赖缓存可挂载进容器加速冷构建。

## 主机与系统

| 项 | 值 |
|---|---|
| OS | Ubuntu 22.04.5 LTS（x86_64） |
| CPU / 内存 | 40 核 / 125 GB（可用约 95 GB） |
| 磁盘 | / 分区 4.9T（已用 84%，注意大依赖下载） |
| Docker | 29.1.3 |

## 宿主工具链（run_shell 白名单内可直接用）

| 工具 | 版本 | 备注 |
|---|---|---|
| Java (JAVA_HOME) | OpenJDK 17.0.20（`/usr/lib/jvm/java-17-openjdk-amd64`） | 另有 8/11 于 `/usr/lib/jvm/` 下 |
| Maven | 3.9.9 | |
| Gradle | 6.8.2（较旧；JVM 项目优先用容器内 gradle:9.6.1-jdk21 或 wrapper） | |
| Node.js / npm | 24.15.0 / 11.12.1 | |
| Python / pip | 3.11.7（anaconda）/ 25.1.1 | |
| Go | 1.25.8 | |
| Rust | 1.95.0（rustc/cargo） | |
| Ruby | 3.0.2 | |
| PHP / Composer | **宿主未装** | 用本地镜像 php:8.3-* 与 composer:2 |

## 已有本地 Docker 镜像（免拉取，优先复用）

- **JVM**：`maven:3.9-eclipse-temurin-17`、`gradle:9.6.1-jdk21`、
  `eclipse-temurin:21-jdk(-jammy)`、`eclipse-temurin:17-jdk`、`21-jre/17-jre`
- **Node**：`node:22-slim`、`node:24-bookworm-slim`
- **Python**：`python:3.11-slim`、`python:3.10-slim`
- **PHP**：`php:8.3-cli(-alpine/-bookworm)`、`php:8.3-apache`、`composer:2`
- **Go**：`golang:1.26`、`golang:1.26-trixie`
- **数据库/通用**：`alpine:3.20/3.23/latest`、`adminer:latest` 等
（mysql/postgres/redis 未缓存，需要时才拉取）

## 宿主用户级依赖缓存（可只读挂载进容器加速）

| 缓存 | 路径 | 体积 | 挂载建议 |
|---|---|---|---|
| Maven 仓库 | `~/.m2/repository`（顶层 84 组） | 3.5 GB | 容器内作只读依赖源 + 可写层覆盖，或 `-Dmaven.repo.local` 指向容器内卷 |
| Gradle | `~/.gradle` | 4.1 GB | `GRADLE_USER_HOME` 挂载（含 wrapper dists，注意版本锁定文件只读性） |
| npm | `~/.npm` | 8.8 GB | `npm_config_cache` 挂载 |
| Go mod | `~/go/pkg/mod` | — | `GOMODCACHE` 挂载（只读语义强，建议 `-mod=mod` 谨慎写） |

挂载宿主缓存属只读加速手段：容器内构建产物与可写缓存仍走 named volume
（见 SKILL.md 非 root 惯例）；宿主缓存路径**不写入**（避免污染宿主用户目录）。

## 网络备注

  JVM 冷构建 5-15 分钟属正常——务必后台化 + 依赖卷缓存）。
- Docker Hub 拉取可用；未缓存的基础镜像（数据库类）按需拉取。
