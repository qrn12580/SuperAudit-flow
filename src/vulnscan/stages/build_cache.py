"""项目级构建镜像缓存的运行期快路径。

prebuild 阶段（bench）对每仓库在 base commit 上跑一次完整 agent 构建，成功后： 1. 把主服务容器内 bind
挂载下的依赖目录（node_modules/.venv/vendor 等） 烘焙进容器自身文件系统层 /opt/dep-cache（bind mount 不进
docker commit）；3. 抽取主服务 compose 规格（command/entrypoint/env/ports/user/副服务）、
access_info、lockfile 哈希写入 manifest.json。

后续同仓库实验的 build 阶段先走本快路径（零 LLM）：确定性重发 compose → L1 健康检查 → 直接写
build_results（provenance=cached_image）。任一环节失败回落 完整 agent 构建，回落原因进 metrics
留痕（缓存命中率是核心指标）。

限制：镜像内烘焙的是 base commit 时点的依赖与 系统层；新 commit 源码经 bind 注入，若依赖声明漂移（lockfile 哈希不符）
或源码结构不兼容（如必须重新编译产物在 app_dir 内），健康检查不过即 回落 agent 构建——快路径永不产生劣于现状的结果。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shlex
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vulnscan.stages import port_allocator

# 常见语言依赖目录（bind 内、docker commit 捕获不到的部分）：
# prebuild 烘焙与快路径回拷共用同一清单，保证对称。
DEP_DIRS: tuple[str, ...] = (
    "node_modules",
    ".venv",
    "venv",
    "vendor",
    "target",
    "bower_components",
)
DEP_CACHE_DIR = "/opt/dep-cache"
# 健康检查：容器就绪轮询上限与间隔（Web 端口探测 / library exec 探活）。
HEALTH_TIMEOUT_SECONDS = 180
HEALTH_POLL_INTERVAL = 10
_COMPOSE_UP_TIMEOUT = 300

# 宿主端口不可改写的哨兵值（host network、区间语法、不可解析表达式）。
_HOST_PORT_REWRITE_IMPOSSIBLE = -1
# access_info/base_url 文本中的本地回环主机名（端口替换的上下文锚点）。
# 注意整体用 (?:...) 包裹：防止 | 优先级把端口拼接只绑到最后一个分支。
_LOCAL_HOST_PATTERN = r"(?:(?<=localhost:)|(?<=127\.0\.0\.1:)|(?<=0\.0\.0\.0:))"


@dataclass
class CacheAttempt:
    """快路径尝试结果：ok=False 时 reason 供 metrics 留痕（回落 agent 构建）。"""

    ok: bool
    reason: str
    result: dict[str, Any] | None = None
    elapsed_seconds: float = 0.0
    image: str = ""


def load_manifest(manifest_path: str | Path) -> dict[str, Any] | None:
    """读 manifest；不存在/损坏返回 None（等价未启用，不阻断）。"""

    try:
        with open(manifest_path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def normalize_repo_url(url: str) -> str:
    """归一 repo URL 为稳定 key：去协议/ssh 前缀/.git 尾，小写 host。"""

    text = url.strip().lower()
    text = re.sub(r"^https?://", "", text)
    text = re.sub(r"^git@", "", text)
    text = text.replace(":", "/", 1) if "github.com" in text and ":" in text else text
    text = text.removesuffix(".git")
    return text.strip("/")


def repo_key_from_target(target_path: Path) -> str | None:
    """从目标克隆的 git remote 解析 repo key；无 remote 返回 None。"""

    try:
        proc = subprocess.run(
            ["git", "-C", str(target_path), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return normalize_repo_url(proc.stdout.strip())


def _is_bind(volume: str) -> bool:
    """compose volume 表达式是否为 bind 挂载（非 named volume）。

    named volume 形如 "dbdata:/var/lib/x"（source 无路径前缀）；bind 形如
    "/abs:/x"、"./rel:/x"、"../../:/x"（source 以 / . ~ 开头）。
    """

    source = volume.split(":", 1)[0]
    return source.startswith(("/", "./", "../", "~")) or source in {".", ".."}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_lockfiles(working_path: Path, entry: dict[str, Any]) -> str | None:
    """lockfile 漂移检查：任一文件缺失或哈希不符返回原因（None=通过）。"""

    lockfiles = entry.get("lockfiles") or {}
    for rel, expect in lockfiles.items():
        path = working_path / rel
        if not path.is_file():
            return f"lockfile 缺失: {rel}"
        if _sha256(path) != expect:
            return f"lockfile 漂移: {rel}"
    return None


def _bootstrap_command(entry: dict[str, Any]) -> str:
    """依赖回拷命令：把 /opt/dep-cache 烘焙的依赖目录复制回 bind 挂载内。"""

    app_dir = entry["app_dir"]
    parts = []
    for dep in entry.get("dep_dirs") or []:
        parts.append(
            f"mkdir -p '{app_dir}/{dep}' && "
            f"cp -a '{DEP_CACHE_DIR}/{dep}/.' '{app_dir}/{dep}/' 2>/dev/null || true"
        )
    return " && ".join(parts) if parts else "true"


def render_compose(entry: dict[str, Any], working_path: Path) -> dict[str, Any]:
    """主服务的原 bind 挂载全部剥离（宿主路径已随实验销毁），named volume 保留；新增唯一 bind：<working_path> ->
    app_dir。副服务（db 等）原样保留。
    """

    main_service = entry["main_service"]
    main = dict(entry["compose_main"])
    keep_volumes = [v for v in (main.get("volumes") or []) if not _is_bind(str(v))]
    main["image"] = entry["image"]
    if entry.get("bind_mode") == "none":
        # 第三档（stock 官方镜像）：环境与 commit 无关——零注入，原样复用
        main["volumes"] = keep_volumes
        services: dict[str, Any] = {main_service: main}
        services.update(dict(entry.get("secondary_services") or {}))
        compose_out: dict[str, Any] = {"services": services}
        extras = entry.get("compose_extras") or {}
        for optional in ("volumes", "networks"):
            if optional in extras:
                compose_out[optional] = extras[optional]
        return compose_out
    keep_volumes.append(f"{working_path}:{entry['app_dir']}")
    main["volumes"] = keep_volumes
    bootstrap = _bootstrap_command(entry)

    def _as_list(value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return shlex.split(value)
        return [str(item) for item in value]

    orig_entrypoint = _as_list(main.get("entrypoint"))
    orig_command = _as_list(main.get("command"))
    tail = orig_entrypoint if orig_entrypoint else orig_command
    main["entrypoint"] = [
        "sh",
        "-c",
        f'{bootstrap}; exec "$@"',
        "--",
        *tail,
    ]
    if not orig_entrypoint:
        main["command"] = []
    services: dict[str, Any] = {main_service: main}
    services.update(dict(entry.get("secondary_services") or {}))
    compose: dict[str, Any] = {"services": services}
    extras = entry.get("compose_extras") or {}
    for optional in ("volumes", "networks"):
        # 顶层声明原样带回：服务级 named volume 必须有顶层定义
        if optional in extras:
            compose[optional] = extras[optional]
    return compose


def _host_side_of(published: Any) -> int | None:
    """解析单条 compose ports 表达式的宿主侧端口。

    返回 None 表示无宿主映射（纯容器侧声明，无需隔离）；返回 _HOST_PORT_REWRITE_IMPOSSIBLE
    表示不可改写（区间/不可解析/host 发布）。
    """

    if isinstance(published, dict):
        # 长语法：{published, target, protocol, mode}；mode=host 是宿主网络发布
        if str(published.get("mode", "")) == "host":
            return _HOST_PORT_REWRITE_IMPOSSIBLE
        published = published.get("published")
        if published is None:
            return None
    text = str(published).strip()
    if not text:
        return None
    if "-" in text:  # 端口区间：改写需分配同尺寸连续段，本批不存在，防御回落
        return _HOST_PORT_REWRITE_IMPOSSIBLE
    try:
        return int(text)
    except ValueError:
        return _HOST_PORT_REWRITE_IMPOSSIBLE


def _split_port_expr(text: str) -> list[str] | None:
    """把短语法 ports 表达式按 ':' 分段；IPv6 括号先折叠；裸 IPv6 返回 None。

    "[::1]:5679:5678" 折叠为 "[]:5679:5678" 后分段；"fd00::1:5679:5678" 无法折叠 →
    None（交由调用方按不可改写处理）。
    """

    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return None
        return ("[v6]" + text[end + 1 :]).split(":")
    segments = text.split(":")
    if len(segments) > 3:
        return None
    return segments


def _host_port_of_entry(entry_expr: Any) -> int | None:
    """解析短语法 ports 字符串的宿主侧端口。

    支持 "host:cont"、"host:cont/proto"、"ip:host:cont"、"[ipv6]:host:cont"；单段（"5678"）无宿主
    映射返回 None；区间/裸 IPv6 返回不可改写哨兵。
    """

    segments = _split_port_expr(str(entry_expr).strip())
    if segments is None:
        return _HOST_PORT_REWRITE_IMPOSSIBLE
    if len(segments) == 1:
        return None  # 纯容器端口或 "port/proto"：无宿主映射
    return _host_side_of(segments[1] if len(segments) >= 3 else segments[0])


def _rewrite_entry_host(entry_expr: str, port_map: dict[int, int]) -> str | None:
    """把单条短语法 ports 的宿主侧替换为映射端口；不可改写返回 None。"""

    text = entry_expr.strip()
    prefix = ""
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return None
        prefix, text = text[: end + 1], f"[v6]{text[end + 1 :]}"
    segments = text.split(":")
    if len(segments) > 4:
        return None
    host_index = 2 if prefix else (1 if len(segments) >= 3 else 0)
    old = _host_side_of(segments[host_index])
    if old is None or old == _HOST_PORT_REWRITE_IMPOSSIBLE:
        return None
    if old not in port_map:
        return None
    segments[host_index] = str(port_map[old])
    rewritten = ":".join(segments)
    return rewritten.replace("[v6]", prefix, 1) if prefix else rewritten


def _rewrite_services_ports(
    services: dict[str, Any], port_map: dict[int, int]
) -> dict[str, Any] | None:
    """对 compose services 的 ports 逐条改写宿主侧；任何不可改写返回 None。

    容器侧与 proto 修饰原样保留；无宿主映射的条目原样透传。
    """

    rewritten: dict[str, Any] = {}
    for name, service in services.items():
        if not isinstance(service, dict):
            rewritten[name] = service
            continue
        clone = dict(service)
        ports = service.get("ports")
        if ports:
            new_ports: list[Any] = []
            for item in ports:
                if isinstance(item, dict):
                    side = _host_side_of(item)
                    if side is None:
                        new_ports.append(item)
                        continue
                    if side == _HOST_PORT_REWRITE_IMPOSSIBLE or side not in port_map:
                        return None
                    clone_item = dict(item)
                    clone_item["published"] = port_map[side]
                    new_ports.append(clone_item)
                    continue
                new_expr = _rewrite_entry_host(str(item), port_map)
                if new_expr is None:
                    if _host_port_of_entry(str(item)) is None:
                        new_ports.append(item)  # 无宿主映射：原样透传
                        continue
                    return None  # 有宿主映射但改写失败
                new_ports.append(new_expr)
            clone["ports"] = new_ports
        rewritten[name] = clone
    return rewritten


def _rewrite_access_info(access_info: Any, port_map: dict[int, int]) -> Any:
    """把 access_info 的 ports/base_url/文本中的宿主端口替换为映射端口。

    poc 与健康检查都消费本结构（宿主视角），必须与 compose 改写严格同步。文本替换仅针对 localhost/127.0.0.1/0.0.0.0
    前缀的端口（保守替换）；无主机上下文的裸端口提及保持原样——消费方以 ports/base_url 为准。
    """

    if access_info is None:
        return None

    def _sub_text(text: str) -> str:
        for old, new in port_map.items():
            text = re.sub(
                _LOCAL_HOST_PATTERN + rf"{old}(?![0-9])",
                str(new),
                text,
            )
        return text

    def _walk(value: Any) -> Any:
        if isinstance(value, str):
            return _sub_text(value)
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, int):
            return port_map.get(value, value)
        if isinstance(value, list):
            return [_walk(item) for item in value]
        if isinstance(value, dict):
            return {key: _walk(item) for key, item in value.items()}
        return value

    return _walk(access_info)


def isolate_host_ports(
    compose: dict[str, Any],
    access_info: Any,
    owner: str,
) -> tuple[dict[str, Any], Any] | None:
    """方案 A 端口隔离：为 compose 的宿主端口分配互斥新端口并整体改写。

    返回 (改写后 compose, 改写后 access_info)；compose 无宿主端口映射时 原样返回（exec 模式零开销）；host
    network/区间等不可隔离返回 None（调用方回落，如快路径回落 agent 构建）。
    """

    services = compose.get("services") or {}
    for service in services.values():
        if isinstance(service, dict) and str(service.get("network_mode", "")) == "host":
            return None
    host_ports: set[int] = set()
    for service in services.values():
        ports = service.get("ports") if isinstance(service, dict) else None
        for item in ports or []:
            side = _host_side_of(item) if isinstance(item, dict) else _host_port_of_entry(str(item))
            if side == _HOST_PORT_REWRITE_IMPOSSIBLE:
                return None
            if side is not None:
                host_ports.add(side)
    if not host_ports:
        return compose, access_info
    allocated = port_allocator.allocate_ports(owner, len(host_ports))
    port_map = dict(zip(sorted(host_ports), allocated))
    new_services = _rewrite_services_ports(services, port_map)
    if new_services is None:
        port_allocator.release_ports(owner)
        return None
    new_compose = dict(compose)
    new_compose["services"] = new_services
    return new_compose, _rewrite_access_info(access_info, port_map)


def port_owner_for(working_path: Path) -> str:
    """由实验工作副本路径派生稳定唯一的分配器 owner 标识。"""

    digest = hashlib.sha1(str(working_path).encode("utf-8")).hexdigest()[:16]
    return f"build-cache:{digest}"


def _compose_cmd(compose_path: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "compose", "-f", str(compose_path), *args],
        capture_output=True,
        text=True,
        timeout=_COMPOSE_UP_TIMEOUT,
        check=False,
        cwd=str(compose_path.parent.parent),
    )


def _tcp_probe(port: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5):
                return True
        except OSError:
            time.sleep(HEALTH_POLL_INTERVAL)
    return False


def _container_state(compose_path: Path, service: str) -> str:
    proc = subprocess.run(
        ["docker", "compose", "-f", str(compose_path), "ps", "-q", service],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    cid = proc.stdout.strip()
    if not cid:
        return "missing"
    inspect = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Status}}", cid],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return inspect.stdout.strip() or "unknown"


def _health_check(compose_path: Path, entry: dict[str, Any]) -> tuple[bool, str]:
    """L1 健康检查：主服务 running +（Web：端口可连 / library：exec 探活）。"""

    main = entry["main_service"]
    deadline = time.monotonic() + HEALTH_TIMEOUT_SECONDS
    state = "missing"
    while time.monotonic() < deadline:
        state = _container_state(compose_path, main)
        if state == "running":
            break
        time.sleep(HEALTH_POLL_INTERVAL)
    if state != "running":
        return False, f"主服务未 running（state={state}）"
    ports = (entry.get("access_info") or {}).get("ports") or []
    if ports:
        if _tcp_probe(int(ports[0]), HEALTH_TIMEOUT_SECONDS):
            return True, f"running+port {ports[0]} 可连"
        return False, f"端口 {ports[0]} 未就绪"
    probe = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(compose_path),
            "exec",
            "-T",
            main,
            "sh",
            "-c",
            "true",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if probe.returncode == 0:
        return True, "running+exec 探活通过（library 模式）"
    return False, f"exec 探活失败: {probe.stderr.strip()[:200]}"


async def try_cached_build(
    manifest_path: str,
    target_path: Path,
    working_path: Path,
) -> CacheAttempt:
    """快路径入口：manifest 命中且全链路成功返回 ok=True（build_results）。"""

    started = time.monotonic()
    manifest = load_manifest(manifest_path)
    if manifest is None:
        return CacheAttempt(False, "manifest 不可读")
    entries = manifest.get("repos") or {}
    repo_key = repo_key_from_target(target_path)
    if repo_key is None:
        return CacheAttempt(False, "目标无 git remote，无法定位 repo key")
    entry = entries.get(repo_key)
    if entry is None:
        return CacheAttempt(False, f"repo 无缓存条目: {repo_key}")
    drift = check_lockfiles(working_path, entry)
    if drift:
        return CacheAttempt(False, drift)
    if shutil.which("docker") is None:
        return CacheAttempt(False, "docker 不可用")

    import yaml

    compose = render_compose(entry, working_path)
    # ── 方案 A：同仓并发端口隔离 ──
    # 仅当 compose 声明宿主端口映射时介入；exec 模式（无端口）原样返回，
    # host network/区间语法返回 None → 回落 agent 构建（不破坏现状）。
    owner = port_owner_for(working_path)
    isolated = isolate_host_ports(compose, entry.get("access_info"), owner)
    if isolated is None:
        return CacheAttempt(
            False,
            "compose 含不可隔离的宿主端口（host network/区间），回落 agent 构建",
            elapsed_seconds=time.monotonic() - started,
        )
    compose, access_info = isolated
    entry_for_checks = {**entry, "access_info": access_info}
    build_dir = working_path / "tasks" / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    compose_path = build_dir / "docker-compose.yml"
    compose_path.write_text(
        yaml.safe_dump(compose, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )
    up = await asyncio.to_thread(_compose_cmd, compose_path, "up", "-d")
    if up.returncode != 0:
        port_allocator.release_ports(owner)
        return CacheAttempt(
            False,
            f"compose up 失败: {up.stderr.strip()[:200]}",
            elapsed_seconds=time.monotonic() - started,
        )
    healthy, detail = await asyncio.to_thread(_health_check, compose_path, entry_for_checks)
    elapsed = time.monotonic() - started
    if not healthy:
        await asyncio.to_thread(_compose_cmd, compose_path, "down", "--volumes", "--remove-orphans")
        port_allocator.release_ports(owner)
        return CacheAttempt(False, f"健康检查未过: {detail}", elapsed_seconds=elapsed)
    result = {
        "status": "ready",
        "docker_compose_path": "tasks/build/docker-compose.yml",
        "project_type": entry.get("project_type", "unknown"),
        "verification_levels_passed": ["L1"],
        "access_info": access_info,
        "evidence": {
            "startup_logs": f"[cached image {entry.get('image', '')}] compose up 成功",
            "health_check": detail,
            "container_status": "running",
            "run_user": (entry.get("compose_main") or {}).get("user", ""),
            "screenshots": [],
        },
        "failed_reason": None,
        "image_cache": {
            "image": entry.get("image", ""),
            "base_commit": entry.get("base_commit", ""),
            "provenance": "cached_image",
        },
    }
    return CacheAttempt(
        True,
        detail,
        result=result,
        elapsed_seconds=elapsed,
        image=entry.get("image", ""),
    )
