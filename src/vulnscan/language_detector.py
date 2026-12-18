"""Multi-language project detection and tool-chain routing.

Detects the primary programming language of a repository by inspecting well-known
manifest / configuration files, then maps the language to the recommended tool-chain
and file-extension conventions used by the scanner.
"""

from __future__ import annotations

from pathlib import Path

from vulnscan.logging_utils import get_logger

logger = get_logger(__name__)

SUPPORTED_LANGUAGES: tuple[str, ...] = (
    "java",
    "javascript",
    "python",
    "php",
    "go",
    "rust",
)

_LANGUAGE_LABELS: dict[str, str] = {
    "java": "Java/JVM",
    "javascript": "JavaScript/TypeScript (Node.js)",
    "python": "Python",
    "php": "PHP",
    "go": "Go",
    "rust": "Rust",
}

_MANIFEST_FILES: dict[str, tuple[str, ...]] = {
    "java": ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle"),
    "javascript": ("package.json", "tsconfig.json", "yarn.lock", "pnpm-lock.yaml"),
    "python": (
        "requirements.txt",
        "setup.py",
        "pyproject.toml",
        "Pipfile",
        "setup.cfg",
        "poetry.lock",
    ),
    "php": ("composer.json", "composer.lock", "artisan"),
    "go": ("go.mod", "go.sum"),
    "rust": ("Cargo.toml", "Cargo.lock"),
}

_SOURCE_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "java": (".java",),
    "javascript": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
    "python": (".py", ".pyw"),
    "php": (".php", ".phtml"),
    "go": (".go",),
    "rust": (".rs",),
}

_DEFAULT_SOURCE_DIRS: dict[str, tuple[str, ...]] = {
    "java": ("src/main/java", "src"),
    "javascript": ("src", "server", "app", "lib", "routes", "api", "apps", "packages", "worker"),
    "python": (".", "src", "app"),
    "php": (".", "src", "public", "app", "lib"),
    "go": (".", "cmd", "internal", "pkg"),
    "rust": ("src",),
}


def detect_language(repo_path: Path) -> str:
    """Return the primary language of *repo_path* by scanning manifest files.

    Falls back to counting source files by extension when no manifest is found.
    """
    repo_path = Path(repo_path)
    found: dict[str, list[str]] = {}
    for lang, manifests in _MANIFEST_FILES.items():
        hits: list[str] = []
        for name in manifests:
            if (repo_path / name).exists():
                hits.append(name)
            else:
                # Check one level deep for multi-project repos (e.g. o2oa/o2server/pom.xml)
                for child in repo_path.iterdir():
                    if child.is_dir() and (child / name).exists():
                        hits.append(f"{child.name}/{name}")
                        break
        if hits:
            found[lang] = hits

    if found:
        # For multi-language projects, prioritize backend manifest over frontend.
        # e.g. PHP project with composer.json should not be misdetected as
        # JavaScript just because a package.json exists for frontend assets.
        if "php" in found and "javascript" in found:
            php_files = any(repo_path.rglob("*.php"))
            if php_files:
                logger.info(
                    "detected language=php manifests=%s (overridden from javascript due to *.php files)",
                    found["php"],
                )
                return "php"
        # Go project with a JavaScript frontend (e.g. filebrowser, Gitea):
        # go.mod at root takes priority over frontend/package.json.
        if "go" in found and "javascript" in found:
            go_root = (repo_path / "go.mod").exists()
            if go_root:
                logger.info(
                    "detected language=go manifests=%s (overridden from javascript due to root go.mod)",
                    found["go"],
                )
                return "go"
        # Python project with a JavaScript frontend : pyproject.toml/requirements.txt at
        # root takes priority over frontend/package.json.
        if "python" in found and "javascript" in found:
            py_root = any((repo_path / m).exists() for m in _MANIFEST_FILES["python"])
            if py_root:
                logger.info(
                    "detected language=python manifests=%s (overridden from javascript due to root python manifest)",
                    found["python"],
                )
                return "python"
        # Prefer java > javascript > python > php > go > rust for deterministic ordering.
        for lang in SUPPORTED_LANGUAGES:
            if lang in found:
                logger.info("detected language=%s manifests=%s", lang, found[lang])
                return lang

    # Fallback: count source files by extension.
    counts: dict[str, int] = {lang: 0 for lang in SUPPORTED_LANGUAGES}
    for path in repo_path.rglob("*"):
        if not path.is_file():
            continue
        if any(part.startswith(".") for part in path.relative_to(repo_path).parts[:-1]):
            continue
        if "node_modules" in path.parts or "vendor" in path.parts:
            continue
        suffix = path.suffix.lower()
        for lang, exts in _SOURCE_EXTENSIONS.items():
            if suffix in exts:
                counts[lang] += 1
                break

    best_lang = max(counts, key=lambda k: counts[k])
    if counts[best_lang] > 0:
        logger.info("detected language=%s by file count=%s", best_lang, counts[best_lang])
        return best_lang

    logger.info("no language detected, defaulting to java")
    return "java"


def detect_manifests(repo_path: Path, language: str) -> list[str]:
    """Return the list of manifest/config files that exist for *language*."""
    repo_path = Path(repo_path)
    return [name for name in _MANIFEST_FILES.get(language, ()) if (repo_path / name).exists()]


def language_label(language: str) -> str:
    """Return a human-readable label for *language*."""
    return _LANGUAGE_LABELS.get(language, language.title())


def source_extensions(language: str) -> tuple[str, ...]:
    """Return the source-file extensions for *language*."""
    return _SOURCE_EXTENSIONS.get(language, ())


def source_directories(language: str) -> tuple[str, ...]:
    """Return the conventional source directories to search for *language*."""
    return _DEFAULT_SOURCE_DIRS.get(language, (".",))


def recommended_tools(language: str) -> list[str]:
    """Return the recommended scanner tool-chain for *language*.

    精简版不包含 Joern：所有语言统一以 codebase-memory-mcp 与内置搜索工具为主。
    """
    if language == "java":
        return ["codebase_memory", "codegraph"]
    if language == "javascript":
        return ["code_search", "eslint"]
    if language == "python":
        return ["code_search", "bandit"]
    if language == "php":
        return ["code_search", "psalm"]
    if language == "go":
        return ["code_search", "gosec"]
    if language == "rust":
        return ["code_search", "cargo-audit"]
    return ["code_search"]
