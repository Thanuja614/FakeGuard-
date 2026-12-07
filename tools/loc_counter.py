"""Verified source-code Lines of Code (LOC) counter for FakeGuard.

Excludes virtual environments, node_modules, build artifacts, git metadata,
and generated caches. Reports physical lines, code lines (excluding blank lines
and single-line comments), and per-language breakdown.
"""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".vite",
    "uploads",
    "evidence_vault",
    "models_store",
    "htmlcov",
    "logs",
}

LANGUAGE_MAP = {
    ".py": "Python",
    ".ts": "TypeScript",
    ".tsx": "TypeScript React",
    ".js": "JavaScript",
    ".jsx": "JavaScript React",
    ".css": "CSS",
    ".html": "HTML",
    ".sql": "SQL",
    ".sh": "Shell",
    ".ps1": "PowerShell",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".md": "Markdown",
    ".toml": "TOML",
    ".ini": "INI",
}

CODE_EXTENSIONS = {".py", ".ts", ".tsx", ".js", ".jsx", ".css", ".html", ".sql", ".sh", ".ps1"}


@dataclass
class LanguageStats:
    files: int = 0
    total_lines: int = 0
    non_blank_lines: int = 0
    code_lines: int = 0


def is_comment_only(line: str, ext: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if ext in {".py", ".sh", ".ps1", ".yml", ".yaml", ".toml", ".ini"}:
        return stripped.startswith("#")
    if ext in {".ts", ".tsx", ".js", ".jsx"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    if ext in {".css"}:
        return stripped.startswith("/*") or stripped.startswith("*")
    if ext in {".sql"}:
        return stripped.startswith("--")
    if ext in {".html"}:
        return stripped.startswith("<!--")
    return False


def count_repository(root: Path, include_docs: bool = False) -> dict:
    by_language: dict[str, LanguageStats] = {}
    totals = LanguageStats()

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for filename in filenames:
            path = Path(dirpath) / filename
            if filename in {"package-lock.json", "pnpm-lock.yaml"}:
                continue
            ext = path.suffix.lower()
            if ext not in LANGUAGE_MAP:
                continue
            if not include_docs and ext not in CODE_EXTENSIONS:
                continue

            lang = LANGUAGE_MAP[ext]
            stats = by_language.setdefault(lang, LanguageStats())
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            lines = content.splitlines()
            stats.files += 1
            totals.files += 1
            for line in lines:
                stats.total_lines += 1
                totals.total_lines += 1
                if line.strip():
                    stats.non_blank_lines += 1
                    totals.non_blank_lines += 1
                    if not is_comment_only(line, ext):
                        stats.code_lines += 1
                        totals.code_lines += 1

    return {
        "root": str(root.resolve()),
        "include_docs_and_configs": include_docs,
        "totals": asdict(totals),
        "by_language": {k: asdict(v) for k, v in sorted(by_language.items())},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Count verified source-code LOC in FakeGuard.")
    parser.add_argument("--root", default=".", help="Repository root path")
    parser.add_argument("--include-docs", action="store_true", help="Include Markdown/JSON/YAML/TOML")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    result = count_repository(Path(args.root), include_docs=args.include_docs)
    if args.json:
        print(json.dumps(result, indent=2))
        return

    print(f"FakeGuard LOC Report ({result['root']})")
    print("-" * 72)
    print(f"{'Language':<20} {'Files':>8} {'Total':>10} {'Non-Blank':>12} {'Code':>10}")
    print("-" * 72)
    for lang, data in result["by_language"].items():
        print(
            f"{lang:<20} {data['files']:>8} {data['total_lines']:>10} "
            f"{data['non_blank_lines']:>12} {data['code_lines']:>10}"
        )
    print("-" * 72)
    t = result["totals"]
    print(
        f"{'TOTAL':<20} {t['files']:>8} {t['total_lines']:>10} "
        f"{t['non_blank_lines']:>12} {t['code_lines']:>10}"
    )


if __name__ == "__main__":
    main()
