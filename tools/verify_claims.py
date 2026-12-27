#!/usr/bin/env python3
"""verify_claims —— 自动核对清单版本、阈值键集、规则数量与源码卫生（G5 门禁）。

纯 Python 标准库实现，零第三方依赖：
    python -B tools/verify_claims.py               # 代码与清单强校验
    python -B tools/verify_claims.py --check-docs  # 额外核对 README / CHANGELOG 版本号
"""
from __future__ import annotations

import argparse
import ast
import io
import json
import re
import sys
import tokenize
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "skills" / "dsh-agent-behavior-analyst"
SCRIPTS_DIR = SKILL_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import scanlib  # noqa: E402
from scanlib import rules  # noqa: E402

TODO_RE = re.compile(r"\b(TODO|FIXME)\b")
JS_COMMENT_RE = re.compile(r"(//[^\n]*|/\*.*?\*/)", re.S)


def _load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def check_manifest_versions() -> tuple[str, list[str]]:
    errors: list[str] = []
    pkg_ver = _load_json(ROOT / "package.json").get("version", "")
    py_text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    py_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', py_text)
    py_ver = py_match.group(1) if py_match else ""
    plugin_ver = _load_json(ROOT / "plugin.json").get("version", "")
    claude_ver = _load_json(ROOT / ".claude-plugin" / "plugin.json").get("version", "")
    market = _load_json(ROOT / ".claude-plugin" / "marketplace.json")
    market_meta_ver = (market.get("metadata") or {}).get("version", "")
    init_ver = scanlib.__version__

    versions = {
        "package.json": pkg_ver,
        "pyproject.toml": py_ver,
        "plugin.json": plugin_ver,
        ".claude-plugin/plugin.json": claude_ver,
        ".claude-plugin/marketplace.json:metadata": market_meta_ver,
        "scanlib/__init__.py": init_ver,
    }
    for idx, entry in enumerate(market.get("plugins") or []):
        versions[f".claude-plugin/marketplace.json:plugins[{idx}]"] = entry.get("version", "")

    unique = {v for v in versions.values() if v}
    if len(unique) != 1 or any(not v for v in versions.values()):
        errors.append(f"清单版本号不一致：{versions}")
    return pkg_ver, errors


def check_thresholds() -> list[str]:
    th_path = SKILL_DIR / "examples" / "thresholds.json"
    raw = _load_json(th_path)
    example_keys = {k for k in raw if not k.startswith("_")}
    default_keys = set(rules.DEFAULTS.keys())
    errors: list[str] = []
    missing = sorted(default_keys - example_keys)
    extra = sorted(example_keys - default_keys)
    if missing:
        errors.append(f"examples/thresholds.json 缺少 DEFAULTS 键：{missing}")
    if extra:
        errors.append(f"examples/thresholds.json 存在多余键：{extra}")
    return errors


def check_rules() -> list[str]:
    errors: list[str] = []
    expected_ids = [f"R{i:02d}" for i in range(1, 21)]
    if len(rules.RULES) != 20:
        errors.append(f"rules.RULES 数量应为 20，实际 {len(rules.RULES)}")
    actual_ids = list(rules.RULE_IDS)
    if actual_ids != expected_ids:
        errors.append(f"rules.RULE_IDS 应为 R01-R20，实际 {actual_ids}")
    return errors


def _catches_broad_exception(exc_type: ast.expr) -> bool:
    if isinstance(exc_type, ast.Name):
        return exc_type.id in ("Exception", "BaseException")
    if isinstance(exc_type, ast.Tuple):
        return any(_catches_broad_exception(elt) for elt in exc_type.elts)
    return False


def _scan_py_file(path: Path) -> list[str]:
    errors: list[str] = []
    rel = path.relative_to(ROOT).as_posix()
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=rel)
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                errors.append(f"{rel}:{node.lineno} 禁止裸 except:")
            elif _catches_broad_exception(node.type) and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                errors.append(f"{rel}:{node.lineno} 禁止宽泛 except Exception: pass")
        elif isinstance(node, ast.Name) and node.id == "NotImplementedError":
            errors.append(f"{rel}:{node.lineno} 禁止残留 NotImplementedError")
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.COMMENT and TODO_RE.search(tok.string):
            errors.append(f"{rel}:{tok.start[0]} 注释含禁止标记：{tok.string.strip()}")
    return errors


def check_code_hygiene() -> list[str]:
    errors: list[str] = []
    py_files = sorted(SCRIPTS_DIR.rglob("*.py")) + sorted((ROOT / "tools").glob("*.py"))
    for path in py_files:
        errors.extend(_scan_py_file(path))
    for path in sorted((ROOT / "dsh").glob("*.js")):
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        for m in JS_COMMENT_RE.finditer(text):
            if TODO_RE.search(m.group(0)):
                line_no = text.count("\n", 0, m.start()) + 1
                errors.append(f"{rel}:{line_no} 注释含禁止标记")
    return errors


def check_docs(version: str) -> list[str]:
    errors: list[str] = []
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    cl_match = re.search(r"(?m)^##\s+v?(\d+\.\d+\.\d+)", changelog)
    if not cl_match or cl_match.group(1) != version:
        got = cl_match.group(1) if cl_match else "<missing>"
        errors.append(f"CHANGELOG.md 顶节版本 ({got}) 与清单版本 ({version}) 不一致")

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    head = "\n".join(readme.splitlines()[:10])
    if f"v{version}" not in head:
        errors.append(f"README.md 顶部未包含当前版本 v{version}")
    ver_outs = re.findall(r"dsh-log-scan\s+(\d+\.\d+\.\d+)", readme)
    stale = [v for v in ver_outs if v != version]
    if stale:
        errors.append(f"README.md 存在过时 CLI 版本输出：{stale}（期望 {version}）")

    # L-01: README test counts drifted once already (336 claimed vs 371
    # actual) because nothing checked them. Count via discover (skipped
    # tests included, matching the "Ran N tests" line) and compare.
    suite = unittest.TestLoader().discover(str(ROOT / "tests"))
    actual_tests = suite.countTestCases()
    actual_modules = len(list((ROOT / "tests").glob("test_*.py")))
    badge = re.search(r"Tests-(\d+)%20Cases", readme)
    if not badge or int(badge.group(1)) != actual_tests:
        got = badge.group(1) if badge else "<missing>"
        errors.append(f"README.md Tests 徽章计数 ({got}) 与实际测试数 ({actual_tests}) 不一致")
    counts_line = re.search(r"(\d+) 个测试模块共 (\d+) 条", readme)
    if (not counts_line or int(counts_line.group(1)) != actual_modules
            or int(counts_line.group(2)) != actual_tests):
        got = counts_line.group(0) if counts_line else "<missing>"
        errors.append(
            f"README.md 测试计数行 ({got}) 与实际 "
            f"({actual_modules} 个测试模块共 {actual_tests} 条) 不一致")

    security_path = ROOT / "SECURITY.md"
    if not security_path.is_file():
        errors.append("缺少 SECURITY.md 安全策略文档")
    else:
        security = security_path.read_text(encoding="utf-8")
        for placeholder in ("Use this section to tell people", "Use this section to tell", "| 5.1.x"):
            if placeholder in security:
                errors.append(f"SECURITY.md 仍残留 GitHub 默认占位模板文本：{placeholder!r}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="核对清单版本、阈值键集、规则数与代码卫生")
    parser.add_argument("--check-docs", action="store_true", help="同时核对 README.md / CHANGELOG.md 版本号")
    args = parser.parse_args(argv)

    version, ver_errs = check_manifest_versions()
    checks = [
        ("manifest versions (6)", ver_errs),
        ("thresholds == DEFAULTS", check_thresholds()),
        ("rules count == 20 (R01-R20)", check_rules()),
        ("code hygiene", check_code_hygiene()),
    ]
    if args.check_docs:
        checks.append(("docs version sync", check_docs(version)))

    failed = False
    for label, errs in checks:
        status = "PASS" if not errs else "FAIL"
        print(f"{label:<30} {status}")
        for err in errs:
            failed = True
            print(f"  - {err}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
