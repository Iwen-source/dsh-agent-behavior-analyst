"""DSH 插件包清单的回归守卫。

DeepSeek Harness 的插件安装器要求包根的 package.json 声明 `dsh.bundle`（组合包），
否则报“这个包没有声明组合包，不能作为插件管理”。这里锁住三件事：
1. package.json 的 dsh.bundle / 入口文件 / 补丁文件都真实存在；
2. 包版本与 scanlib、pyproject 保持一致，避免发版时漏改；
3. dsh/index.js 能把 SKILL.md 注册成技能（有 node 时才实跑）。
"""
import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "skills" / "dsh-agent-behavior-analyst"
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import scanlib  # noqa: E402


def load_package():
    return json.loads((ROOT / "package.json").read_text(encoding="utf-8"))


class DshPluginManifestTests(unittest.TestCase):
    def test_package_declares_dsh_bundle(self):
        pkg = load_package()
        bundle = (pkg.get("dsh") or {}).get("bundle") or {}
        patch = bundle.get("patch")
        self.assertTrue(patch, "package.json 缺少 dsh.bundle.patch，DSH 会拒绝安装")
        self.assertTrue((ROOT / patch).is_file(), "dsh.bundle.patch 指向的文件不存在：%s" % patch)

    def test_entry_and_patch_agree_on_plugin_id(self):
        pkg = load_package()
        self.assertTrue((ROOT / pkg["main"]).is_file())
        patch_text = (ROOT / "cordis.patch.yml").read_text(encoding="utf-8")
        ids = re.findall(r"^\s*-?\s*id:\s*(\S+)\s*$", patch_text, re.M)
        self.assertEqual(ids, [pkg["name"]], "补丁里的插件 id 必须唯一且等于包名")
        self.assertIn("dsh-plugin", pkg.get("keywords", []), "缺少 dsh-plugin 关键字会被插件市场漏收")

    def test_versions_stay_in_sync(self):
        pkg = load_package()
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        py_version = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M).group(1)
        plugin_json = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        claude_plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        marketplace = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(pkg["version"], scanlib.__version__)
        self.assertEqual(pkg["version"], py_version)
        self.assertEqual(pkg["version"], plugin_json["version"])
        self.assertEqual(pkg["version"], claude_plugin["version"])
        self.assertEqual(pkg["version"], marketplace["metadata"]["version"])
        self.assertTrue(marketplace.get("plugins"), ".claude-plugin/marketplace.json 缺少 plugins 列表")
        for entry in marketplace["plugins"]:
            self.assertEqual(pkg["version"], entry["version"])

    def test_package_files_exclude_bytecode(self):
        files = load_package().get("files", [])
        self.assertIn("!**/__pycache__", files)
        self.assertIn("!**/*.pyc", files)

    def test_skill_md_excludes_cwd_dot_candidate(self):
        text = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        self.assertNotRegex(text, r'(?m)^\s*"\."(?:;\s*do|,)?\s*$')
        self.assertIn("只允许执行来自上述安装根的扫描器", text)

    def test_root_plugin_json_declares_skills(self):
        plugin_json = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin_json.get("skills"), ["./skills/dsh-agent-behavior-analyst"])


class DshPluginRuntimeTests(unittest.TestCase):
    SCRIPT = (
        "import { apply } from './dsh/index.js'\n"
        "const got = []\n"
        "const dupWarn = []\n"
        "const registry = { register: (s) => { got.push(s); return () => {} } }\n"
        "apply({ skills: registry, logger: { warn: (m) => dupWarn.push(m) } })\n"
        "apply({ skills: registry, logger: { warn: (m) => dupWarn.push(m) } })\n"
        "const preExistingCalls = []\n"
        "const preExistingWarn = []\n"
        "apply({\n"
        "  skills: { has: () => true, register: (s) => preExistingCalls.push(s) },\n"
        "  logger: { warn: (m) => preExistingWarn.push(m) },\n"
        "})\n"
        "const missingErrors = []\n"
        "const missingWarns = []\n"
        "apply({ logger: { error: (m) => missingErrors.push(m), warn: (m) => missingWarns.push(m) } })\n"
        "process.stdout.write(JSON.stringify({\n"
        "  got, dupWarn, preExistingCalls, preExistingWarn, missingErrors, missingWarns\n"
        "}))\n"
    )

    def test_apply_registers_skill_from_skill_md(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("需要 node 才能实跑 dsh/index.js")
        done = subprocess.run([node, "--input-type=module", "-e", self.SCRIPT], cwd=str(ROOT),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
                              encoding="utf-8", errors="replace")
        self.assertEqual(done.returncode, 0, done.stderr)
        out = json.loads(done.stdout)
        self.assertEqual(len(out["got"]), 1)
        skill = out["got"][0]
        self.assertEqual(skill["name"], "dsh-agent-behavior-analyst")
        self.assertFalse(skill["content"].lstrip().startswith("---"), "frontmatter 必须被剥掉")
        self.assertNotIn("'${CLAUDE_SKILL_DIR}'", skill["content"], "技能目录占位符必须被替换成真实路径")
        self.assertIn("scripts/dsh_log_scan.py", skill["content"])
        # 幂等保护：重复注册跳过并 warn
        self.assertEqual(len(out["dupWarn"]), 1)
        self.assertIn("已存在", out["dupWarn"][0])
        self.assertEqual(len(out["preExistingCalls"]), 0)
        self.assertEqual(len(out["preExistingWarn"]), 1)
        # 无 skills 注册表：必须 error 级别并明确提示未注册，文案与重复注册不同
        self.assertEqual(len(out["missingErrors"]), 1)
        self.assertEqual(len(out["missingWarns"]), 0)
        self.assertIn("技能未注册，请检查 DSH 版本", out["missingErrors"][0])
        self.assertNotEqual(out["missingErrors"][0], out["dupWarn"][0])


if __name__ == "__main__":
    unittest.main()
