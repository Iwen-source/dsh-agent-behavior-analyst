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
    def _run_node(self, script):
        node = shutil.which("node")
        if not node:
            self.skipTest("需要 node 才能实跑 dsh/index.js")
        done = subprocess.run([node, "--input-type=module", "-e", script], cwd=str(ROOT),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
                              encoding="utf-8", errors="replace")
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_apply_registers_skill_from_skill_md(self):
        out = self._run_node(
            "import { apply } from './dsh/index.js'\n"
            "const got = []\n"
            "apply({ skills: { register: (s) => { got.push(s); return () => {} } } })\n"
            "const missingErrors = []\n"
            "const missingWarns = []\n"
            "apply({ logger: { error: (m) => missingErrors.push(m), warn: (m) => missingWarns.push(m) } })\n"
            "process.stdout.write(JSON.stringify({ got, missingErrors, missingWarns }))\n"
        )
        self.assertEqual(len(out["got"]), 1)
        skill = out["got"][0]
        self.assertEqual(skill["name"], "dsh-agent-behavior-analyst")
        self.assertFalse(skill["content"].lstrip().startswith("---"), "frontmatter 必须被剥掉")
        self.assertNotIn("'${CLAUDE_SKILL_DIR}'", skill["content"], "技能目录占位符必须被替换成真实路径")
        self.assertIn("scripts/dsh_log_scan.py", skill["content"])
        self.assertEqual(len(out["missingErrors"]), 1)
        self.assertEqual(len(out["missingWarns"]), 0)
        self.assertIn("技能未注册，请检查 DSH 版本", out["missingErrors"][0])

    def test_same_ctx_repeated_apply_skips_duplicate_registration(self):
        out = self._run_node(
            "import { apply } from './dsh/index.js'\n"
            "let calls = 0\n"
            "const warns = []\n"
            "const ctx = {\n"
            "  skills: { register: () => { calls += 1 } },\n"
            "  logger: { warn: (m) => warns.push(m) },\n"
            "}\n"
            "apply(ctx)\n"
            "apply(ctx)\n"
            "process.stdout.write(JSON.stringify({ calls, warns }))\n"
        )
        self.assertEqual(out["calls"], 1)
        self.assertEqual(len(out["warns"]), 1)
        self.assertIn("跳过重复注册", out["warns"][0])

    def test_external_same_name_skill_is_overwritten_with_warning(self):
        out = self._run_node(
            "import { apply } from './dsh/index.js'\n"
            "const store = new Map([['dsh-agent-behavior-analyst', { name: 'dsh-agent-behavior-analyst', source: 'manual-old' }]])\n"
            "let registerCalls = 0\n"
            "let deleteCalls = 0\n"
            "const warns = []\n"
            "const ctx = {\n"
            "  skills: {\n"
            "    has: (k) => store.has(k),\n"
            "    get: (k) => store.get(k),\n"
            "    delete: (k) => { deleteCalls += 1; return store.delete(k) },\n"
            "    register: (s) => { registerCalls += 1; store.set(s.name, s) },\n"
            "  },\n"
            "  logger: { warn: (m) => warns.push(m) },\n"
            "}\n"
            "apply(ctx)\n"
            "const finalSkill = store.get('dsh-agent-behavior-analyst')\n"
            "process.stdout.write(JSON.stringify({\n"
            "  registerCalls, deleteCalls, warns,\n"
            "  finalSource: finalSkill?.source,\n"
            "  hasScannerRef: String(finalSkill?.content || '').includes('scripts/dsh_log_scan.py'),\n"
            "}))\n"
        )
        self.assertEqual(out["registerCalls"], 1)
        self.assertEqual(out["deleteCalls"], 1)
        self.assertEqual(len(out["warns"]), 1)
        self.assertIn("覆盖", out["warns"][0])
        self.assertEqual(out["finalSource"], "custom")
        self.assertTrue(out["hasScannerRef"])

    def test_has_only_registry_overwrites_external_same_name_skill(self):
        out = self._run_node(
            "import { apply } from './dsh/index.js'\n"
            "const store = { 'dsh-agent-behavior-analyst': { name: 'dsh-agent-behavior-analyst', source: 'manual-old' } }\n"
            "let registerCalls = 0\n"
            "const warns = []\n"
            "const ctx = {\n"
            "  skills: {\n"
            "    has: (k) => Object.prototype.hasOwnProperty.call(store, k),\n"
            "    register: (s) => { registerCalls += 1; store[s.name] = s },\n"
            "  },\n"
            "  logger: { warn: (m) => warns.push(m) },\n"
            "}\n"
            "apply(ctx)\n"
            "const finalSkill = store['dsh-agent-behavior-analyst']\n"
            "process.stdout.write(JSON.stringify({\n"
            "  registerCalls, warns, finalSource: finalSkill?.source,\n"
            "  hasScannerRef: String(finalSkill?.content || '').includes('scripts/dsh_log_scan.py'),\n"
            "}))\n"
        )
        self.assertEqual(out["registerCalls"], 1)
        self.assertEqual(len(out["warns"]), 1)
        self.assertIn("覆盖", out["warns"][0])
        self.assertEqual(out["finalSource"], "custom")
        self.assertTrue(out["hasScannerRef"])

    def test_register_throwing_error_logs_error_without_raising(self):
        out = self._run_node(
            "import { apply } from './dsh/index.js'\n"
            "const errors = []\n"
            "const warns = []\n"
            "const ctx = {\n"
            "  skills: {\n"
            "    has: () => true,\n"
            "    register: () => { throw new Error('duplicate skill name') },\n"
            "  },\n"
            "  logger: { error: (m) => errors.push(m), warn: (m) => warns.push(m) },\n"
            "}\n"
            "let threw = false\n"
            "try { apply(ctx) } catch { threw = true }\n"
            "process.stdout.write(JSON.stringify({ threw, errors, warns }))\n"
        )
        self.assertFalse(out["threw"])
        self.assertEqual(len(out["errors"]), 1)
        self.assertIn("无法覆盖", out["errors"][0])
        self.assertEqual(len(out["warns"]), 0)

    def test_probing_methods_throwing_do_not_block_registration(self):
        out = self._run_node(
            "import { apply } from './dsh/index.js'\n"
            "const results = {}\n"
            "for (const method of ['has', 'get', 'list']) {\n"
            "  const registered = []\n"
            "  const skills = {\n"
            "    [method]: () => { throw new Error(method + ' failed') },\n"
            "    register: (s) => registered.push(s.name),\n"
            "  }\n"
            "  let threw = false\n"
            "  try { apply({ skills, logger: { warn: () => {}, error: () => {} } }) } catch { threw = true }\n"
            "  results[method] = { threw, registered }\n"
            "}\n"
            "process.stdout.write(JSON.stringify(results))\n"
        )
        for method in ("has", "get", "list"):
            with self.subTest(method=method):
                self.assertFalse(out[method]["threw"])
                self.assertEqual(out[method]["registered"], ["dsh-agent-behavior-analyst"])


if __name__ == "__main__":
    unittest.main()
