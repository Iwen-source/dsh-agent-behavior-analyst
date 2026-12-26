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

import scanlib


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

    def test_package_files_exclude_bytecode_and_egg_info(self):
        files = load_package().get("files", [])
        self.assertIn("!**/__pycache__", files)
        self.assertIn("!**/*.pyc", files)
        self.assertIn("!**/*.egg-info", files)
        self.assertIn("!**/*.egg-info/**", files)

    def test_skill_md_excludes_cwd_dot_candidate(self):
        text = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        self.assertNotRegex(text, r'(?m)^\s*"\."(?:;\s*do|,)?\s*$')
        self.assertNotRegex(text, r'(?m)^\s*["\']\.[/\\]', "SKILL.md 定位块不得包含 ./ 或 .\\ 相对目录候选")
        self.assertIn("只允许执行来自上述安装根的扫描器", text)
        formats_doc = (SKILL_DIR / "references" / "supported-formats.md").read_text(encoding="utf-8")
        self.assertNotRegex(formats_doc, r'(?m)^\d+\.\s+`\./', "supported-formats.md 不得把 ./ 相对路径列为自动定位候选")

    def test_root_plugin_json_follows_antigravity_schema(self):
        plugin_json = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertNotIn("skills", plugin_json, "Antigravity 按目录约定发现技能，不得在根 plugin.json 放未知顶层 skills 字段")
        self.assertTrue((SKILL_DIR / "SKILL.md").is_file(), "skills/dsh-agent-behavior-analyst/SKILL.md 必须存在")

    def test_pyproject_uses_pep639_spdx_license(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(pyproject, r'(?m)^license\s*=\s*"MIT"\s*$')
        self.assertNotIn("License :: OSI Approved", pyproject)

    def test_verify_claims_script_passes(self):
        done = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools" / "verify_claims.py"), "--check-docs"],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("manifest versions (6)", done.stdout)
        self.assertIn("code hygiene", done.stdout)
        self.assertIn("docs version sync", done.stdout)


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

    def test_apply_registers_against_real_dsh_registry_shape(self):
        """按 @deepseek-ai/dsh-skill 的真实 API 形状回归。

        SkillRegistry 只有 registerProvider / register / list / get / snapshot：
        没有 has()，list() 与 get() 都是 async。之前的实现拿 get() 的返回值做
        真值判断，拿到的是 Promise（恒真），于是每次都被判成「已存在」并跳过
        注册 —— 表现为插件装好了、技能却不在会话的技能目录里。
        """
        out = self._run_node(
            "import { apply } from './dsh/index.js'\n"
            "const registered = []\n"
            "const probed = []\n"
            "const registry = {\n"
            "  registerProvider: () => { probed.push('registerProvider') },\n"
            "  register: (s) => { registered.push(s); return () => {} },\n"
            "  list: async () => { probed.push('list'); return [{ name: 'dsh-agent-behavior-analyst', source: 'user' }] },\n"
            "  get: async (n) => { probed.push('get:' + n); return { name: n, source: 'user', content: 'old copy' } },\n"
            "  snapshot: async () => ({ skills: [], complete: true }),\n"
            "}\n"
            "apply({ skills: registry, logger: { warn: () => {}, error: () => {} } })\n"
            "process.stdout.write(JSON.stringify({\n"
            "  count: registered.length,\n"
            "  name: registered[0]?.name,\n"
            "  source: registered[0]?.source,\n"
            "  hasOwnScanner: String(registered[0]?.content || '').includes('scripts/dsh_log_scan.py'),\n"
            "  probed,\n"
            "}))\n"
        )
        self.assertEqual(out["count"], 1, "真实 API 形状下必须注册，不能因为 get() 返回 Promise 就跳过")
        self.assertEqual(out["name"], "dsh-agent-behavior-analyst")
        self.assertEqual(out["source"], "custom")
        self.assertTrue(out["hasOwnScanner"])
        self.assertEqual(out["probed"], [], "注册前不得探测 has/get/list（get 是 async，判断必然出错）")

    def test_same_registry_repeated_apply_registers_once(self):
        out = self._run_node(
            "import { apply } from './dsh/index.js'\n"
            "let calls = 0\n"
            "const warns = []\n"
            "const registry = { register: () => { calls += 1; return () => {} } }\n"
            "const ctx = { skills: registry, logger: { warn: (m) => warns.push(m) } }\n"
            "apply(ctx)\n"
            "apply(ctx)\n"
            "process.stdout.write(JSON.stringify({ calls, warns }))\n"
        )
        self.assertEqual(out["calls"], 1)
        self.assertEqual(len(out["warns"]), 1)
        self.assertIn("跳过重复注册", out["warns"][0])

    def test_register_throwing_error_logs_error_without_raising(self):
        out = self._run_node(
            "import { apply } from './dsh/index.js'\n"
            "const errors = []\n"
            "const warns = []\n"
            "const ctx = {\n"
            "  skills: { register: () => { throw new Error('duplicate skill name') } },\n"
            "  logger: { error: (m) => errors.push(m), warn: (m) => warns.push(m) },\n"
            "}\n"
            "let threw = false\n"
            "try { apply(ctx) } catch { threw = true }\n"
            "process.stdout.write(JSON.stringify({ threw, errors, warns }))\n"
        )
        self.assertFalse(out["threw"])
        self.assertEqual(len(out["errors"]), 1)
        self.assertIn("技能注册失败", out["errors"][0])
        self.assertEqual(len(out["warns"]), 0)

    def test_dispose_calls_disposer_and_allows_reload(self):
        out = self._run_node(
            "import { apply } from './dsh/index.js'\n"
            "let regCount = 0\n"
            "let disposeCount = 0\n"
            "const listeners = []\n"
            "const registry = {\n"
            "  register: () => { regCount += 1; return () => { disposeCount += 1 } },\n"
            "}\n"
            "const ctx = {\n"
            "  skills: registry,\n"
            "  on: (evt, cb) => { if (evt === 'dispose') listeners.push(cb) },\n"
            "  logger: { warn: () => {}, error: () => {} },\n"
            "}\n"
            "apply(ctx)\n"
            "for (const cb of listeners.splice(0)) cb()\n"
            "apply(ctx)\n"
            "process.stdout.write(JSON.stringify({ regCount, disposeCount }))\n"
        )
        self.assertEqual(out["disposeCount"], 1)
        self.assertEqual(out["regCount"], 2)

    def test_frontmatter_single_quoted_multiline_and_newline_path_guard(self):
        out = self._run_node(
            "import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'\n"
            "import { tmpdir } from 'node:os'\n"
            "import { join } from 'node:path'\n"
            "import { loadSkill } from './dsh/index.js'\n"
            "const dir = mkdtempSync(join(tmpdir(), 'dsh-fm-'))\n"
            "try {\n"
            "  writeFileSync(join(dir, 'SKILL.md'), [\n"
            "    '---',\n"
            "    \"name: 'custom-''skill'''\",\n"
            "    'description: >-',\n"
            "    '  first line',\n"
            "    '  second line',\n"
            "    '---',\n"
            "    \"run '${CLAUDE_SKILL_DIR}'\",\n"
            "  ].join('\\n'), 'utf8')\n"
            "  const skill = loadSkill(dir)\n"
            "  process.stdout.write(JSON.stringify({ name: skill.name, desc: skill.description, content: skill.content }))\n"
            "} finally { rmSync(dir, { recursive: true, force: true }) }\n"
        )
        self.assertEqual(out["name"], "custom-'skill'")
        self.assertEqual(out["desc"], "first line second line")
        self.assertNotIn("'${CLAUDE_SKILL_DIR}'", out["content"])


if __name__ == "__main__":
    unittest.main()
