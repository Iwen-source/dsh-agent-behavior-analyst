// DeepSeek Harness (dsh) plugin adapter for the dsh-agent-behavior-analyst skill.
//
// Mounted through the package.json `dsh.bundle` manifest (cordis.patch.yml).
// It registers skills/dsh-agent-behavior-analyst/SKILL.md as a DSH skill so the
// package installs through `dsh plugin add`, the desktop plugin installer and
// dsh-market. Read-only by design: it only reads the bundled SKILL.md. It
// spawns no process, opens no network connection and writes no file.
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const PLUGIN_DIR = dirname(dirname(fileURLToPath(import.meta.url)))
const SKILL_DIR = join(PLUGIN_DIR, 'skills', 'dsh-agent-behavior-analyst')

// SKILL.md lists `'${CLAUDE_SKILL_DIR}'` as the first candidate of its locator
// snippet. DSH does not substitute it, so the plugin substitutes the real
// directory here. A path that cannot be quoted safely is left alone and the
// snippet's own fallback candidates apply.
const SKILL_DIR_TOKEN = "'${CLAUDE_SKILL_DIR}'"

const FRONTMATTER = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---\r?\n?/u

function parseFrontmatter(block) {
  const meta = {}
  for (const line of block.split(/\r?\n/u)) {
    const match = /^([A-Za-z][\w-]*):\s*(.*)$/u.exec(line)
    if (!match) continue
    const raw = match[2].trim()
    if (raw.startsWith('"')) {
      try {
        meta[match[1]] = JSON.parse(raw)
        continue
      } catch {
        // fall through to the plain value
      }
    }
    meta[match[1]] = raw
  }
  return meta
}

/**
 * Build the skill record from a skill directory.
 * @param {string} skillDir directory that holds SKILL.md
 */
export function loadSkill(skillDir = SKILL_DIR) {
  const text = readFileSync(join(skillDir, 'SKILL.md'), 'utf8')
  const match = FRONTMATTER.exec(text)
  const meta = match ? parseFrontmatter(match[1]) : {}
  let content = match ? text.slice(match[0].length) : text
  const portable = skillDir.replaceAll('\\', '/')
  if (!/['$`"]/u.test(portable)) {
    content = content.replaceAll(SKILL_DIR_TOKEN, `'${portable}'`)
  }
  return {
    name: meta.name || 'dsh-agent-behavior-analyst',
    description: meta.description || 'Analyze AI agent session logs with evidence-anchored diagnoses.',
    whenToUse: meta.description || undefined,
    source: 'custom',
    invocation: { modelInvocable: true, userInvocable: true },
    content,
  }
}

export const name = 'dsh-agent-behavior-analyst'
export const inject = ['skills']

const registeredRegistries = new WeakSet()

function hasRegisteredSkill(registry, skillName) {
  if (typeof registry.has === 'function') {
    return Boolean(registry.has(skillName))
  }
  if (typeof registry.get === 'function') {
    return Boolean(registry.get(skillName))
  }
  if (typeof registry.list === 'function') {
    const items = registry.list()
    if (Array.isArray(items)) {
      return items.some((item) => item === skillName || item?.name === skillName)
    }
  }
  return false
}

export function apply(ctx) {
  if (!ctx?.skills || typeof ctx.skills.register !== 'function') {
    const msg = '[dsh-agent-behavior-analyst] 宿主无 skills 注册表：技能未注册，请检查 DSH 版本'
    if (typeof ctx?.logger?.error === 'function') {
      ctx.logger.error(msg)
    } else {
      ctx?.logger?.warn?.(msg)
    }
    return
  }
  if (hasRegisteredSkill(ctx.skills, name) || registeredRegistries.has(ctx.skills)) {
    ctx.logger?.warn?.('[dsh-agent-behavior-analyst] 技能已存在，跳过重复注册')
    return
  }
  let skill
  try {
    skill = loadSkill()
  } catch (error) {
    const msg = `[dsh-agent-behavior-analyst] 无法读取 SKILL.md（${error.message}）：技能未注册，请检查 DSH 版本`
    if (typeof ctx.logger?.error === 'function') {
      ctx.logger.error(msg)
    } else {
      ctx.logger?.warn?.(msg)
    }
    return
  }
  if (skill.name !== name && hasRegisteredSkill(ctx.skills, skill.name)) {
    ctx.logger?.warn?.('[dsh-agent-behavior-analyst] 技能已存在，跳过重复注册')
    return
  }
  ctx.skills.register(skill)
  registeredRegistries.add(ctx.skills)
}
