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
  const lines = block.split(/\r?\n/u)
  for (let i = 0; i < lines.length; i += 1) {
    const match = /^([A-Za-z][\w-]*):\s*(.*)$/u.exec(lines[i])
    if (!match) continue
    const key = match[1]
    const raw = match[2].trim()
    if (raw === '>' || raw === '|' || raw === '>-' || raw === '|-') {
      const folded = raw.startsWith('>')
      const collected = []
      while (i + 1 < lines.length && (/^[ \t]+/u.test(lines[i + 1]) || lines[i + 1].trim() === '')) {
        i += 1
        collected.push(lines[i].trim())
      }
      meta[key] = (folded ? collected.join(' ') : collected.join('\n')).trim()
      continue
    }
    if (raw.startsWith('"')) {
      try {
        meta[key] = JSON.parse(raw)
        continue
      } catch {
        // fall through to the plain value
      }
    }
    if (raw.startsWith("'") && raw.endsWith("'") && raw.length >= 2) {
      meta[key] = raw.slice(1, -1).replaceAll("''", "'")
      continue
    }
    meta[key] = raw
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
  if (!/['$`"\r\n]/u.test(portable)) {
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

// DSH 的技能注册表（@deepseek-ai/dsh-skill 的 SkillRegistry）只暴露
// registerProvider / register / list / get / snapshot 五个方法：
//   * 没有 has()，任何 `typeof registry.has === 'function'` 的探测都会落空；
//   * list() 与 get() 都是 async，返回的是 Promise —— 永远是真值。
// 因此「先探测同名技能是否存在，再决定要不要注册」这条路走不通：探测必然
// 命中、注册必然被跳过，技能永远不会出现在会话的技能目录里（v0.5.5 / v0.5.6
// 在真机上就是这个症状）。
//
// 现在的策略：
//   1. 无条件调用 register()。同名去重由 DSH 自己做 —— 同一层里同名技能是
//      first-wins，重复 register 只会打一条 warn 并返回空 disposer，不会抛错；
//   2. 自管的幂等只防「同一个 ctx 被 apply 两次」，用 WeakMap 记住本插件在
//      哪个 registry 上注册过什么名字，不读宿主的任何状态。
const registeredByName = new WeakMap()

function logError(ctx, message) {
  if (typeof ctx?.logger?.error === 'function') {
    ctx.logger.error(message)
  } else {
    ctx?.logger?.warn?.(message)
  }
}

function alreadyRegistered(registry, skillName) {
  const owned = registeredByName.get(registry)
  return owned !== undefined && owned.has(skillName)
}

function remember(registry, skillName) {
  const owned = registeredByName.get(registry)
  if (owned !== undefined) {
    owned.add(skillName)
    return
  }
  registeredByName.set(registry, new Set([skillName]))
}

function forget(registry, skillName) {
  const owned = registeredByName.get(registry)
  if (owned === undefined) return
  owned.delete(skillName)
  if (owned.size === 0) {
    registeredByName.delete(registry)
  }
}

export function apply(ctx) {
  if (!ctx?.skills || typeof ctx.skills.register !== 'function') {
    logError(ctx, '[dsh-agent-behavior-analyst] 宿主无 skills 注册表：技能未注册，请检查 DSH 版本')
    return
  }
  let skill
  try {
    skill = loadSkill()
  } catch (error) {
    logError(ctx, `[dsh-agent-behavior-analyst] 无法读取 SKILL.md（${error?.message ?? String(error)}）：技能未注册，请检查 DSH 版本`)
    return
  }
  if (alreadyRegistered(ctx.skills, name) || alreadyRegistered(ctx.skills, skill.name)) {
    ctx.logger?.warn?.('[dsh-agent-behavior-analyst] 本次加载已注册过该技能，跳过重复注册')
    return
  }
  let disposer
  try {
    disposer = ctx.skills.register(skill)
  } catch (error) {
    logError(
      ctx,
      `[dsh-agent-behavior-analyst] 技能注册失败（${error?.message ?? String(error)}）：请检查 DSH 版本，或移走技能根下手工安装的同名目录`
    )
    return
  }
  remember(ctx.skills, name)
  remember(ctx.skills, skill.name)
  ctx.on?.('dispose', () => {
    try {
      if (typeof disposer === 'function') disposer()
    } finally {
      forget(ctx.skills, name)
      forget(ctx.skills, skill.name)
    }
  })
}