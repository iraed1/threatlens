import { load as loadYaml } from 'js-yaml'
import type { Alert, NormalizedEvent, Severity, SigmaRule } from '../types'
import { eventField } from './fields'
import { matchValue, parseFieldSpec } from './modifiers'
import { evalCondition, parseCondition, type CondNode } from './condition'
import { playbookFor } from '../data/playbooks'
import { tacticsFromTags, techniquesFromTags } from '../data/mitre'

export function loadSigmaRule(raw: string, builtin = false): SigmaRule {
  try {
    const doc = loadYaml(raw) as Record<string, unknown>
    if (!doc || typeof doc !== 'object') throw new Error('Rule is not a YAML mapping')
    const detection = doc.detection
    if (!detection || typeof detection !== 'object') throw new Error('Missing detection block')
    const level = normalizeLevel(String(doc.level ?? 'medium'))
    const tags = Array.isArray(doc.tags) ? doc.tags.map(String) : []
    return {
      id: String(doc.id ?? slug(String(doc.title ?? 'rule'))),
      title: String(doc.title ?? 'Untitled rule'),
      description: doc.description ? String(doc.description) : undefined,
      status: doc.status ? String(doc.status) : undefined,
      author: doc.author ? String(doc.author) : undefined,
      level,
      logsource: (doc.logsource as SigmaRule['logsource']) ?? {},
      tags,
      references: Array.isArray(doc.references) ? doc.references.map(String) : undefined,
      falsepositives: Array.isArray(doc.falsepositives) ? doc.falsepositives.map(String) : undefined,
      detection: detection as Record<string, unknown>,
      raw,
      builtin,
      enabled: true,
    }
  } catch (err) {
    return {
      id: `invalid_${Math.random().toString(36).slice(2, 8)}`,
      title: 'Invalid Sigma rule',
      level: 'low',
      logsource: {},
      tags: [],
      detection: {},
      raw,
      builtin,
      enabled: false,
      error: err instanceof Error ? err.message : String(err),
    }
  }
}

export function evaluateRules(events: NormalizedEvent[], rules: SigmaRule[]): Alert[] {
  const alerts: Alert[] = []
  for (const rule of rules) {
    if (!rule.enabled || rule.error) continue
    try {
      alerts.push(...evaluateRule(events, rule))
    } catch (err) {
      rule.error = err instanceof Error ? err.message : String(err)
    }
  }
  alerts.sort((a, b) => b.epochMs - a.epochMs)
  return alerts
}

export function evaluateRule(events: NormalizedEvent[], rule: SigmaRule): Alert[] {
  const detection = rule.detection
  const conditionRaw = detection.condition
  if (typeof conditionRaw !== 'string') throw new Error('detection.condition must be a string')
  const timeframe = typeof detection.timeframe === 'string' ? detection.timeframe : undefined
  const selections = Object.entries(detection).filter(
    ([k]) => k !== 'condition' && k !== 'timeframe',
  )
  const names = selections.map(([k]) => k)
  const parsed = parseCondition(conditionRaw)
  const scoped = events.filter((e) => logsourceMatch(e, rule))

  const perEvent: { event: NormalizedEvent; matched: Record<string, boolean> }[] = []
  for (const event of scoped) {
    const matched: Record<string, boolean> = {}
    for (const [name, spec] of selections) {
      matched[name] = matchSelection(event, spec)
    }
    perEvent.push({ event, matched })
  }

  if (parsed.aggregation) {
    return correlate(rule, perEvent, names, parsed.aggregation, timeframe)
  }

  const hits = perEvent.filter((row) => evalCondition(parsed.filter, row.matched, names))
  if (hits.length === 0) return []
  return [buildAlert(rule, hits.map((h) => h.event), undefined)]
}

function correlate(
  rule: SigmaRule,
  rows: { event: NormalizedEvent; matched: Record<string, boolean> }[],
  names: string[],
  agg: Extract<CondNode, { type: 'agg' }>,
  timeframe?: string,
): Alert[] {
  const matching = rows.filter((r) => evalCondition(agg.child, r.matched, names)).map((r) => r.event)
  if (matching.length === 0) return []
  const windowMs = parseTimeframe(timeframe) ?? 15 * 60_000
  const groups = new Map<string, NormalizedEvent[]>()
  for (const event of matching) {
    const key = (agg.by ?? ['_all'])
      .map((field) => `${field}=${field === '_all' ? 'all' : (eventField(event, field) ?? '')}`)
      .join('|')
    const list = groups.get(key) ?? []
    list.push(event)
    groups.set(key, list)
  }

  const alerts: Alert[] = []
  for (const [key, group] of groups) {
    group.sort((a, b) => a.epochMs - b.epochMs)
    let i = 0
    while (i < group.length) {
      const start = group[i].epochMs
      const window = group.filter((e) => e.epochMs >= start && e.epochMs - start <= windowMs)
      const count = agg.field
        ? new Set(window.map((e) => eventField(e, agg.field!) ?? e.id)).size
        : window.length
      if (compare(count, agg.op, agg.value)) {
        const groupBy: Record<string, string> = {}
        for (const part of key.split('|')) {
          const [k, ...rest] = part.split('=')
          groupBy[k] = rest.join('=')
        }
        alerts.push(
          buildAlert(rule, window, {
            groupBy,
            count,
            timeframe,
          }),
        )
        const last = window[window.length - 1].epochMs
        while (i < group.length && group[i].epochMs <= last) i += 1
      } else {
        i += 1
      }
    }
  }
  return alerts
}

function matchSelection(event: NormalizedEvent, spec: unknown): boolean {
  if (Array.isArray(spec)) {
    return spec.some((item) => matchSelection(event, item))
  }
  if (!spec || typeof spec !== 'object') return false
  for (const [rawField, expected] of Object.entries(spec as Record<string, unknown>)) {
    if (rawField === 'keywords' || rawField === '_keywords') {
      const hay = `${event.message} ${event.raw} ${event.url ?? ''} ${event.commandLine ?? ''} ${event.userAgent ?? ''}`
      const values = Array.isArray(expected) ? expected : [expected]
      if (!values.some((v) => hay.toLowerCase().includes(String(v).toLowerCase()))) return false
      continue
    }
    const { field, modifiers } = parseFieldSpec(rawField)
    const actual = eventField(event, field)
    if (!matchValue(actual, expected, modifiers)) return false
  }
  return true
}

function logsourceMatch(event: NormalizedEvent, rule: SigmaRule): boolean {
  const { product, service, category } = rule.logsource
  if (product === 'windows') {
    return event.source === 'windows-json' || event.source === 'windows-xml' || event.source === 'json'
  }
  if (product === 'linux') {
    if (service === 'sshd' || service === 'auth') {
      return event.source === 'linux-auth' || event.source === 'linux-syslog'
    }
    return event.source === 'linux-auth' || event.source === 'linux-syslog' || event.source === 'json'
  }
  if (category === 'webserver' || product === 'apache' || product === 'nginx') {
    return event.source === 'apache' || event.source === 'nginx' || event.category === 'web'
  }
  if (service === 'sshd') return event.action?.startsWith('ssh') ?? false
  return true
}

function buildAlert(
  rule: SigmaRule,
  events: NormalizedEvent[],
  correlation?: Alert['correlation'],
): Alert {
  const last = events[events.length - 1]
  const techniques = techniquesFromTags(rule.tags)
  const tactics = tacticsFromTags(rule.tags)
  const host = mostCommon(events.map((e) => e.host))
  const user = mostCommon(events.map((e) => e.user))
  const srcIp = mostCommon(events.map((e) => e.srcIp))
  const explanation = correlation
    ? `${rule.title}: ${correlation.count} matching events` +
      (correlation.timeframe ? ` within ${correlation.timeframe}` : '') +
      (srcIp ? ` from ${srcIp}` : '') +
      (user ? ` involving ${user}` : '') +
      '.'
    : `${rule.title}: ${events.length} matching event${events.length === 1 ? '' : 's'}` +
      (srcIp ? ` from ${srcIp}` : '') +
      (host ? ` on ${host}` : '') +
      '.'
  return {
    id: `al_${rule.id}_${last.id}_${events.length}`,
    ruleId: rule.id,
    title: rule.title,
    description: rule.description ?? rule.title,
    severity: rule.level,
    timestamp: last.timestamp,
    epochMs: last.epochMs,
    techniques,
    tactics,
    host,
    user,
    srcIp,
    eventIds: events.map((e) => e.id),
    evidenceCount: events.length,
    explanation,
    playbook: playbookFor(rule),
    triage: 'new',
    source: 'sigma',
    correlation,
  }
}

function mostCommon(values: (string | undefined)[]): string | undefined {
  const counts = new Map<string, number>()
  for (const v of values) {
    if (!v) continue
    counts.set(v, (counts.get(v) ?? 0) + 1)
  }
  let best: string | undefined
  let n = 0
  for (const [k, c] of counts) {
    if (c > n) {
      best = k
      n = c
    }
  }
  return best
}

function parseTimeframe(tf?: string): number | undefined {
  if (!tf) return undefined
  const m = tf.trim().match(/^(\d+)\s*([smhd])$/i)
  if (!m) return undefined
  const n = Number(m[1])
  const u = m[2].toLowerCase()
  if (u === 's') return n * 1000
  if (u === 'm') return n * 60_000
  if (u === 'h') return n * 3_600_000
  return n * 86_400_000
}

function compare(count: number, op: string, value: number): boolean {
  if (op === '>') return count > value
  if (op === '>=') return count >= value
  if (op === '<') return count < value
  if (op === '<=') return count <= value
  return count === value
}

function normalizeLevel(level: string): Severity {
  const l = level.toLowerCase()
  if (l === 'critical' || l === 'high' || l === 'medium' || l === 'low' || l === 'informational') {
    return l
  }
  return 'medium'
}

function slug(title: string): string {
  return title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')
}
