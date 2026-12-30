import type { LogSource, NormalizedEvent } from '../types'
import { nextId, parseApacheTimestamp, toIso } from './util'

const COMBINED =
  /^(\S+) (\S+) (\S+) \[([^\]]+)\] "(\S+) ([^"]*?)(?: HTTP\/[\d.]+)?" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?/

export function looksLikeWebAccess(sample: string): boolean {
  const lines = sample.split(/\r?\n/).filter(Boolean).slice(0, 30)
  const hits = lines.filter((l) => COMBINED.test(l)).length
  return hits >= 1 && hits / Math.max(lines.length, 1) >= 0.4
}

export function detectWebFlavor(sample: string, filename: string): LogSource {
  const lower = filename.toLowerCase()
  if (lower.includes('nginx')) return 'nginx'
  if (lower.includes('apache') || lower.includes('access')) return 'apache'
  if (/nginx/i.test(sample.slice(0, 500))) return 'nginx'
  return 'apache'
}

export function parseWebAccess(
  text: string,
  sourceFile: string,
  source: LogSource = 'apache',
): NormalizedEvent[] {
  const events: NormalizedEvent[] = []
  for (const raw of text.split(/\r?\n/)) {
    if (!raw.trim()) continue
    const m = raw.match(COMBINED)
    if (!m) continue
    const date = parseApacheTimestamp(m[4])
    if (!date) continue
    const status = Number(m[7])
    const bytes = m[8] === '-' ? undefined : Number(m[8])
    const url = m[6]
    const method = m[5]
    const userAgent = m[10] && m[10] !== '-' ? m[10] : undefined
    const user = m[3] !== '-' ? m[3] : undefined
    events.push({
      id: nextId(),
      timestamp: toIso(date),
      epochMs: date.getTime(),
      source,
      sourceFile,
      srcIp: m[1],
      user,
      action: 'http_request',
      outcome: status >= 400 ? 'failure' : 'success',
      category: 'web',
      url,
      method,
      statusCode: status,
      userAgent,
      bytes: Number.isFinite(bytes) ? bytes : undefined,
      message: `${method} ${url} → ${status}`,
      raw,
      fields: {
        ident: m[2],
        referer: m[9] && m[9] !== '-' ? m[9] : null,
        protocol_source: source,
      },
    })
  }
  return events
}
