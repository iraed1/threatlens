import type { NormalizedEvent } from '../types'
import { asNumber, asString, nextId, parseIso, safeJson, toIso } from './util'

export function looksLikeJson(sample: string): boolean {
  const t = sample.trim()
  return t.startsWith('{') || t.startsWith('[')
}

export function looksLikeCsv(sample: string): boolean {
  const lines = sample.split(/\r?\n/).filter(Boolean)
  if (lines.length < 2) return false
  const header = lines[0]
  return header.includes(',') && /time|timestamp|date|user|src|ip|host/i.test(header)
}

export function parseGenericJson(text: string, sourceFile: string): NormalizedEvent[] {
  const events: NormalizedEvent[] = []
  const parsed = safeJson(text.trim())
  const rows: unknown[] = []
  if (Array.isArray(parsed)) rows.push(...parsed)
  else if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>
    if (Array.isArray(obj.events)) rows.push(...obj.events)
    else if (Array.isArray(obj.records)) rows.push(...obj.records)
    else rows.push(parsed)
  } else {
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) continue
      const obj = safeJson(line)
      if (obj) rows.push(obj)
    }
  }
  for (const row of rows) {
    const ev = fromRecord(row, sourceFile, 'json')
    if (ev) events.push(ev)
  }
  return events
}

export function parseCsv(text: string, sourceFile: string): NormalizedEvent[] {
  const lines = text.split(/\r?\n/).filter((l) => l.trim())
  if (lines.length < 2) return []
  const headers = splitCsv(lines[0]).map((h) => h.trim())
  const events: NormalizedEvent[] = []
  for (const line of lines.slice(1)) {
    const cols = splitCsv(line)
    const rec: Record<string, unknown> = {}
    headers.forEach((h, i) => {
      rec[h] = cols[i] ?? ''
    })
    const ev = fromRecord(rec, sourceFile, 'csv', line)
    if (ev) events.push(ev)
  }
  return events
}

function fromRecord(
  row: unknown,
  sourceFile: string,
  source: 'json' | 'csv',
  rawLine?: string,
): NormalizedEvent | null {
  if (!row || typeof row !== 'object') return null
  const obj = row as Record<string, unknown>
  const time =
    asString(obj.timestamp) ??
    asString(obj.time) ??
    asString(obj.datetime) ??
    asString(obj.date) ??
    asString(obj['@timestamp']) ??
    asString(obj.TimeCreated)
  const date = time ? parseIso(normalizeTime(time)) : null
  if (!date) return null
  const fields: Record<string, string | number | boolean | null> = {}
  for (const [k, v] of Object.entries(obj)) {
    if (v === null || v === undefined) fields[k] = null
    else if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') fields[k] = v
    else fields[k] = JSON.stringify(v)
  }
  const status = asNumber(obj.status) ?? asNumber(obj.statusCode) ?? asNumber(obj.status_code)
  return {
    id: nextId(),
    timestamp: toIso(date),
    epochMs: date.getTime(),
    source,
    sourceFile,
    host: asString(obj.host) ?? asString(obj.hostname) ?? asString(obj.Computer),
    user: asString(obj.user) ?? asString(obj.username) ?? asString(obj.TargetUserName),
    srcIp: asString(obj.src_ip) ?? asString(obj.srcIp) ?? asString(obj.ip) ?? asString(obj.IpAddress),
    dstIp: asString(obj.dst_ip) ?? asString(obj.dstIp),
    action: asString(obj.action) ?? asString(obj.event) ?? asString(obj.EventID),
    outcome: inferOutcome(obj),
    category: asString(obj.category) ?? 'generic',
    process: asString(obj.process) ?? asString(obj.Image),
    parentProcess: asString(obj.parent_process) ?? asString(obj.ParentImage),
    commandLine: asString(obj.command_line) ?? asString(obj.CommandLine) ?? asString(obj.cmd),
    url: asString(obj.url) ?? asString(obj.uri) ?? asString(obj.path),
    method: asString(obj.method),
    statusCode: status,
    userAgent: asString(obj.user_agent) ?? asString(obj.userAgent),
    eventId: asNumber(obj.EventID) ?? asNumber(obj.event_id),
    message: asString(obj.message) ?? asString(obj.msg) ?? JSON.stringify(obj).slice(0, 240),
    raw: rawLine ?? JSON.stringify(obj),
    fields,
  }
}

function inferOutcome(obj: Record<string, unknown>): NormalizedEvent['outcome'] {
  const o = asString(obj.outcome) ?? asString(obj.result) ?? asString(obj.status)
  if (!o) return 'unknown'
  if (/fail|deny|error|blocked/i.test(o)) return 'failure'
  if (/success|allow|ok|accept/i.test(o)) return 'success'
  return 'unknown'
}

function normalizeTime(value: string): string {
  if (/^\d{10,13}$/.test(value)) {
    const n = Number(value)
    return new Date(value.length === 10 ? n * 1000 : n).toISOString()
  }
  return value
}

function splitCsv(line: string): string[] {
  const out: string[] = []
  let cur = ''
  let quoted = false
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]
    if (ch === '"') {
      if (quoted && line[i + 1] === '"') {
        cur += '"'
        i += 1
      } else quoted = !quoted
    } else if (ch === ',' && !quoted) {
      out.push(cur)
      cur = ''
    } else cur += ch
  }
  out.push(cur)
  return out
}
