import type { NormalizedEvent } from '../types'
import { asNumber, asString, nextId, parseIso, safeJson, toIso } from './util'

const INTERESTING = new Set([4624, 4625, 4634, 4648, 4672, 4688, 4720, 4722, 4724, 4726, 4732, 4738, 1102, 104])

export function looksLikeWindowsJson(sample: string): boolean {
  const trimmed = sample.trim()
  if (!(trimmed.startsWith('{') || trimmed.startsWith('['))) return false
  return /"EventID"\s*:/.test(sample) || /"event_id"\s*:/.test(sample) || /Microsoft-Windows-Security-Auditing/.test(sample)
}

export function looksLikeWindowsXml(sample: string): boolean {
  return /<Event[\s>]/.test(sample) && (/<EventID/.test(sample) || /EventID/.test(sample))
}

export function parseWindowsJson(text: string, sourceFile: string): NormalizedEvent[] {
  const events: NormalizedEvent[] = []
  const trimmed = text.trim()
  const parsed = safeJson(trimmed)
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      const ev = fromObject(item, sourceFile, JSON.stringify(item))
      if (ev) events.push(ev)
    }
    return events
  }
  if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>
    if (Array.isArray(obj.Events)) {
      for (const item of obj.Events) {
        const ev = fromObject(item, sourceFile, JSON.stringify(item))
        if (ev) events.push(ev)
      }
      return events
    }
    const ev = fromObject(parsed, sourceFile, trimmed)
    if (ev) events.push(ev)
    return events
  }
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue
    const obj = safeJson(line)
    if (!obj) continue
    const ev = fromObject(obj, sourceFile, line)
    if (ev) events.push(ev)
  }
  return events
}

export function parseWindowsXml(text: string, sourceFile: string): NormalizedEvent[] {
  const events: NormalizedEvent[] = []
  const chunks = text.split(/<\/Event>/i)
  for (const chunk of chunks) {
    if (!/<Event[\s>]/i.test(chunk)) continue
    const xml = `${chunk}</Event>`
    const eventId = Number(tag(xml, 'EventID') ?? nested(xml, 'EventID'))
    const time =
      attr(xml, 'TimeCreated', 'SystemTime') ??
      tag(xml, 'TimeCreated') ??
      tag(xml, 'SystemTime')
    const computer = tag(xml, 'Computer')
    const data = extractData(xml)
    const date = time ? parseIso(time) : null
    if (!date || !Number.isFinite(eventId)) continue
    events.push(normalizeWindows(eventId, date, computer, data, sourceFile, xml, 'windows-xml'))
  }
  return events
}

function fromObject(item: unknown, sourceFile: string, raw: string): NormalizedEvent | null {
  if (!item || typeof item !== 'object') return null
  const obj = flatten(item as Record<string, unknown>)
  const eventId =
    asNumber(obj.EventID) ??
    asNumber(obj.event_id) ??
    asNumber(obj.eventId) ??
    asNumber(obj.Id)
  const time =
    asString(obj.TimeCreated) ??
    asString(obj.SystemTime) ??
    asString(obj.timestamp) ??
    asString(obj.UtcTime) ??
    asString(obj['@timestamp'])
  const date = time ? parseIso(time) : null
  if (!eventId || !date) return null
  const computer = asString(obj.Computer) ?? asString(obj.Hostname) ?? asString(obj.host)
  return normalizeWindows(eventId, date, computer, obj, sourceFile, raw, 'windows-json')
}

function normalizeWindows(
  eventId: number,
  date: Date,
  computer: string | undefined,
  data: Record<string, unknown>,
  sourceFile: string,
  raw: string,
  source: 'windows-json' | 'windows-xml',
): NormalizedEvent {
  const user =
    asString(data.TargetUserName) ??
    asString(data.SubjectUserName) ??
    asString(data.User) ??
    asString(data.AccountName)
  const srcIp =
    cleanIp(asString(data.IpAddress) ?? asString(data.SourceIp) ?? asString(data.ClientAddress))
  const process =
    asString(data.NewProcessName) ??
    asString(data.ProcessName) ??
    asString(data.Image)
  const parentProcess = asString(data.ParentProcessName) ?? asString(data.ParentImage)
  const commandLine = asString(data.CommandLine) ?? asString(data.ProcessCommandLine)
  const logonType = asNumber(data.LogonType)
  const { action, outcome, category, message } = describe(eventId, user, srcIp, commandLine, data)
  const fields: Record<string, string | number | boolean | null> = {}
  for (const [k, v] of Object.entries(data)) {
    if (v === null || v === undefined) fields[k] = null
    else if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') fields[k] = v
    else fields[k] = JSON.stringify(v)
  }
  fields.EventID = eventId
  return {
    id: nextId(),
    timestamp: toIso(date),
    epochMs: date.getTime(),
    source,
    sourceFile,
    host: computer,
    user: user && user !== '-' ? user : undefined,
    srcIp,
    action,
    outcome,
    category,
    process,
    parentProcess,
    commandLine,
    eventId,
    logonType,
    message,
    raw,
    fields,
  }
}

function describe(
  eventId: number,
  user: string | undefined,
  srcIp: string | undefined,
  commandLine: string | undefined,
  data: Record<string, unknown>,
) {
  switch (eventId) {
    case 4624:
      return {
        action: 'windows_logon',
        outcome: 'success' as const,
        category: 'authentication',
        message: `Successful logon for ${user ?? 'unknown'} from ${srcIp ?? 'local'}`,
      }
    case 4625:
      return {
        action: 'windows_logon',
        outcome: 'failure' as const,
        category: 'authentication',
        message: `Failed logon for ${user ?? 'unknown'} from ${srcIp ?? 'unknown'}`,
      }
    case 4688:
      return {
        action: 'process_create',
        outcome: 'success' as const,
        category: 'execution',
        message: `Process created: ${commandLine ?? asString(data.NewProcessName) ?? 'unknown'}`,
      }
    case 4720:
      return {
        action: 'user_created',
        outcome: 'success' as const,
        category: 'iam',
        message: `User account created: ${user ?? asString(data.TargetUserName) ?? 'unknown'}`,
      }
    case 4732:
      return {
        action: 'group_member_added',
        outcome: 'success' as const,
        category: 'iam',
        message: `Member added to group ${asString(data.TargetUserName) ?? asString(data.GroupName) ?? 'unknown'}`,
      }
    case 1102:
      return {
        action: 'audit_log_cleared',
        outcome: 'success' as const,
        category: 'defense-evasion',
        message: 'The audit log was cleared',
      }
    case 4672:
      return {
        action: 'special_privileges',
        outcome: 'success' as const,
        category: 'privilege',
        message: `Special privileges assigned to ${user ?? 'unknown'}`,
      }
    default:
      return {
        action: `event_${eventId}`,
        outcome: 'unknown' as const,
        category: INTERESTING.has(eventId) ? 'windows' : 'windows',
        message: `Windows Security event ${eventId}`,
      }
  }
}

function flatten(obj: Record<string, unknown>, prefix = ''): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      Object.assign(out, flatten(v as Record<string, unknown>, key))
      if (k === 'EventData' || k === 'System' || k === '#attributes') {
        Object.assign(out, flatten(v as Record<string, unknown>))
      }
    } else {
      out[k] = v
      out[key] = v
    }
  }
  return out
}

function tag(xml: string, name: string): string | undefined {
  const m = xml.match(new RegExp(`<${name}[^>]*>([^<]*)</${name}>`, 'i'))
  return m?.[1]?.trim()
}

function nested(xml: string, name: string): string | undefined {
  const m = xml.match(new RegExp(`<${name}[^>]*>([\\s\\S]*?)</${name}>`, 'i'))
  return m?.[1]?.replace(/<[^>]+>/g, '').trim()
}

function attr(xml: string, tagName: string, attrName: string): string | undefined {
  const m = xml.match(new RegExp(`<${tagName}[^>]*\\s${attrName}="([^"]+)"`, 'i'))
  return m?.[1]
}

function extractData(xml: string): Record<string, unknown> {
  const data: Record<string, unknown> = {}
  const re = /<Data\s+Name="([^"]+)">([^<]*)<\/Data>/gi
  let m: RegExpExecArray | null
  while ((m = re.exec(xml))) {
    data[m[1]] = m[2]
  }
  return data
}

function cleanIp(ip: string | undefined): string | undefined {
  if (!ip || ip === '-' || ip === '::1' || ip === '127.0.0.1') return ip === '127.0.0.1' ? ip : undefined
  return ip.replace(/^::ffff:/, '')
}
