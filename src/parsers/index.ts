import type { IngestResult, LogSource, NormalizedEvent } from '../types'
import { parseCsv, parseGenericJson, looksLikeCsv, looksLikeJson } from './generic'
import { looksLikeLinuxAuth, parseLinuxAuth } from './linuxAuth'
import { resetIds, splitLines } from './util'
import { detectWebFlavor, looksLikeWebAccess, parseWebAccess } from './webAccess'
import {
  looksLikeWindowsJson,
  looksLikeWindowsXml,
  parseWindowsJson,
  parseWindowsXml,
} from './windows'

export function detectSource(filename: string, sample: string): LogSource {
  const lower = filename.toLowerCase()
  if (looksLikeWindowsXml(sample) || lower.endsWith('.xml')) return 'windows-xml'
  if (looksLikeWindowsJson(sample)) return 'windows-json'
  if (looksLikeLinuxAuth(sample) || /auth\.log|secure|syslog/.test(lower)) return 'linux-auth'
  if (looksLikeWebAccess(sample) || /access\.log|nginx|apache/.test(lower)) {
    return detectWebFlavor(sample, filename)
  }
  if (looksLikeCsv(sample) || lower.endsWith('.csv')) return 'csv'
  if (looksLikeJson(sample) || lower.endsWith('.json') || lower.endsWith('.jsonl')) return 'json'
  if (looksLikeLinuxAuth(sample)) return 'linux-syslog'
  return 'unknown'
}

export function parseFile(filename: string, text: string, forced?: LogSource): {
  source: LogSource
  events: NormalizedEvent[]
  errors: number
} {
  const sample = text.slice(0, 8000)
  const source = forced ?? detectSource(filename, sample)
  let events: NormalizedEvent[] = []
  switch (source) {
    case 'linux-auth':
    case 'linux-syslog':
      events = parseLinuxAuth(text, filename)
      break
    case 'apache':
    case 'nginx':
      events = parseWebAccess(text, filename, source)
      break
    case 'windows-json':
      events = parseWindowsJson(text, filename)
      break
    case 'windows-xml':
      events = parseWindowsXml(text, filename)
      break
    case 'csv':
      events = parseCsv(text, filename)
      break
    case 'json':
      events = parseGenericJson(text, filename)
      break
    default:
      if (looksLikeLinuxAuth(sample)) events = parseLinuxAuth(text, filename)
      else if (looksLikeWebAccess(sample)) events = parseWebAccess(text, filename)
      else events = []
  }
  const lines = splitLines(text).filter((l) => l.trim()).length
  return { source, events, errors: Math.max(0, lines - events.length) }
}

export function ingestTexts(
  files: { name: string; text: string }[],
  reset = true,
): IngestResult {
  if (reset) resetIds()
  const events: NormalizedEvent[] = []
  const meta: IngestResult['files'] = []
  const warnings: string[] = []
  for (const file of files) {
    const parsed = parseFile(file.name, file.text)
    if (parsed.source === 'unknown' && parsed.events.length === 0) {
      warnings.push(`Could not detect a parser for ${file.name}`)
    }
    events.push(...parsed.events)
    meta.push({
      name: file.name,
      source: parsed.source,
      lines: splitLines(file.text).filter((l) => l.trim()).length,
      events: parsed.events.length,
      errors: parsed.errors,
    })
  }
  events.sort((a, b) => a.epochMs - b.epochMs)
  return { events, files: meta, warnings }
}

export { parseLinuxAuth, parseWebAccess, parseWindowsJson, parseWindowsXml, parseCsv, parseGenericJson }
