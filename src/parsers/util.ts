let seq = 0

export function nextId(prefix = 'evt'): string {
  seq += 1
  return `${prefix}_${seq.toString(36)}_${Math.random().toString(36).slice(2, 8)}`
}

export function resetIds(): void {
  seq = 0
}

const MONTHS: Record<string, number> = {
  jan: 0,
  feb: 1,
  mar: 2,
  apr: 3,
  may: 4,
  jun: 5,
  jul: 6,
  aug: 7,
  sep: 8,
  oct: 9,
  nov: 10,
  dec: 11,
}

export function parseSyslogTimestamp(stamp: string, year = 2026): Date | null {
  const m = stamp.match(
    /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$/,
  )
  if (!m) return null
  const month = MONTHS[m[1].toLowerCase()]
  if (month === undefined) return null
  return new Date(Date.UTC(year, month, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5])))
}

export function parseApacheTimestamp(stamp: string): Date | null {
  const m = stamp.match(
    /^(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})$/,
  )
  if (!m) return null
  const month = MONTHS[m[2].toLowerCase()]
  if (month === undefined) return null
  const tz = m[7]
  const sign = tz.startsWith('-') ? -1 : 1
  const tzH = Number(tz.slice(1, 3))
  const tzM = Number(tz.slice(3, 5))
  const utc = Date.UTC(
    Number(m[3]),
    month,
    Number(m[1]),
    Number(m[4]),
    Number(m[5]),
    Number(m[6]),
  )
  return new Date(utc - sign * (tzH * 60 + tzM) * 60_000)
}

export function parseIso(value: string): Date | null {
  const d = new Date(value)
  return Number.isNaN(d.getTime()) ? null : d
}

export function toIso(d: Date): string {
  return d.toISOString()
}

export function ipv4(text: string): string | undefined {
  const m = text.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/)
  return m?.[1]
}

export function splitLines(text: string): string[] {
  return text.replace(/^\uFEFF/, '').split(/\r?\n/)
}

export function safeJson(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

export function asString(value: unknown): string | undefined {
  if (value === null || value === undefined) return undefined
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return undefined
}

export function asNumber(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value === 'string' && value.trim() !== '' && Number.isFinite(Number(value))) {
    return Number(value)
  }
  return undefined
}
