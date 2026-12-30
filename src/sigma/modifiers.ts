export type Modifier =
  | 'contains'
  | 'startswith'
  | 'endswith'
  | 're'
  | 'all'
  | 'cidr'
  | 'base64'
  | 'windash'
  | 'lt'
  | 'gt'
  | 'lte'
  | 'gte'

export interface FieldSpec {
  field: string
  modifiers: Modifier[]
}

export function parseFieldSpec(raw: string): FieldSpec {
  const parts = raw.split('|')
  const field = parts[0]
  const modifiers = parts.slice(1).filter(Boolean) as Modifier[]
  return { field, modifiers }
}

export function matchValue(
  actual: string | undefined,
  expected: unknown,
  modifiers: Modifier[],
): boolean {
  if (Array.isArray(expected)) {
    const all = modifiers.includes('all')
    const mods = modifiers.filter((m) => m !== 'all')
    if (all) return expected.every((item) => matchValue(actual, item, mods))
    return expected.some((item) => matchValue(actual, item, mods))
  }
  if (expected === null) return actual === undefined || actual === ''
  if (actual === undefined) return false
  const needle = String(expected)
  const mods = modifiers.filter((m) => m !== 'all')

  if (mods.includes('re')) {
    try {
      const pattern = needle.replace(/^\(\?[imsux]+\)/, '')
      return new RegExp(pattern, 'i').test(actual)
    } catch {
      return false
    }
  }
  if (mods.includes('cidr')) return cidrMatch(actual, needle)
  if (mods.includes('contains')) return actual.toLowerCase().includes(needle.toLowerCase())
  if (mods.includes('startswith')) return actual.toLowerCase().startsWith(needle.toLowerCase())
  if (mods.includes('endswith')) return actual.toLowerCase().endsWith(needle.toLowerCase())
  if (mods.includes('lt') || mods.includes('gt') || mods.includes('lte') || mods.includes('gte')) {
    const a = Number(actual)
    const b = Number(needle)
    if (!Number.isFinite(a) || !Number.isFinite(b)) return false
    if (mods.includes('lt')) return a < b
    if (mods.includes('gt')) return a > b
    if (mods.includes('lte')) return a <= b
    return a >= b
  }
  if (mods.includes('windash')) {
    return normalizeDash(actual).toLowerCase() === normalizeDash(needle).toLowerCase()
  }
  return wildcard(actual, needle)
}

function wildcard(actual: string, pattern: string): boolean {
  if (!pattern.includes('*') && !pattern.includes('?')) {
    return actual.toLowerCase() === pattern.toLowerCase()
  }
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.')
  return new RegExp(`^${escaped}$`, 'i').test(actual)
}

function normalizeDash(value: string): string {
  return value.replace(/[–—―]/g, '-').replace(/\//g, '-')
}

function cidrMatch(ip: string, cidr: string): boolean {
  const [range, bitsRaw] = cidr.split('/')
  const bits = Number(bitsRaw)
  const ipN = ipv4ToInt(ip)
  const rangeN = ipv4ToInt(range)
  if (ipN === null || rangeN === null || !Number.isFinite(bits)) return false
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0
  return (ipN & mask) === (rangeN & mask)
}

function ipv4ToInt(ip: string): number | null {
  const p = ip.split('.').map(Number)
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0
}
