import type { HuntQueryResult, NormalizedEvent } from '../types'
import { eventField, haystack } from '../sigma/fields'

type Node =
  | { type: 'and'; left: Node; right: Node }
  | { type: 'or'; left: Node; right: Node }
  | { type: 'not'; child: Node }
  | { type: 'term'; field?: string; value: string }

export function hunt(events: NormalizedEvent[], query: string): HuntQueryResult {
  const t0 = performance.now()
  const q = query.trim()
  if (!q) return { events, tookMs: performance.now() - t0 }
  try {
    const ast = parse(q)
    const filtered = events.filter((e) => evalNode(ast, e))
    return { events: filtered, tookMs: performance.now() - t0 }
  } catch (err) {
    return {
      events: [],
      error: err instanceof Error ? err.message : String(err),
      tookMs: performance.now() - t0,
    }
  }
}

function parse(input: string): Node {
  const tokens = tokenize(input)
  const p = { i: 0, tokens }
  const node = parseOr(p)
  if (p.i !== tokens.length) throw new Error(`Unexpected token ${tokens[p.i]}`)
  return node
}

function tokenize(input: string): string[] {
  const tokens: string[] = []
  const re = /\s*(\(|\)|\bAND\b|\bOR\b|\bNOT\b|"[^"]*"|[^\s()]+)/gi
  let m: RegExpExecArray | null
  while ((m = re.exec(input))) tokens.push(m[1])
  return tokens
}

function parseOr(p: { i: number; tokens: string[] }): Node {
  let left = parseAnd(p)
  while (p.tokens[p.i]?.toUpperCase() === 'OR') {
    p.i += 1
    left = { type: 'or', left, right: parseAnd(p) }
  }
  return left
}

function parseAnd(p: { i: number; tokens: string[] }): Node {
  let left = parseNot(p)
  while (
    p.i < p.tokens.length &&
    p.tokens[p.i] !== ')' &&
    p.tokens[p.i].toUpperCase() !== 'OR'
  ) {
    if (p.tokens[p.i].toUpperCase() === 'AND') p.i += 1
    left = { type: 'and', left, right: parseNot(p) }
  }
  return left
}

function parseNot(p: { i: number; tokens: string[] }): Node {
  if (p.tokens[p.i]?.toUpperCase() === 'NOT') {
    p.i += 1
    return { type: 'not', child: parseNot(p) }
  }
  return parsePrimary(p)
}

function parsePrimary(p: { i: number; tokens: string[] }): Node {
  const tok = p.tokens[p.i]
  if (!tok) throw new Error('Unexpected end of query')
  if (tok === '(') {
    p.i += 1
    const node = parseOr(p)
    if (p.tokens[p.i] !== ')') throw new Error('Missing )')
    p.i += 1
    return node
  }
  p.i += 1
  const raw = tok.replace(/^"|"$/g, '')
  const idx = raw.indexOf(':')
  if (idx > 0) return { type: 'term', field: raw.slice(0, idx), value: raw.slice(idx + 1).replace(/^"|"$/g, '') }
  return { type: 'term', value: raw }
}

function evalNode(node: Node, event: NormalizedEvent): boolean {
  switch (node.type) {
    case 'and':
      return evalNode(node.left, event) && evalNode(node.right, event)
    case 'or':
      return evalNode(node.left, event) || evalNode(node.right, event)
    case 'not':
      return !evalNode(node.child, event)
    case 'term': {
      if (!node.field) return match(haystack(event), node.value)
      const actual = eventField(event, node.field) ?? ''
      return match(actual, node.value)
    }
  }
}

function match(actual: string, pattern: string): boolean {
  if (pattern.startsWith('/') && pattern.endsWith('/') && pattern.length > 2) {
    try {
      return new RegExp(pattern.slice(1, -1), 'i').test(actual)
    } catch {
      return false
    }
  }
  if (pattern.includes('*') || pattern.includes('?')) {
    const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')
    return new RegExp(`^${escaped}$`, 'i').test(actual)
  }
  return actual.toLowerCase().includes(pattern.toLowerCase())
}
