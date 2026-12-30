export type CondNode =
  | { type: 'ident'; name: string }
  | { type: 'not'; child: CondNode }
  | { type: 'and'; left: CondNode; right: CondNode }
  | { type: 'or'; left: CondNode; right: CondNode }
  | { type: 'of'; quantifier: 'all' | number; pattern: string }
  | {
      type: 'agg'
      child: CondNode
      fn: 'count'
      field?: string
      by?: string[]
      op: '>' | '>=' | '<' | '<=' | '=='
      value: number
    }

export interface ParsedCondition {
  filter: CondNode
  aggregation?: Extract<CondNode, { type: 'agg' }>
}

export function parseCondition(input: string): ParsedCondition {
  const [head, tail] = splitAggregation(input)
  const tokens = tokenize(head)
  const parser = new Parser(tokens)
  const filter = parser.parseOr()
  parser.expectEnd()
  if (!tail) return { filter }
  const aggregation = parseAggregation(filter, tail)
  return { filter, aggregation }
}

function splitAggregation(input: string): [string, string | null] {
  const idx = input.indexOf('|')
  if (idx === -1) return [input.trim(), null]
  return [input.slice(0, idx).trim(), input.slice(idx + 1).trim()]
}

function parseAggregation(
  child: CondNode,
  tail: string,
): Extract<CondNode, { type: 'agg' }> {
  const m = tail.match(
    /^count\s*\(\s*([^)]*)\s*\)\s*(?:by\s+([A-Za-z0-9_.,\s]+))?\s*(>=|<=|==|>|<)\s*(\d+)\s*$/i,
  )
  if (!m) throw new Error(`Unsupported aggregation: ${tail}`)
  const field = m[1].trim() || undefined
  const by = m[2]
    ? m[2]
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    : undefined
  return {
    type: 'agg',
    child,
    fn: 'count',
    field,
    by,
    op: m[3] as '>' | '>=' | '<' | '<=' | '==',
    value: Number(m[4]),
  }
}

function tokenize(input: string): string[] {
  const tokens: string[] = []
  const re =
    /\s*(\(|\)|\band\b|\bor\b|\bnot\b|all of them|1 of them|all of [A-Za-z0-9_.*]+|\d+ of [A-Za-z0-9_.*]+|[A-Za-z0-9_.*]+)/gi
  let m: RegExpExecArray | null
  let consumed = 0
  const src = input.trim()
  while ((m = re.exec(src))) {
    if (m.index !== consumed && src.slice(consumed, m.index).trim()) {
      throw new Error(`Unexpected token near: ${src.slice(consumed)}`)
    }
    tokens.push(m[1])
    consumed = m.index + m[0].length
  }
  if (src.slice(consumed).trim()) throw new Error(`Unexpected token near: ${src.slice(consumed)}`)
  return tokens
}

class Parser {
  private i = 0
  private tokens: string[]
  constructor(tokens: string[]) {
    this.tokens = tokens
  }

  parseOr(): CondNode {
    let left = this.parseAnd()
    while (this.peek()?.toLowerCase() === 'or') {
      this.i += 1
      const right = this.parseAnd()
      left = { type: 'or', left, right }
    }
    return left
  }

  parseAnd(): CondNode {
    let left = this.parseNot()
    while (this.peek()?.toLowerCase() === 'and') {
      this.i += 1
      const right = this.parseNot()
      left = { type: 'and', left, right }
    }
    return left
  }

  parseNot(): CondNode {
    if (this.peek()?.toLowerCase() === 'not') {
      this.i += 1
      return { type: 'not', child: this.parseNot() }
    }
    return this.parsePrimary()
  }

  parsePrimary(): CondNode {
    const tok = this.peek()
    if (!tok) throw new Error('Unexpected end of condition')
    if (tok === '(') {
      this.i += 1
      const node = this.parseOr()
      if (this.peek() !== ')') throw new Error('Missing closing parenthesis')
      this.i += 1
      return node
    }
    this.i += 1
    const of = tok.match(/^(all|\d+) of (.+)$/i)
    if (of) {
      const q = of[1].toLowerCase() === 'all' ? 'all' : Number(of[1])
      return { type: 'of', quantifier: q, pattern: of[2] }
    }
    return { type: 'ident', name: tok }
  }

  peek(): string | undefined {
    return this.tokens[this.i]
  }

  expectEnd(): void {
    if (this.i !== this.tokens.length) {
      throw new Error(`Unexpected token: ${this.tokens[this.i]}`)
    }
  }
}

export function evalCondition(
  node: CondNode,
  matched: Record<string, boolean>,
  names: string[],
): boolean {
  switch (node.type) {
    case 'ident':
      if (node.name.endsWith('*')) {
        return names.filter((n) => glob(n, node.name)).some((n) => matched[n])
      }
      return Boolean(matched[node.name])
    case 'not':
      return !evalCondition(node.child, matched, names)
    case 'and':
      return evalCondition(node.left, matched, names) && evalCondition(node.right, matched, names)
    case 'or':
      return evalCondition(node.left, matched, names) || evalCondition(node.right, matched, names)
    case 'of': {
      const selected =
        node.pattern.toLowerCase() === 'them'
          ? names
          : names.filter((n) => glob(n, node.pattern))
      const hits = selected.filter((n) => matched[n]).length
      if (node.quantifier === 'all') return selected.length > 0 && hits === selected.length
      return hits >= node.quantifier
    }
    case 'agg':
      return evalCondition(node.child, matched, names)
  }
}

function glob(name: string, pattern: string): boolean {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')
  return new RegExp(`^${escaped}$`, 'i').test(name)
}
