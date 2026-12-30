import { describe, expect, it } from 'vitest'
import { hunt } from './hunt'
import type { NormalizedEvent } from '../types'

function ev(partial: Partial<NormalizedEvent>): NormalizedEvent {
  return {
    id: '1',
    timestamp: '2026-03-18T00:00:00.000Z',
    epochMs: 0,
    source: 'json',
    sourceFile: 'x',
    message: 'hello world',
    raw: 'hello world',
    fields: {},
    ...partial,
  }
}

describe('hunt', () => {
  it('supports NOT and wildcards', () => {
    const events = [
      ev({ id: 'a', srcIp: '10.0.0.1', message: 'ok' }),
      ev({ id: 'b', srcIp: '185.220.101.14', message: 'fail' }),
    ]
    expect(hunt(events, 'NOT srcIp:10.0.0.1').events).toHaveLength(1)
    expect(hunt(events, 'srcIp:185.*').events[0].id).toBe('b')
  })
})
