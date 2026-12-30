import { describe, expect, it } from 'vitest'
import { parseCondition, evalCondition } from './condition'
import { matchValue, parseFieldSpec } from './modifiers'
import { evaluateRule, loadSigmaRule } from './engine'
import { parseLinuxAuth } from '../parsers/linuxAuth'
import { parseWebAccess } from '../parsers/webAccess'
import { parseWindowsJson } from '../parsers/windows'
import { builtinRules } from '../rules'
import { ingestTexts } from '../parsers'
import { runDetection } from '../detect/pipeline'
import { hunt } from '../detect/hunt'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

describe('Sigma modifiers', () => {
  it('supports contains, startswith, endswith, re, and wildcards', () => {
    expect(matchValue('powershell.exe -enc AAAA', '-enc', ['contains'])).toBe(true)
    expect(matchValue('/uploads/.thumbs.php', '/uploads', ['startswith'])).toBe(true)
    expect(matchValue('C:\\\\Windows\\\\powershell.exe', 'powershell.exe', ['endswith'])).toBe(true)
    expect(matchValue('UNION SELECT', 'union\\s+select', ['re'])).toBe(true)
    expect(matchValue('admin', 'adm*', [])).toBe(true)
    expect(parseFieldSpec('CommandLine|contains|all').modifiers).toEqual(['contains', 'all'])
  })
})

describe('Sigma conditions', () => {
  it('evaluates and/or/not and 1 of', () => {
    const parsed = parseCondition('selection and not filter')
    expect(evalCondition(parsed.filter, { selection: true, filter: false }, ['selection', 'filter'])).toBe(true)
    const of = parseCondition('1 of selection*')
    expect(
      evalCondition(of.filter, { selection_a: false, selection_b: true, other: false }, [
        'selection_a',
        'selection_b',
        'other',
      ]),
    ).toBe(true)
    const grouped = parseCondition('(a or b) and not c')
    expect(evalCondition(grouped.filter, { a: false, b: true, c: false }, ['a', 'b', 'c'])).toBe(true)
  })

  it('parses count aggregations', () => {
    const parsed = parseCondition('selection | count() by srcIp > 8')
    expect(parsed.aggregation?.value).toBe(8)
    expect(parsed.aggregation?.by).toEqual(['srcIp'])
  })
})

describe('Sigma engine', () => {
  it('loads builtin rules without errors', () => {
    const rules = builtinRules()
    expect(rules.length).toBeGreaterThanOrEqual(18)
    expect(rules.every((r) => !r.error)).toBe(true)
  })

  it('detects SSH brute force via count/timeframe', () => {
    const lines = Array.from({ length: 12 }, (_, i) =>
      `Mar 18 03:05:${String(i).padStart(2, '0')} web-prod-01 sshd[${2200 + i}]: Failed password for deploy from 185.220.101.14 port ${51000 + i} ssh2`,
    )
    const events = parseLinuxAuth(lines.join('\n'), 'auth.log')
    const rule = loadSigmaRule(`
title: SSH Brute Force
id: test-brute
level: high
logsource:
  product: linux
  service: sshd
detection:
  selection:
    action: ssh_login
    outcome: failure
  timeframe: 10m
  condition: selection | count() by srcIp > 8
`)
    const alerts = evaluateRule(events, rule)
    expect(alerts.length).toBeGreaterThan(0)
    expect(alerts[0].srcIp).toBe('185.220.101.14')
    expect(alerts[0].evidenceCount).toBeGreaterThan(8)
  })

  it('detects SQLi and webshell in access logs', () => {
    const text = [
      '185.220.101.14 - - [18/Mar/2026:02:22:04 +0000] "GET /products.php?id=1 UNION SELECT username,password FROM users-- HTTP/1.1" 200 640 "-" "sqlmap/1.7.11"',
      '185.220.101.14 - - [18/Mar/2026:02:51:03 +0000] "GET /uploads/.thumbs.php?cmd=id HTTP/1.1" 200 44 "-" "Mozilla/5.0"',
    ].join('\n')
    const events = parseWebAccess(text, 'access.log', 'apache')
    const rules = builtinRules()
    const sqli = rules.find((r) => r.id === 'tl-web-sqli')!
    const shell = rules.find((r) => r.id === 'tl-web-shell')!
    expect(evaluateRule(events, sqli).length).toBeGreaterThan(0)
    expect(evaluateRule(events, shell).length).toBeGreaterThan(0)
  })

  it('detects encoded PowerShell and log clearing', () => {
    const events = parseWindowsJson(
      JSON.stringify([
        {
          EventID: 4688,
          TimeCreated: '2026-03-18T04:42:18.000Z',
          Computer: 'win-dc-01',
          NewProcessName: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
          CommandLine: 'powershell.exe -nop -w hidden -enc AAAA',
        },
        {
          EventID: 1102,
          TimeCreated: '2026-03-18T04:55:01.000Z',
          Computer: 'win-dc-01',
          SubjectUserName: 'helpdesk_svc',
        },
      ]),
      'win.json',
    )
    const rules = builtinRules()
    expect(evaluateRule(events, rules.find((r) => r.id === 'tl-encoded-powershell')!).length).toBeGreaterThan(0)
    expect(evaluateRule(events, rules.find((r) => r.id === 'tl-win-1102')!).length).toBeGreaterThan(0)
  })
})

describe('hunt query language', () => {
  it('filters by field and boolean operators', () => {
    const events = parseLinuxAuth(
      [
        'Mar 18 03:05:01 web-prod-01 sshd[2201]: Failed password for deploy from 185.220.101.14 port 51000 ssh2',
        'Mar 18 09:12:01 web-prod-01 sshd[1501]: Accepted publickey for deploy from 10.0.1.5 port 42001 ssh2',
      ].join('\n'),
      'auth.log',
    )
    const result = hunt(events, 'srcIp:185.220.101.14 AND outcome:failure')
    expect(result.error).toBeUndefined()
    expect(result.events).toHaveLength(1)
  })
})

describe('demo dataset end-to-end', () => {
  it('produces a mapped incident from the bundled attack story', () => {
    const dir = join(process.cwd(), 'public', 'demo')
    const files = [
      'auth.log',
      'apache-access.log',
      'nginx-access.log',
      'windows-security.json',
      'windows-security.xml',
      'vpn-sessions.csv',
    ].map((name) => ({ name, text: readFileSync(join(dir, name), 'utf8') }))
    const ingested = ingestTexts(files)
    expect(ingested.events.length).toBeGreaterThan(150)
    const output = runDetection(ingested.events, builtinRules())
    expect(output.alerts.length).toBeGreaterThan(8)
    expect(output.incidents.length).toBeGreaterThan(0)
    const techniques = new Set(output.alerts.flatMap((a) => a.techniques))
    expect(techniques.has('T1110') || techniques.has('T1110.001')).toBe(true)
    expect(techniques.has('T1190') || techniques.has('T1505.003')).toBe(true)
    expect(techniques.has('T1070.001')).toBe(true)
    const titles = output.alerts.map((a) => a.title.toLowerCase()).join(' | ')
    expect(titles).toMatch(/brute|spray/)
    expect(titles).toMatch(/sql|webshell|shell/)
    expect(titles).toMatch(/cleared|log/)
  })
})
