import { describe, expect, it } from 'vitest'
import { parseWebAccess } from '../parsers/webAccess'
import { builtinRules } from '../rules'
import { evaluateRule } from '../sigma/engine'

describe('web attack rules', () => {
  it('fires xss, traversal, and lfi', () => {
    const text = [
      '185.220.101.14 - - [18/Mar/2026:02:28:11 +0000] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 200 1840 "-" "sqlmap/1.7.11"',
      '185.220.101.14 - - [18/Mar/2026:02:33:02 +0000] "GET /search.php?q=<script>alert(1)</script> HTTP/1.1" 200 880 "-" "Mozilla/5.0"',
      '185.220.101.14 - - [18/Mar/2026:02:41:07 +0000] "GET /index.php?page=php://filter/convert.base64-encode/resource=config.php HTTP/1.1" 200 2201 "-" "Mozilla/5.0"',
    ].join('\n')
    const events = parseWebAccess(text, 'access.log')
    const rules = builtinRules()
    const ids = ['tl-web-traversal', 'tl-web-xss', 'tl-web-lfi']
    for (const id of ids) {
      const rule = rules.find((r) => r.id === id)!
      const alerts = evaluateRule(events, rule)
      expect(alerts.length, `${id} ${rule.error ?? ''} ${JSON.stringify(rule.detection)}`).toBeGreaterThan(0)
    }
  })
})
