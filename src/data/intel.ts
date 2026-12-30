import type { GeoRecord, IntelHit, NormalizedEvent, Severity } from '../types'

/** Offline, clearly-labeled demonstration GeoIP table. Not a live MaxMind feed. */
const GEO: { prefix: string; bits: number; rec: Omit<GeoRecord, 'ip' | 'note'> }[] = [
  { prefix: '185.220.101.0', bits: 24, rec: { country: 'Germany', countryCode: 'DE', city: 'Frankfurt', asn: 'AS205100 F3 Netze' } },
  { prefix: '91.234.0.0', bits: 16, rec: { country: 'France', countryCode: 'FR', city: 'Paris', asn: 'AS16276 OVH' } },
  { prefix: '203.0.113.0', bits: 24, rec: { country: 'Documentation', countryCode: 'ZZ', city: 'TEST-NET-3', asn: 'TEST' } },
  { prefix: '198.51.100.0', bits: 24, rec: { country: 'United States', countryCode: 'US', city: 'Ashburn', asn: 'TEST-NET-2 (demo mapping)' } },
  { prefix: '192.0.2.0', bits: 24, rec: { country: 'Documentation', countryCode: 'ZZ', city: 'TEST-NET-1', asn: 'TEST' } },
  { prefix: '45.155.205.0', bits: 24, rec: { country: 'Netherlands', countryCode: 'NL', city: 'Amsterdam', asn: 'AS202425 IP Volume' } },
  { prefix: '103.145.12.0', bits: 24, rec: { country: 'Singapore', countryCode: 'SG', city: 'Singapore', asn: 'AS135377 UCloud' } },
  { prefix: '10.0.0.0', bits: 8, rec: { country: 'Private', countryCode: 'LAN', city: 'RFC1918', asn: 'internal' } },
  { prefix: '172.16.0.0', bits: 12, rec: { country: 'Private', countryCode: 'LAN', city: 'RFC1918', asn: 'internal' } },
  { prefix: '192.168.0.0', bits: 16, rec: { country: 'Private', countryCode: 'LAN', city: 'RFC1918', asn: 'internal' } },
  { prefix: '8.8.8.0', bits: 24, rec: { country: 'United States', countryCode: 'US', city: 'Mountain View', asn: 'AS15169 Google' } },
  { prefix: '1.1.1.0', bits: 24, rec: { country: 'Australia', countryCode: 'AU', city: 'Sydney', asn: 'AS13335 Cloudflare' } },
]

export const IOC_LIST: { value: string; type: IntelHit['iocType']; source: string; severity: Severity }[] = [
  { value: '185.220.101.14', type: 'ip', source: 'ThreatLens demo intel (Tor exit / scanner)', severity: 'high' },
  { value: '91.234.33.18', type: 'ip', source: 'ThreatLens demo intel (follow-on C2)', severity: 'high' },
  { value: '45.155.205.77', type: 'ip', source: 'ThreatLens demo intel (password spray)', severity: 'medium' },
  { value: 'sqlmap', type: 'user-agent', source: 'Known offensive tool UA', severity: 'high' },
  { value: 'nikto', type: 'user-agent', source: 'Known offensive tool UA', severity: 'medium' },
  { value: 'gobuster', type: 'user-agent', source: 'Known offensive tool UA', severity: 'medium' },

  { value: 'nmap', type: 'user-agent', source: 'Known scanner UA', severity: 'low' },
  { value: '.thumbs.php', type: 'url', source: 'Demo webshell path', severity: 'critical' },
  { value: 'pastebin.com', type: 'domain', source: 'Common payload host (context-dependent)', severity: 'low' },
]

export function lookupGeo(ip: string | undefined): GeoRecord | null {
  if (!ip) return null
  const n = ipv4(ip)
  if (n === null) return null
  for (const row of GEO) {
    const base = ipv4(row.prefix)
    if (base === null) continue
    const mask = row.bits === 0 ? 0 : (~0 << (32 - row.bits)) >>> 0
    if ((n & mask) === (base & mask)) {
      return {
        ip,
        ...row.rec,
        note: 'Offline demonstration lookup bundled with ThreatLens. Not a live GeoIP service.',
      }
    }
  }
  return {
    ip,
    country: 'Unknown',
    countryCode: '??',
    note: 'No match in the bundled offline dataset.',
  }
}

export function matchIocs(events: NormalizedEvent[], extra: string[] = []): IntelHit[] {
  const hits: IntelHit[] = []
  const list = [
    ...IOC_LIST,
    ...extra
      .map((v) => v.trim())
      .filter(Boolean)
      .map((value) => ({
        value,
        type: guessType(value),
        source: 'Analyst IOC list',
        severity: 'medium' as Severity,
      })),
  ]
  for (const event of events) {
    const hay = `${event.srcIp ?? ''} ${event.url ?? ''} ${event.userAgent ?? ''} ${event.message} ${event.commandLine ?? ''} ${event.raw}`
    for (const ioc of list) {
      if (hay.toLowerCase().includes(ioc.value.toLowerCase())) {
        hits.push({
          eventId: event.id,
          ioc: ioc.value,
          iocType: ioc.type,
          source: ioc.source,
          severity: ioc.severity,
        })
      }
    }
  }
  return hits
}

function guessType(value: string): IntelHit['iocType'] {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)) return 'ip'
  if (/^[a-f0-9]{32,64}$/i.test(value)) return 'hash'
  if (value.includes('/')) return 'url'
  if (value.includes('.')) return 'domain'
  return 'user-agent'
}

function ipv4(ip: string): number | null {
  const p = ip.split('.').map(Number)
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0
}
