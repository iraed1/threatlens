import type { Alert, AnomalyFinding, NormalizedEvent, Severity } from '../types'
import { lookupGeo } from '../data/intel'

export function detectAnomalies(events: NormalizedEvent[]): AnomalyFinding[] {
  return [...rareHours(events), ...rareParentChild(events), ...spikes(events), ...impossibleTravel(events)]
}

export function anomaliesToAlerts(findings: AnomalyFinding[], events: NormalizedEvent[]): Alert[] {
  const byId = new Map(events.map((e) => [e.id, e]))
  return findings.map((f) => {
    const related = f.eventIds.map((id) => byId.get(id)).filter(Boolean) as NormalizedEvent[]
    const last = related[related.length - 1]
    return {
      id: `an_${f.id}`,
      ruleId: f.kind,
      title: f.title,
      description: f.explanation,
      severity: f.severity,
      timestamp: last?.timestamp ?? new Date().toISOString(),
      epochMs: last?.epochMs ?? Date.now(),
      techniques: techniquesFor(f.kind),
      tactics: tacticsFor(f.kind),
      host: related.find((e) => e.host)?.host,
      user: related.find((e) => e.user)?.user,
      srcIp: related.find((e) => e.srcIp)?.srcIp,
      eventIds: f.eventIds,
      evidenceCount: f.eventIds.length,
      explanation: f.explanation,
      playbook: [
        'Treat statistical anomalies as leads, not verdicts.',
        'Compare against the identity’s historical baseline and change calendar.',
        'Pivot into surrounding events for the same user, host, and IP.',
        'Escalate if the anomaly coincides with Sigma detections.',
      ],
      triage: 'new',
      source: 'anomaly',
    }
  })
}

function rareHours(events: NormalizedEvent[]): AnomalyFinding[] {
  const logons = events.filter(
    (e) =>
      (e.action === 'ssh_login' || e.action === 'windows_logon') && e.outcome === 'success' && e.user,
  )
  const byUser = group(logons, (e) => e.user!)
  const findings: AnomalyFinding[] = []
  for (const [user, rows] of byUser) {
    if (rows.length < 4) continue
    const hours = new Array(24).fill(0) as number[]
    for (const r of rows) hours[new Date(r.epochMs).getUTCHours()] += 1
    const daytime = rows.filter((r) => {
      const h = new Date(r.epochMs).getUTCHours()
      return h >= 7 && h <= 19
    }).length
    for (const r of rows) {
      const h = new Date(r.epochMs).getUTCHours()
      const night = h >= 0 && h <= 5
      if (night && daytime >= 3 && hours[h] <= 2) {
        findings.push({
          id: `hour_${user}_${r.id}`,
          kind: 'rare-hour',
          title: `Rare logon hour for ${user}`,
          severity: night ? 'high' : 'medium',
          explanation: `${user} authenticated at ${r.timestamp} (UTC hour ${h}), which is rare relative to ${rows.length} successful logons in this dataset.`,
          eventIds: [r.id],
          score: night ? 0.86 : 0.7,
        })
      }
    }
  }
  return dedupe(findings)
}

function rareParentChild(events: NormalizedEvent[]): AnomalyFinding[] {
  const procs = events.filter((e) => e.process && e.parentProcess)
  const counts = new Map<string, NormalizedEvent[]>()
  for (const e of procs) {
    const key = `${base(e.parentProcess!)}→${base(e.process!)}`
    const list = counts.get(key) ?? []
    list.push(e)
    counts.set(key, list)
  }
  const findings: AnomalyFinding[] = []
  for (const [pair, rows] of counts) {
    if (rows.length === 1 && procs.length >= 5) {
      const e = rows[0]
      const suspicious = /powershell|cmd\.exe|bash|sh$|wscript|cscript/i.test(e.process ?? '')
      findings.push({
        id: `pc_${e.id}`,
        kind: 'rare-parent-child',
        title: `Rare parent-child process ${pair}`,
        severity: suspicious ? 'high' : 'medium',
        explanation: `Process lineage ${pair} was observed once. Rare parent-child pairs often indicate living-off-the-land execution or a webshell spawning a shell.`,
        eventIds: [e.id],
        score: suspicious ? 0.84 : 0.62,
      })
    }
  }
  return findings
}

function spikes(events: NormalizedEvent[]): AnomalyFinding[] {
  if (events.length < 30) return []
  const bucketMs = 5 * 60_000
  const buckets = new Map<number, NormalizedEvent[]>()
  for (const e of events) {
    const k = Math.floor(e.epochMs / bucketMs)
    const list = buckets.get(k) ?? []
    list.push(e)
    buckets.set(k, list)
  }
  const sizes = [...buckets.values()].map((b) => b.length)
  const mean = sizes.reduce((a, b) => a + b, 0) / sizes.length
  const variance = sizes.reduce((a, b) => a + (b - mean) ** 2, 0) / sizes.length
  const std = Math.sqrt(variance)
  const findings: AnomalyFinding[] = []
  for (const [k, rows] of buckets) {
    if (rows.length > mean + 3 * std && rows.length >= 20) {
      const fail = rows.filter((e) => e.outcome === 'failure').length
      findings.push({
        id: `spike_${k}`,
        kind: 'spike',
        title: `Event volume spike (${rows.length} events / 5 min)`,
        severity: fail > rows.length * 0.4 ? 'high' : 'medium',
        explanation: `A 5-minute window contained ${rows.length} events versus a baseline mean of ${mean.toFixed(1)} (σ=${std.toFixed(1)}). ${fail} of those events were failures.`,
        eventIds: rows.slice(0, 40).map((e) => e.id),
        score: Math.min(0.95, rows.length / (mean + 1) / 10),
      })
    }
  }
  return findings
}

function impossibleTravel(events: NormalizedEvent[]): AnomalyFinding[] {
  const logons = events
    .filter((e) => e.outcome === 'success' && e.user && e.srcIp && (e.action === 'ssh_login' || e.action === 'windows_logon'))
    .sort((a, b) => a.epochMs - b.epochMs)
  const byUser = group(logons, (e) => e.user!)
  const findings: AnomalyFinding[] = []
  for (const [user, rows] of byUser) {
    for (let i = 1; i < rows.length; i += 1) {
      const a = rows[i - 1]
      const b = rows[i]
      const ga = lookupGeo(a.srcIp)
      const gb = lookupGeo(b.srcIp)
      if (!ga || !gb) continue
      if (ga.countryCode === 'LAN' || gb.countryCode === 'LAN') continue
      if (ga.countryCode === '??' || gb.countryCode === '??') continue
      if (ga.countryCode !== gb.countryCode && b.epochMs - a.epochMs < 3 * 3_600_000) {
        findings.push({
          id: `travel_${a.id}_${b.id}`,
          kind: 'impossible-travel',
          title: `Impossible travel for ${user}`,
          severity: 'high' as Severity,
          explanation: `${user} authenticated from ${ga.country} (${a.srcIp}) and then ${gb.country} (${b.srcIp}) within ${Math.round((b.epochMs - a.epochMs) / 60000)} minutes. GeoIP is an offline demonstration lookup.`,
          eventIds: [a.id, b.id],
          score: 0.9,
        })
      }
    }
  }
  return findings
}

function group<T>(rows: T[], key: (row: T) => string): Map<string, T[]> {
  const map = new Map<string, T[]>()
  for (const row of rows) {
    const k = key(row)
    const list = map.get(k) ?? []
    list.push(row)
    map.set(k, list)
  }
  return map
}

function base(path: string): string {
  return path.split(/[/\\]/).pop() ?? path
}

function dedupe(findings: AnomalyFinding[]): AnomalyFinding[] {
  const seen = new Set<string>()
  return findings.filter((f) => {
    const k = `${f.kind}:${f.eventIds.join(',')}`
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
}

function techniquesFor(kind: AnomalyFinding['kind']): string[] {
  if (kind === 'impossible-travel' || kind === 'rare-hour') return ['T1078']
  if (kind === 'rare-parent-child') return ['T1059']
  return ['T1110']
}

function tacticsFor(kind: AnomalyFinding['kind']): string[] {
  if (kind === 'rare-parent-child') return ['Execution']
  if (kind === 'spike') return ['Credential Access']
  return ['Initial Access']
}
