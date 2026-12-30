import type { Alert, GraphEdge, GraphNode, Incident, KillChainStage, NormalizedEvent, Severity } from '../types'
import { SEVERITY_ORDER } from '../types'
import { TACTIC_ORDER, TACTICS, techniqueById } from '../data/mitre'

export function correlateIncidents(alerts: Alert[]): Incident[] {
  const parent = alerts.map((_, i) => i)
  const find = (i: number): number => (parent[i] === i ? i : (parent[i] = find(parent[i])))
  const union = (a: number, b: number) => {
    const pa = find(a)
    const pb = find(b)
    if (pa !== pb) parent[pb] = pa
  }

  for (let i = 0; i < alerts.length; i += 1) {
    for (let j = i + 1; j < alerts.length; j += 1) {
      if (related(alerts[i], alerts[j])) union(i, j)
    }
  }

  const groups = new Map<number, Alert[]>()
  alerts.forEach((alert, i) => {
    const root = find(i)
    const list = groups.get(root) ?? []
    list.push(alert)
    groups.set(root, list)
  })

  const incidents: Incident[] = []
  let n = 1
  for (const group of groups.values()) {
    if (group.length === 0) continue
    group.sort((a, b) => a.epochMs - b.epochMs)
    const severity = group.reduce<Severity>(
      (best, a) => (SEVERITY_ORDER[a.severity] > SEVERITY_ORDER[best] ? a.severity : best),
      'informational',
    )
    const hosts = uniq(group.map((a) => a.host))
    const users = uniq(group.map((a) => a.user))
    const srcIps = uniq(group.map((a) => a.srcIp))
    const techniques = uniq(group.flatMap((a) => a.techniques))
    const tactics = uniq(group.flatMap((a) => a.tactics))
    const title = incidentTitle(group, srcIps, hosts)
    incidents.push({
      id: `inc_${n.toString().padStart(3, '0')}`,
      title,
      severity,
      start: group[0].timestamp,
      end: group[group.length - 1].timestamp,
      hosts,
      users,
      srcIps,
      alertIds: group.map((a) => a.id),
      techniques,
      tactics,
      summary: `${group.length} correlated alerts across ${hosts.join(', ') || 'unknown hosts'} involving ${users.join(', ') || 'unknown users'}. Source IPs: ${srcIps.join(', ') || 'n/a'}.`,
      killChain: buildKillChain(group),
    })
    n += 1
  }
  incidents.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || b.alertIds.length - a.alertIds.length)
  return incidents
}

export function buildGraph(alerts: Alert[], events: NormalizedEvent[]): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const nodes = new Map<string, GraphNode>()
  const edges = new Map<string, GraphEdge>()
  const bump = (id: string, label: string, kind: GraphNode['kind'], risk: number) => {
    const cur = nodes.get(id)
    if (cur) cur.risk = Math.max(cur.risk, risk)
    else nodes.set(id, { id, label, kind, risk })
  }
  const link = (a: string, b: string, label: string) => {
    const id = `${a}|${b}|${label}`
    const cur = edges.get(id)
    if (cur) cur.weight += 1
    else edges.set(id, { id, source: a, target: b, label, weight: 1 })
  }

  const interesting = new Set(alerts.flatMap((a) => a.eventIds))
  const subset = events.filter((e) => interesting.has(e.id)).slice(0, 400)
  for (const e of subset) {
    const risk = 2
    if (e.user) bump(`user:${e.user}`, e.user, 'user', risk)
    if (e.host) bump(`host:${e.host}`, e.host, 'host', risk)
    if (e.srcIp) bump(`ip:${e.srcIp}`, e.srcIp, 'ip', risk + 1)
    if (e.process && interestingProcess(e.process)) bump(`proc:${short(e.process)}`, short(e.process), 'process', risk)
    if (e.srcIp && e.host) link(`ip:${e.srcIp}`, `host:${e.host}`, e.action ?? 'access')
    if (e.user && e.host) link(`user:${e.user}`, `host:${e.host}`, 'session')
    if (e.user && e.srcIp) link(`ip:${e.srcIp}`, `user:${e.user}`, 'auth')
    if (e.process && e.host && interestingProcess(e.process)) link(`host:${e.host}`, `proc:${short(e.process)}`, 'exec')
  }
  for (const alert of alerts) {
    const risk = SEVERITY_ORDER[alert.severity] + 1
    if (alert.srcIp) bump(`ip:${alert.srcIp}`, alert.srcIp, 'ip', risk)
    if (alert.host) bump(`host:${alert.host}`, alert.host, 'host', risk)
    if (alert.user) bump(`user:${alert.user}`, alert.user, 'user', risk)
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] }
}

function related(a: Alert, b: Alert): boolean {
  const dt = Math.abs(a.epochMs - b.epochMs)
  if (dt > 12 * 3_600_000) return false
  if (a.srcIp && a.srcIp === b.srcIp) return true
  if (a.host && a.host === b.host && a.user && a.user === b.user) return true
  if (a.host && a.host === b.host && dt < 2 * 3_600_000) return true
  if (a.user && a.user === b.user && dt < 2 * 3_600_000) return true
  return false
}

function buildKillChain(alerts: Alert[]): KillChainStage[] {
  const stages: KillChainStage[] = []
  for (const tactic of TACTIC_ORDER) {
    const hits = alerts.filter((a) => a.tactics.includes(tactic) || a.techniques.some((t) => techniqueById(t)?.tactic === tactic))
    if (hits.length === 0) continue
    const meta = TACTICS.find((t) => t.name === tactic)
    stages.push({
      tactic,
      tacticId: meta?.id ?? '',
      alerts: hits.map((h) => h.id),
      firstSeen: hits[0].timestamp,
    })
  }
  return stages
}

function incidentTitle(alerts: Alert[], ips: string[], hosts: string[]): string {
  const tactics = new Set(alerts.flatMap((a) => a.tactics))
  if (tactics.size >= 4) {
    const where = hosts.slice(0, 2).join(' / ') || 'multiple assets'
    const who = ips[0] ? ` involving ${ips[0]}` : ''
    return `Multi-stage intrusion on ${where}${who}`
  }
  const top = [...alerts].sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity])[0]
  const where = hosts[0] ?? 'multiple assets'
  const who = ips[0] ? ` from ${ips[0]}` : ''
  return `${top.title} on ${where}${who}`
}

function interestingProcess(path: string): boolean {
  return /powershell|pwsh|cmd\.exe|bash|cron|wget|curl|wmi|python/i.test(path)
}

function uniq(values: (string | undefined)[]): string[] {
  return [...new Set(values.filter((v): v is string => Boolean(v)))]
}

function short(path: string): string {
  return path.split(/[/\\]/).pop() ?? path
}
