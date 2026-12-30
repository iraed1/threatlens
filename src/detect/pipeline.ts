import type { Alert, AnomalyFinding, Incident, IntelHit, NormalizedEvent, SigmaRule } from '../types'
import { evaluateRules } from '../sigma/engine'
import { anomaliesToAlerts, detectAnomalies } from './anomalies'
import { correlateIncidents } from './incidents'
import { matchIocs } from '../data/intel'

export interface DetectionOutput {
  alerts: Alert[]
  incidents: Incident[]
  anomalies: AnomalyFinding[]
  intelHits: IntelHit[]
}

export function runDetection(
  events: NormalizedEvent[],
  rules: SigmaRule[],
  extraIocs: string[] = [],
): DetectionOutput {
  const sigmaAlerts = evaluateRules(events, rules)
  const anomalies = detectAnomalies(events)
  const anomalyAlerts = anomaliesToAlerts(anomalies, events)
  const intelHits = matchIocs(events, extraIocs)
  const intelAlerts = intelToAlerts(intelHits, events)
  const alerts = [...sigmaAlerts, ...anomalyAlerts, ...intelAlerts].sort((a, b) => b.epochMs - a.epochMs)
  const incidents = correlateIncidents(alerts.filter((a) => a.severity !== 'informational' && a.severity !== 'low'))
  return { alerts, incidents, anomalies, intelHits }
}

function intelToAlerts(hits: IntelHit[], events: NormalizedEvent[]): Alert[] {
  const byIoc = new Map<string, IntelHit[]>()
  for (const hit of hits) {
    if (hit.severity === 'low') continue
    const list = byIoc.get(hit.ioc) ?? []
    list.push(hit)
    byIoc.set(hit.ioc, list)
  }
  const byId = new Map(events.map((e) => [e.id, e]))
  const alerts: Alert[] = []
  for (const [ioc, group] of byIoc) {
    const related = group.map((h) => byId.get(h.eventId)).filter(Boolean) as NormalizedEvent[]
    if (related.length === 0) continue
    related.sort((a, b) => a.epochMs - b.epochMs)
    const last = related[related.length - 1]
    const sev = group[0].severity
    alerts.push({
      id: `ioc_${ioc}_${last.id}`,
      ruleId: 'ioc-match',
      title: `Threat intel match: ${ioc}`,
      description: `${group.length} events matched IOC ${ioc} (${group[0].source}).`,
      severity: sev,
      timestamp: last.timestamp,
      epochMs: last.epochMs,
      techniques: ['T1071'],
      tactics: ['Command and Control'],
      host: related.find((e) => e.host)?.host,
      user: related.find((e) => e.user)?.user,
      srcIp: related.find((e) => e.srcIp)?.srcIp,
      eventIds: [...new Set(related.map((e) => e.id))],
      evidenceCount: related.length,
      explanation: `Bundled or analyst-supplied intelligence matched ${ioc} in ${related.length} events. Offline IOC matching; no network lookup was performed.`,
      playbook: [
        'Confirm the IOC is still considered malicious and not a shared CDN or scanner.',
        'Pivot on the indicator across all ingested sources.',
        'Block at the perimeter if the activity is unauthorized.',
        'Document the intel source and confidence.',
      ],
      triage: 'new',
      source: 'intel',
    })
  }
  return alerts
}
