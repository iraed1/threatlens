import type { Alert, Incident, NormalizedEvent } from '../types'
import { lookupGeo } from '../data/intel'

export function download(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

export function exportJson(payload: unknown, filename = 'threatlens-export.json'): void {
  download(filename, JSON.stringify(payload, null, 2), 'application/json')
}

export function buildHtmlReport(opts: {
  incidents: Incident[]
  alerts: Alert[]
  events: NormalizedEvent[]
  generatedAt: string
}): string {
  const { incidents, alerts, events, generatedAt } = opts
  const rows = incidents
    .map((inc) => {
      const related = alerts.filter((a) => inc.alertIds.includes(a.id))
      return `<section class="inc">
        <h2>${escapeHtml(inc.title)}</h2>
        <p><strong>Severity:</strong> ${inc.severity} · <strong>Window:</strong> ${inc.start} → ${inc.end}</p>
        <p>${escapeHtml(inc.summary)}</p>
        <p><strong>ATT&CK:</strong> ${inc.techniques.join(', ') || 'n/a'}</p>
        <p><strong>Hosts:</strong> ${inc.hosts.join(', ') || 'n/a'} · <strong>Users:</strong> ${inc.users.join(', ') || 'n/a'} · <strong>IPs:</strong> ${inc.srcIps
          .map((ip) => `${ip} (${lookupGeo(ip)?.country ?? '?'})`)
          .join(', ')}</p>
        <h3>Kill chain</h3>
        <ol>${inc.killChain.map((s) => `<li>${escapeHtml(s.tactic)} (${s.alerts.length} alerts, first ${s.firstSeen})</li>`).join('')}</ol>
        <h3>Alerts</h3>
        <table><thead><tr><th>Time</th><th>Severity</th><th>Title</th><th>Evidence</th></tr></thead>
        <tbody>${related
          .map(
            (a) =>
              `<tr><td>${a.timestamp}</td><td>${a.severity}</td><td>${escapeHtml(a.title)}</td><td>${a.evidenceCount}</td></tr>`,
          )
          .join('')}</tbody></table>
      </section>`
    })
    .join('\n')

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/>
<title>ThreatLens Incident Report</title>
<style>
  body{font-family:IBM Plex Sans,Segoe UI,sans-serif;background:#0b1220;color:#e6eef7;margin:40px;line-height:1.5}
  h1{color:#3ee0c5} h2{color:#f5a524} table{border-collapse:collapse;width:100%;margin:12px 0}
  td,th{border:1px solid #243044;padding:6px 8px;text-align:left} .inc{border:1px solid #243044;padding:16px;margin:18px 0;border-radius:10px}
  .muted{color:#8aa0b5}
</style></head>
<body>
  <h1>ThreatLens Incident Report</h1>
  <p class="muted">Generated ${escapeHtml(generatedAt)} · ${events.length} events · ${alerts.length} alerts · ${incidents.length} incidents</p>
  <p class="muted">This report was produced entirely in the browser. No logs were uploaded to a server.</p>
  ${rows || '<p>No incidents in the current workspace.</p>'}
</body></html>`
}

export function exportHtmlReport(opts: {
  incidents: Incident[]
  alerts: Alert[]
  events: NormalizedEvent[]
}): void {
  const html = buildHtmlReport({ ...opts, generatedAt: new Date().toISOString() })
  download('threatlens-incident-report.html', html, 'text/html')
}

export function printPdfReport(opts: {
  incidents: Incident[]
  alerts: Alert[]
  events: NormalizedEvent[]
}): void {
  const html = buildHtmlReport({ ...opts, generatedAt: new Date().toISOString() })
  const w = window.open('', '_blank')
  if (!w) return
  w.document.write(html)
  w.document.close()
  w.focus()
  w.print()
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}
