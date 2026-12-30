import { useCallback, useEffect, useMemo, useRef, useState, type RefObject } from 'react'
import {
  AlertTriangle,
  Binary,
  Crosshair,
  FileSearch,
  GitBranch,
  Globe,
  LayoutDashboard,
  Radar,
  ScrollText,
  Shield,
  Upload,
} from 'lucide-react'
import { dictionaries, type Lang } from './i18n'
import { builtinRules } from './rules'
import { loadSigmaRule } from './sigma/engine'
import { runDetection } from './detect/pipeline'
import { hunt } from './detect/hunt'
import { buildGraph } from './detect/incidents'
import { lookupGeo } from './data/intel'
import { TACTICS, TECHNIQUES } from './data/mitre'
import { exportHtmlReport, exportJson, printPdfReport } from './report/export'
import type {
  Alert,
  Incident,
  IngestResult,
  NormalizedEvent,
  Severity,
  SigmaRule,
  TriageState,
} from './types'
import { SEVERITY_ORDER } from './types'
import IngestWorker from './workers/ingest.worker.ts?worker'

type View =
  | 'overview'
  | 'ingest'
  | 'alerts'
  | 'hunt'
  | 'incidents'
  | 'attack'
  | 'graph'
  | 'rules'
  | 'intel'
  | 'reports'

const TRIAGE_KEY = 'threatlens.triage'

export default function App() {
  const [lang, setLang] = useState<Lang>('en')
  const t = dictionaries[lang]
  const [view, setView] = useState<View>('overview')
  const [rules, setRules] = useState<SigmaRule[]>(() => builtinRules())
  const [events, setEvents] = useState<NormalizedEvent[]>([])
  const [ingestMeta, setIngestMeta] = useState<IngestResult['files']>([])
  const [warnings, setWarnings] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState('')
  const [selectedAlert, setSelectedAlert] = useState<string | null>(null)
  const [selectedIncident, setSelectedIncident] = useState<string | null>(null)
  const [sevFilter, setSevFilter] = useState<'all' | Severity>('all')
  const [triageFilter, setTriageFilter] = useState<'all' | TriageState>('all')
  const [query, setQuery] = useState('')
  const [huntError, setHuntError] = useState<string | undefined>()
  const [huntEvents, setHuntEvents] = useState<NormalizedEvent[]>([])
  const [ruleDraft, setRuleDraft] = useState('')
  const [iocDraft, setIocDraft] = useState('')
  const [extraIocs, setExtraIocs] = useState<string[]>([])
  const [triage, setTriage] = useState<Record<string, TriageState>>(() => {
    try {
      return JSON.parse(localStorage.getItem(TRIAGE_KEY) ?? '{}') as Record<string, TriageState>
    } catch {
      return {}
    }
  })
  const fileRef = useRef<HTMLInputElement>(null)

  const detection = useMemo(
    () => runDetection(events, rules, extraIocs),
    [events, rules, extraIocs],
  )

  const alerts = useMemo(
    () =>
      detection.alerts.map((a) => ({
        ...a,
        triage: triage[a.id] ?? a.triage,
      })),
    [detection.alerts, triage],
  )

  const incidents = detection.incidents
  const graph = useMemo(() => buildGraph(alerts, events), [alerts, events])

  useEffect(() => {
    localStorage.setItem(TRIAGE_KEY, JSON.stringify(triage))
  }, [triage])

  useEffect(() => {
    document.documentElement.lang = lang
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr'
  }, [lang])

  const applyIngest = useCallback((result: IngestResult) => {
    setEvents(result.events)
    setIngestMeta(result.files)
    setWarnings(result.warnings)
    setHuntEvents(result.events)
    setView('overview')
    setStatus('')
  }, [])

  const parseFiles = useCallback(
    async (files: { name: string; text: string }[]) => {
      setBusy(true)
      setStatus(t.parsing)
      try {
        const result = await runWorker(files)
        applyIngest(result)
      } catch (err) {
        setStatus(err instanceof Error ? err.message : String(err))
      } finally {
        setBusy(false)
      }
    },
    [applyIngest, t.parsing],
  )

  const onDropFiles = async (list: FileList | File[]) => {
    const files = [...list]
    const payload = await Promise.all(
      files.map(async (f) => ({ name: f.name, text: await f.text() })),
    )
    await parseFiles(payload)
  }

  const loadDemo = async () => {
    setBusy(true)
    setStatus(t.parsing)
    try {
      const names = [
        'auth.log',
        'apache-access.log',
        'nginx-access.log',
        'windows-security.json',
        'windows-security.xml',
        'vpn-sessions.csv',
      ]
      const base = import.meta.env.BASE_URL
      const files = await Promise.all(
        names.map(async (name) => {
          const res = await fetch(`${base}demo/${name}`)
          if (!res.ok) throw new Error(`Failed to load demo file ${name}`)
          return { name, text: await res.text() }
        }),
      )
      const result = await runWorker(files)
      applyIngest(result)
    } catch (err) {
      setStatus(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  const filteredAlerts = alerts.filter((a) => {
    if (sevFilter !== 'all' && a.severity !== sevFilter) return false
    if (triageFilter !== 'all' && a.triage !== triageFilter) return false
    return true
  })

  const currentAlert = alerts.find((a) => a.id === selectedAlert) ?? filteredAlerts[0]
  const currentIncident = incidents.find((i) => i.id === selectedIncident) ?? incidents[0]

  const nav: { id: View; label: string; icon: typeof Shield }[] = [
    { id: 'overview', label: t.overview, icon: LayoutDashboard },
    { id: 'ingest', label: t.ingest, icon: Upload },
    { id: 'alerts', label: t.alerts, icon: AlertTriangle },
    { id: 'hunt', label: t.hunt, icon: FileSearch },
    { id: 'incidents', label: t.incidents, icon: GitBranch },
    { id: 'attack', label: t.attack, icon: Crosshair },
    { id: 'graph', label: t.graph, icon: Radar },
    { id: 'rules', label: t.rules, icon: ScrollText },
    { id: 'intel', label: t.intel, icon: Globe },
    { id: 'reports', label: t.reports, icon: Binary },
  ]

  return (
    <div className={`app ${lang === 'ar' ? 'rtl' : ''}`}>
      <aside className="sidebar">
        <div className="brand">
          <Logo />
          <div>
            <h1>{t.product}</h1>
            <p>{t.tagline}</p>
          </div>
        </div>
        <nav className="nav">
          {nav.map((item) => {
            const Icon = item.icon
            return (
              <button
                key={item.id}
                className={view === item.id ? 'active' : ''}
                onClick={() => setView(item.id)}
              >
                <Icon size={16} />
                {item.label}
              </button>
            )
          })}
        </nav>
        <div className="privacy">{t.privacy}</div>
      </aside>
      <div className="main">
        <header className="topbar">
          <h2>{nav.find((n) => n.id === view)?.label}</h2>
          <div className="actions">
            <button className="btn ghost" onClick={() => setLang(lang === 'en' ? 'ar' : 'en')}>
              {t.language}
            </button>
            <button className="btn primary" onClick={loadDemo} disabled={busy}>
              {t.demo}
            </button>
          </div>
        </header>
        <div className="content">
          {status && <p className="muted">{status}</p>}
          {view === 'overview' && (
            <Overview
              t={t}
              events={events}
              alerts={alerts}
              incidents={incidents}
              files={ingestMeta}
              onDemo={loadDemo}
              onIngest={() => setView('ingest')}
            />
          )}
          {view === 'ingest' && (
            <IngestView
              t={t}
              files={ingestMeta}
              warnings={warnings}
              busy={busy}
              fileRef={fileRef}
              onDropFiles={onDropFiles}
            />
          )}
          {view === 'alerts' && (
            <AlertsView
              t={t}
              alerts={filteredAlerts}
              events={events}
              current={currentAlert}
              sevFilter={sevFilter}
              triageFilter={triageFilter}
              onSev={setSevFilter}
              onTriageFilter={setTriageFilter}
              onSelect={setSelectedAlert}
              onTriage={(id, state) => setTriage((prev) => ({ ...prev, [id]: state }))}
            />
          )}
          {view === 'hunt' && (
            <HuntView
              t={t}
              query={query}
              setQuery={setQuery}
              error={huntError}
              events={huntEvents}
              onRun={() => {
                const result = hunt(events, query)
                setHuntError(result.error)
                setHuntEvents(result.events)
              }}
            />
          )}
          {view === 'incidents' && (
            <IncidentsView
              t={t}
              incidents={incidents}
              alerts={alerts}
              current={currentIncident}
              onSelect={setSelectedIncident}
            />
          )}
          {view === 'attack' && <AttackView t={t} alerts={alerts} />}
          {view === 'graph' && <GraphView graph={graph} />}
          {view === 'rules' && (
            <RulesView
              t={t}
              rules={rules}
              draft={ruleDraft}
              setDraft={setRuleDraft}
              onToggle={(id) =>
                setRules((prev) => prev.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)))
              }
              onAdd={(raw) => {
                const loaded = loadSigmaRule(raw, false)
                setRules((prev) => [loaded, ...prev])
                setRuleDraft('')
              }}
            />
          )}
          {view === 'intel' && (
            <IntelView
              t={t}
              events={events}
              hits={detection.intelHits}
              draft={iocDraft}
              setDraft={setIocDraft}
              onApply={() =>
                setExtraIocs(
                  iocDraft
                    .split(/\r?\n/)
                    .map((s) => s.trim())
                    .filter(Boolean),
                )
              }
            />
          )}
          {view === 'reports' && (
            <ReportsView t={t} events={events} alerts={alerts} incidents={incidents} />
          )}
        </div>
      </div>
    </div>
  )
}

function runWorker(files: { name: string; text: string }[]): Promise<IngestResult> {
  return new Promise((resolve, reject) => {
    const worker = new IngestWorker()
    worker.onmessage = (ev: MessageEvent<{ ok: boolean; result?: IngestResult; error?: string }>) => {
      worker.terminate()
      if (ev.data.ok && ev.data.result) resolve(ev.data.result)
      else reject(new Error(ev.data.error ?? 'Worker failed'))
    }
    worker.onerror = (err) => {
      worker.terminate()
      reject(err)
    }
    worker.postMessage({ files })
  })
}

function Logo() {
  return (
    <svg viewBox="0 0 64 64" fill="none" aria-hidden>
      <rect width="64" height="64" rx="14" fill="#0c1320" />
      <circle cx="32" cy="32" r="18" stroke="#3ee0c5" strokeWidth="2.4" />
      <circle cx="32" cy="32" r="8" stroke="#3ee0c5" strokeWidth="2.2" />
      <circle cx="32" cy="32" r="2.6" fill="#3ee0c5" />
      <path d="M32 8v8M32 48v8M8 32h8M48 32h8" stroke="#3ee0c5" strokeWidth="2.2" strokeLinecap="round" />
      <path d="M44 20l6-6" stroke="#f5a524" strokeWidth="2.2" strokeLinecap="round" />
    </svg>
  )
}

function Overview({
  t,
  events,
  alerts,
  incidents,
  files,
  onDemo,
  onIngest,
}: {
  t: (typeof dictionaries)['en']
  events: NormalizedEvent[]
  alerts: Alert[]
  incidents: Incident[]
  files: IngestResult['files']
  onDemo: () => void
  onIngest: () => void
}) {
  if (events.length === 0) {
    return (
      <div className="welcome">
        <div className="hero">
          <h2>{t.welcomeTitle}</h2>
          <p className="muted">{t.welcomeBody}</p>
          <div className="actions">
            <button className="btn primary" onClick={onDemo}>
              {t.demo}
            </button>
            <button className="btn" onClick={onIngest}>
              {t.ingest}
            </button>
          </div>
        </div>
      </div>
    )
  }
  const open = alerts.filter((a) => a.triage !== 'closed')
  const crit = alerts.filter((a) => a.severity === 'critical').length
  const techniques = new Set(alerts.flatMap((a) => a.techniques))
  const topIps = countBy(events.map((e) => e.srcIp).filter(Boolean) as string[]).slice(0, 6)
  return (
    <div className="grid">
      <div className="grid kpis">
        <Kpi label={t.events} value={events.length} />
        <Kpi label={t.openAlerts} value={open.length} />
        <Kpi label={t.critical} value={crit} />
        <Kpi label={t.techniques} value={techniques.size} />
      </div>
      <div className="grid two">
        <div className="card">
          <h3>{t.incidents}</h3>
          {incidents.slice(0, 5).map((inc) => (
            <div key={inc.id} style={{ marginBottom: 10 }}>
              <span className={`badge sev-${inc.severity}`}>{inc.severity}</span>{' '}
              <strong>{inc.title}</strong>
              <div className="muted ltr">{inc.summary}</div>
            </div>
          ))}
        </div>
        <div className="card">
          <h3>{t.sources}</h3>
          <table>
            <tbody>
              {files.map((f) => (
                <tr key={f.name}>
                  <td>{f.name}</td>
                  <td className="mono">{f.source}</td>
                  <td>{f.events}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <h3 style={{ marginTop: 16 }}>{t.ip}</h3>
              {topIps.map(([ip, n]) => (
            <div key={ip} className="muted">
              <span className="ltr mono">{ip}</span> · {lookupGeo(ip)?.country ?? '—'} · {n}
            </div>
          ))}
        </div>
      </div>
      <div className="card">
        <h3>{t.alerts}</h3>
        <AlertTable alerts={alerts.slice(0, 8)} />
      </div>
    </div>
  )
}

function Kpi({ label, value }: { label: string; value: number }) {
  return (
    <div className="card kpi">
      <div className="label">{label}</div>
      <div className="value">{value}</div>
    </div>
  )
}

function IngestView({
  t,
  files,
  warnings,
  busy,
  fileRef,
  onDropFiles,
}: {
  t: (typeof dictionaries)['en']
  files: IngestResult['files']
  warnings: string[]
  busy: boolean
  fileRef: RefObject<HTMLInputElement | null>
  onDropFiles: (files: FileList | File[]) => void
}) {
  const [over, setOver] = useState(false)
  return (
    <div className="grid">
      <div
        className={`drop ${over ? 'over' : ''}`}
        onDragOver={(e) => {
          e.preventDefault()
          setOver(true)
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault()
          setOver(false)
          if (e.dataTransfer.files.length) onDropFiles(e.dataTransfer.files)
        }}
        onClick={() => fileRef.current?.click()}
      >
        <Upload />
        <p>{t.drop}</p>
        <p className="muted">{t.dropHint}</p>
        <input
          ref={fileRef}
          type="file"
          multiple
          hidden
          onChange={(e) => e.target.files && onDropFiles(e.target.files)}
        />
      </div>
      {busy && <p>{t.parsing}</p>}
      {warnings.map((w) => (
        <p key={w} className="muted">
          {w}
        </p>
      ))}
      <div className="card table-wrap">
        <h3>{t.files}</h3>
        <table>
          <thead>
            <tr>
              <th>File</th>
              <th>Parser</th>
              <th>Lines</th>
              <th>Events</th>
            </tr>
          </thead>
          <tbody>
            {files.map((f) => (
              <tr key={f.name}>
                <td>{f.name}</td>
                <td className="mono">{f.source}</td>
                <td>{f.lines}</td>
                <td>{f.events}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function AlertsView({
  t,
  alerts,
  events,
  current,
  sevFilter,
  triageFilter,
  onSev,
  onTriageFilter,
  onSelect,
  onTriage,
}: {
  t: (typeof dictionaries)['en']
  alerts: Alert[]
  events: NormalizedEvent[]
  current?: Alert
  sevFilter: 'all' | Severity
  triageFilter: 'all' | TriageState
  onSev: (v: 'all' | Severity) => void
  onTriageFilter: (v: 'all' | TriageState) => void
  onSelect: (id: string) => void
  onTriage: (id: string, state: TriageState) => void
}) {
  const evidence = current ? events.filter((e) => current.eventIds.includes(e.id)).slice(0, 40) : []
  return (
    <div>
      <div className="filters">
        <select value={sevFilter} onChange={(e) => onSev(e.target.value as 'all' | Severity)}>
          <option value="all">{t.severity}</option>
          <option value="critical">{t.critical}</option>
          <option value="high">{t.high}</option>
          <option value="medium">{t.medium}</option>
          <option value="low">{t.low}</option>
        </select>
        <select
          value={triageFilter}
          onChange={(e) => onTriageFilter(e.target.value as 'all' | TriageState)}
        >
          <option value="all">{t.triage}</option>
          <option value="new">{t.new}</option>
          <option value="investigating">{t.investigating}</option>
          <option value="closed">{t.closed}</option>
        </select>
      </div>
      {alerts.length === 0 ? (
        <p className="muted">{t.emptyQueue}</p>
      ) : (
        <div className="split">
          <div className="card table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t.time}</th>
                  <th>{t.severity}</th>
                  <th>{t.rule}</th>
                  <th>{t.triage}</th>
                  <th>{t.ip}</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id} className="clickable" onClick={() => onSelect(a.id)}>
                    <td className="mono ltr">{a.timestamp.replace('T', ' ').slice(0, 19)}</td>
                    <td>
                      <span className={`badge sev-${a.severity}`}>{a.severity}</span>
                    </td>
                    <td>{a.title}</td>
                    <td>{t[a.triage]}</td>
                    <td className="mono ltr">{a.srcIp ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {current && (
            <div className="card">
              <span className={`badge sev-${current.severity}`}>{current.severity}</span>
              <h3 style={{ color: 'var(--text)', marginTop: 8 }}>{current.title}</h3>
              <p className="muted">{current.description}</p>
              <p>
                <strong>{t.explanation}:</strong> {current.explanation}
              </p>
              <p className="muted">
                {current.techniques.join(' · ')} · {current.host ?? '—'} · {current.user ?? '—'}
              </p>
              <div className="filters">
                {(['new', 'investigating', 'closed'] as TriageState[]).map((state) => (
                  <button
                    key={state}
                    className={`btn ${current.triage === state ? 'primary' : ''}`}
                    onClick={() => onTriage(current.id, state)}
                  >
                    {t[state]}
                  </button>
                ))}
              </div>
              <h3>{t.playbook}</h3>
              <ol className="playbook">
                {current.playbook.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
              <h3>{t.evidence}</h3>
              <div className="evidence">
                {evidence.map((e) => (
                  <div key={e.id}>{e.raw}</div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

function HuntView({
  t,
  query,
  setQuery,
  error,
  events,
  onRun,
}: {
  t: (typeof dictionaries)['en']
  query: string
  setQuery: (v: string) => void
  error?: string
  events: NormalizedEvent[]
  onRun: () => void
}) {
  return (
    <div>
      <div className="huntbar">
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t.search} />
        <button className="btn primary" onClick={onRun}>
          {t.run}
        </button>
      </div>
      {error && <p className="muted">{error}</p>}
      <p className="muted">
        {events.length} {t.events.toLowerCase()}
      </p>
      <div className="card table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t.time}</th>
              <th>Source</th>
              <th>{t.host}</th>
              <th>{t.user}</th>
              <th>{t.ip}</th>
              <th>Message</th>
            </tr>
          </thead>
          <tbody>
            {events.slice(0, 200).map((e) => (
              <tr key={e.id}>
                <td className="mono ltr">{e.timestamp.replace('T', ' ').slice(0, 19)}</td>
                <td className="mono">{e.source}</td>
                <td>{e.host ?? '—'}</td>
                <td>{e.user ?? '—'}</td>
                <td className="mono ltr">{e.srcIp ?? '—'}</td>
                <td>{e.message}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function IncidentsView({
  t,
  incidents,
  alerts,
  current,
  onSelect,
}: {
  t: (typeof dictionaries)['en']
  incidents: Incident[]
  alerts: Alert[]
  current?: Incident
  onSelect: (id: string) => void
}) {
  if (!current) return <p className="muted">{t.noData}</p>
  const related = alerts
    .filter((a) => current.alertIds.includes(a.id))
    .sort((a, b) => a.epochMs - b.epochMs)
  return (
    <div className="incidents-layout">
      <div className="card">
        {incidents.map((inc) => (
          <div
            key={inc.id}
            className="clickable"
            style={{ marginBottom: 12, cursor: 'pointer' }}
            onClick={() => onSelect(inc.id)}
          >
            <span className={`badge sev-${inc.severity}`}>{inc.severity}</span> <strong>{inc.title}</strong>
            <div className="muted">{inc.summary}</div>
          </div>
        ))}
      </div>
      <div className="card">
        <h3 style={{ color: 'var(--text)' }}>{current.title}</h3>
        <p className="muted ltr">{current.summary}</p>
        <p className="ltr">{t.techniques}: {current.techniques.join(', ')}</p>
        <h3>{t.killchain}</h3>
        <div className="kill">
          {current.killChain.map((stage) => (
            <div className="stage" key={stage.tactic}>
              <strong>{stage.tactic}</strong>
              <span className="muted">
                {stage.alerts.length} · {stage.firstSeen.slice(11, 19)}
              </span>
            </div>
          ))}
        </div>
        <h3>{t.timeline}</h3>
        <div className="timeline">
          {related.map((a) => (
            <div className="tl-item" key={a.id}>
              <div className="mono muted">{a.timestamp.replace('T', ' ').slice(0, 19)}</div>
              <div>
                <span className={`badge sev-${a.severity}`}>{a.severity}</span> {a.title}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

function AttackView({ t, alerts }: { t: (typeof dictionaries)['en']; alerts: Alert[] }) {
  const counts = new Map<string, number>()
  for (const a of alerts) for (const tech of a.techniques) counts.set(tech, (counts.get(tech) ?? 0) + 1)
  return (
    <div className="card">
      <h3>{t.matrix}</h3>
      <div className="matrix">
        {TACTICS.map((tactic) => (
          <div className="tactic" key={tactic.id}>
            <h4>
              {tactic.short}
              <br />
              {tactic.id}
            </h4>
            {TECHNIQUES.filter((tech) => tech.tacticId === tactic.id).map((tech) => {
              const n = counts.get(tech.id) ?? 0
              return (
                <div key={tech.id} className={`tech ${n > 1 ? 'hit' : n === 1 ? 'warm' : ''}`} title={tech.name}>
                  {tech.id} {n ? `· ${n}` : ''}
                </div>
              )
            })}
          </div>
        ))}
      </div>
    </div>
  )
}

function GraphView({ graph }: { graph: ReturnType<typeof buildGraph> }) {
  const width = 980
  const height = 540
  const columns: Record<string, number> = { ip: 70, host: 340, user: 610, process: 860 }
  const grouped = {
    ip: graph.nodes.filter((n) => n.kind === 'ip').slice(0, 10),
    host: graph.nodes.filter((n) => n.kind === 'host').slice(0, 8),
    user: graph.nodes.filter((n) => n.kind === 'user').slice(0, 10),
    process: graph.nodes.filter((n) => n.kind === 'process').slice(0, 8),
  }
  const positioned = (Object.keys(grouped) as (keyof typeof grouped)[]).flatMap((kind) => {
    const list = grouped[kind]
    return list.map((n, i) => ({
      ...n,
      x: columns[kind],
      y: 50 + ((i + 1) * (height - 80)) / (list.length + 1),
    }))
  })
  const byId = new Map(positioned.map((n) => [n.id, n]))
  const color = (kind: string) =>
    kind === 'ip' ? '#ff4d6d' : kind === 'host' ? '#3ee0c5' : kind === 'user' ? '#f5a524' : '#8b7cff'
  return (
    <div className="card">
      <div className="graph-wrap">
        <svg viewBox={`0 0 ${width} ${height}`} width="100%" height="100%">
          {graph.edges.map((e) => {
            const a = byId.get(e.source)
            const b = byId.get(e.target)
            if (!a || !b) return null
            return (
              <line
                key={e.id}
                x1={a.x}
                y1={a.y}
                x2={b.x}
                y2={b.y}
                stroke="#24344c"
                strokeWidth={Math.min(4, e.weight)}
              />
            )
          })}
          {positioned.map((n) => (
            <g key={n.id}>
              <circle cx={n.x} cy={n.y} r={8 + Math.min(8, n.risk)} fill={color(n.kind)} />
              <text x={n.x + 16} y={n.y + 4} fill="#d7e0ea" fontSize="12">
                {n.label.length > 22 ? `${n.label.slice(0, 20)}…` : n.label}
              </text>
            </g>
          ))}
        </svg>
      </div>
    </div>
  )
}

function RulesView({
  t,
  rules,
  draft,
  setDraft,
  onToggle,
  onAdd,
}: {
  t: (typeof dictionaries)['en']
  rules: SigmaRule[]
  draft: string
  setDraft: (v: string) => void
  onToggle: (id: string) => void
  onAdd: (raw: string) => void
}) {
  return (
    <div className="grid two">
      <div className="card">
        <table>
          <thead>
            <tr>
              <th>{t.rule}</th>
              <th>{t.severity}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id}>
                <td>
                  <strong>{r.title}</strong>
                  <div className="muted">
                    {r.builtin ? t.builtin : t.custom} · {r.tags.filter((x) => x.includes('t1')).join(' ')}
                    {r.error ? ` · ${r.error}` : ''}
                  </div>
                </td>
                <td>
                  <span className={`badge sev-${r.level}`}>{r.level}</span>
                </td>
                <td>
                  <button className="btn" onClick={() => onToggle(r.id)}>
                    {r.enabled ? t.enabled : t.disabled}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="card">
        <h3>{t.customRule}</h3>
        <textarea rows={14} style={{ width: '100%' }} value={draft} onChange={(e) => setDraft(e.target.value)} />
        <div className="actions" style={{ marginTop: 8 }}>
          <button className="btn primary" onClick={() => draft.trim() && onAdd(draft)}>
            {t.addRule}
          </button>
          <label className="btn">
            {t.uploadRule}
            <input
              type="file"
              accept=".yml,.yaml,.txt"
              hidden
              onChange={async (e) => {
                const file = e.target.files?.[0]
                if (!file) return
                onAdd(await file.text())
              }}
            />
          </label>
        </div>
      </div>
    </div>
  )
}

function IntelView({
  t,
  events,
  hits,
  draft,
  setDraft,
  onApply,
}: {
  t: (typeof dictionaries)['en']
  events: NormalizedEvent[]
  hits: { eventId: string; ioc: string; source: string; severity: string }[]
  draft: string
  setDraft: (v: string) => void
  onApply: () => void
}) {
  const ips = [...new Set(events.map((e) => e.srcIp).filter(Boolean))] as string[]
  return (
    <div className="grid two">
      <div className="card">
        <h3>GeoIP</h3>
        <p className="muted">{t.geoNote}</p>
        <table>
          <thead>
            <tr>
              <th>IP</th>
              <th>Country</th>
              <th>ASN</th>
            </tr>
          </thead>
          <tbody>
            {ips.slice(0, 20).map((ip) => {
              const g = lookupGeo(ip)
              return (
                <tr key={ip}>
                  <td className="mono">{ip}</td>
                  <td>
                    {g?.country} ({g?.countryCode})
                  </td>
                  <td className="muted">{g?.asn}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      <div className="card">
        <h3>IOC</h3>
        <textarea
          className="iocbox"
          rows={5}
          style={{ width: '100%' }}
          placeholder={t.iocPlaceholder}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
        />
        <button className="btn primary" style={{ marginTop: 8 }} onClick={onApply}>
          {t.applyIocs}
        </button>
        <table>
          <tbody>
            {groupHits(hits).map((h) => (
              <tr key={h.ioc}>
                <td className="mono ltr">{h.ioc}</td>
                <td>
                  {h.source} · {h.count}
                </td>
                <td>
                  <span className={`badge sev-${h.severity}`}>{h.severity}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function ReportsView({
  t,
  events,
  alerts,
  incidents,
}: {
  t: (typeof dictionaries)['en']
  events: NormalizedEvent[]
  alerts: Alert[]
  incidents: Incident[]
}) {
  return (
    <div className="card">
      <p className="muted">
        {events.length} {t.events.toLowerCase()} · {alerts.length} alerts · {incidents.length}{' '}
        {incidents.length === 1 ? 'incident' : 'incidents'}
      </p>
      {incidents.map((inc) => (
        <div key={inc.id} style={{ marginBottom: 12 }}>
          <span className={`badge sev-${inc.severity}`}>{inc.severity}</span> <strong>{inc.title}</strong>
          <div className="muted">{inc.summary}</div>
        </div>
      ))}
      <div className="actions">
        <button
          className="btn"
          onClick={() => exportJson({ generatedAt: new Date().toISOString(), incidents, alerts, events })}
        >
          {t.exportJson}
        </button>
        <button className="btn" onClick={() => exportHtmlReport({ incidents, alerts, events })}>
          {t.exportHtml}
        </button>
        <button className="btn primary" onClick={() => printPdfReport({ incidents, alerts, events })}>
          {t.exportPdf}
        </button>
      </div>
    </div>
  )
}

function AlertTable({ alerts }: { alerts: Alert[] }) {
  return (
    <table>
      <tbody>
        {alerts
          .slice()
          .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity])
          .map((a) => (
            <tr key={a.id}>
              <td>
                <span className={`badge sev-${a.severity}`}>{a.severity}</span>
              </td>
              <td>{a.title}</td>
              <td className="mono">{a.srcIp ?? a.host ?? '—'}</td>
            </tr>
          ))}
      </tbody>
    </table>
  )
}

function groupHits(
  hits: { eventId: string; ioc: string; source: string; severity: string }[],
): { ioc: string; source: string; severity: string; count: number }[] {
  const map = new Map<string, { ioc: string; source: string; severity: string; count: number }>()
  for (const hit of hits) {
    const cur = map.get(hit.ioc)
    if (cur) cur.count += 1
    else map.set(hit.ioc, { ioc: hit.ioc, source: hit.source, severity: hit.severity, count: 1 })
  }
  return [...map.values()].sort((a, b) => b.count - a.count)
}

function countBy(values: string[]): [string, number][] {
  const map = new Map<string, number>()
  for (const v of values) map.set(v, (map.get(v) ?? 0) + 1)
  return [...map.entries()].sort((a, b) => b[1] - a[1])
}
