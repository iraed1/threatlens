export type LogSource =
  | 'linux-auth'
  | 'linux-syslog'
  | 'apache'
  | 'nginx'
  | 'windows-json'
  | 'windows-xml'
  | 'json'
  | 'csv'
  | 'unknown'

export type EventOutcome = 'success' | 'failure' | 'unknown'

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational'

export type TriageState = 'new' | 'investigating' | 'closed'

export interface NormalizedEvent {
  id: string
  timestamp: string
  epochMs: number
  source: LogSource
  sourceFile: string
  host?: string
  user?: string
  srcIp?: string
  dstIp?: string
  srcPort?: number
  dstPort?: number
  action?: string
  outcome?: EventOutcome
  category?: string
  process?: string
  parentProcess?: string
  commandLine?: string
  url?: string
  method?: string
  statusCode?: number
  userAgent?: string
  bytes?: number
  eventId?: number
  logonType?: number
  message: string
  raw: string
  fields: Record<string, string | number | boolean | null>
}

export interface SigmaLogsource {
  product?: string
  service?: string
  category?: string
  definition?: string
}

export interface SigmaRule {
  id: string
  title: string
  description?: string
  status?: string
  author?: string
  level: Severity
  logsource: SigmaLogsource
  tags: string[]
  references?: string[]
  falsepositives?: string[]
  detection: Record<string, unknown>
  raw: string
  builtin: boolean
  enabled: boolean
  error?: string
}

export interface Alert {
  id: string
  ruleId: string
  title: string
  description: string
  severity: Severity
  timestamp: string
  epochMs: number
  techniques: string[]
  tactics: string[]
  host?: string
  user?: string
  srcIp?: string
  eventIds: string[]
  evidenceCount: number
  explanation: string
  playbook: string[]
  triage: TriageState
  source: 'sigma' | 'anomaly' | 'intel'
  correlation?: {
    groupBy: Record<string, string>
    count: number
    timeframe?: string
  }
}

export interface Incident {
  id: string
  title: string
  severity: Severity
  start: string
  end: string
  hosts: string[]
  users: string[]
  srcIps: string[]
  alertIds: string[]
  techniques: string[]
  tactics: string[]
  summary: string
  killChain: KillChainStage[]
}

export interface KillChainStage {
  tactic: string
  tacticId: string
  alerts: string[]
  firstSeen: string
}

export interface GraphNode {
  id: string
  label: string
  kind: 'user' | 'host' | 'ip' | 'process'
  risk: number
}

export interface GraphEdge {
  id: string
  source: string
  target: string
  label: string
  weight: number
}

export interface HuntQueryResult {
  events: NormalizedEvent[]
  error?: string
  tookMs: number
}

export interface AnomalyFinding {
  id: string
  kind: 'rare-hour' | 'rare-parent-child' | 'spike' | 'impossible-travel'
  title: string
  severity: Severity
  explanation: string
  eventIds: string[]
  score: number
}

export interface IntelHit {
  eventId: string
  ioc: string
  iocType: 'ip' | 'domain' | 'hash' | 'user-agent' | 'url'
  source: string
  severity: Severity
}

export interface GeoRecord {
  ip: string
  country: string
  countryCode: string
  city?: string
  asn?: string
  note: string
}

export interface ParseProgress {
  phase: 'reading' | 'parsing' | 'detecting' | 'correlating' | 'done'
  file?: string
  parsed: number
  totalFiles: number
  currentFile: number
  message: string
}

export interface IngestResult {
  events: NormalizedEvent[]
  files: { name: string; source: LogSource; lines: number; events: number; errors: number }[]
  warnings: string[]
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  informational: 0,
}
