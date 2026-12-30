import type { NormalizedEvent } from '../types'

const ALIASES: Record<string, string[]> = {
  EventID: ['eventId', 'event_id', 'EventID'],
  event_id: ['eventId', 'EventID'],
  Computer: ['host', 'Computer', 'Hostname'],
  Hostname: ['host', 'Computer'],
  host: ['host', 'Computer'],
  TargetUserName: ['user', 'TargetUserName', 'User'],
  SubjectUserName: ['user', 'SubjectUserName'],
  User: ['user', 'TargetUserName'],
  user: ['user', 'TargetUserName', 'User'],
  IpAddress: ['srcIp', 'IpAddress', 'SourceIp', 'src_ip'],
  SourceIp: ['srcIp', 'SourceIp', 'IpAddress'],
  src_ip: ['srcIp', 'IpAddress', 'SourceIp'],
  SourceIP: ['srcIp'],
  DestinationIp: ['dstIp', 'dst_ip'],
  CommandLine: ['commandLine', 'CommandLine', 'command_line'],
  command_line: ['commandLine', 'CommandLine'],
  Image: ['process', 'Image', 'NewProcessName'],
  NewProcessName: ['process', 'NewProcessName', 'Image'],
  ParentImage: ['parentProcess', 'ParentImage', 'ParentProcessName'],
  ParentProcessName: ['parentProcess', 'ParentProcessName'],
  LogonType: ['logonType', 'LogonType'],
  url: ['url', 'cs-uri', 'request'],
  uri: ['url'],
  request: ['url'],
  'cs-uri-query': ['url'],
  'c-uri': ['url'],
  method: ['method', 'cs-method'],
  'cs-method': ['method'],
  status: ['statusCode', 'status'],
  'sc-status': ['statusCode'],
  useragent: ['userAgent', 'useragent', 'cs-user-agent'],
  'cs-user-agent': ['userAgent'],
  'c-useragent': ['userAgent'],
  message: ['message'],
  Message: ['message'],
  process: ['process', 'program'],
  action: ['action'],
  outcome: ['outcome'],
  category: ['category'],
}

export function eventField(event: NormalizedEvent, field: string): string | undefined {
  const direct = read(event, field)
  if (direct !== undefined) return direct
  const aliases = ALIASES[field] ?? ALIASES[field.toLowerCase()]
  if (aliases) {
    for (const alias of aliases) {
      const v = read(event, alias)
      if (v !== undefined) return v
    }
  }
  const lower = field.toLowerCase()
  for (const [k, v] of Object.entries(event.fields)) {
    if (k.toLowerCase() === lower && v !== null && v !== undefined) return String(v)
  }
  return undefined
}

function read(event: NormalizedEvent, key: string): string | undefined {
  const rec = event as unknown as Record<string, unknown>
  if (key in rec && rec[key] !== undefined && rec[key] !== null && typeof rec[key] !== 'object') {
    return String(rec[key])
  }
  const f = event.fields[key]
  if (f !== undefined && f !== null) return String(f)
  return undefined
}

export function haystack(event: NormalizedEvent): string {
  return [
    event.message,
    event.raw,
    event.url,
    event.commandLine,
    event.userAgent,
    event.user,
    event.srcIp,
    event.host,
    event.process,
    event.action,
  ]
    .filter(Boolean)
    .join(' ')
}
