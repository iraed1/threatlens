import type { NormalizedEvent } from '../types'
import { ipv4, nextId, parseSyslogTimestamp, toIso } from './util'

const LINE =
  /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s]+)(?:\[(\d+)\])?:\s+(.*)$/

export function looksLikeLinuxAuth(sample: string): boolean {
  const lines = sample.split(/\r?\n/).filter(Boolean).slice(0, 40)
  let hits = 0
  for (const line of lines) {
    if (
      LINE.test(line) &&
      /(sshd|sudo|useradd|usermod|groupadd|passwd|su\[|systemd-logind|CRON|userdel)/i.test(line)
    ) {
      hits += 1
    }
  }
  return hits >= 1 && hits / Math.max(lines.length, 1) >= 0.2
}

export function parseLinuxAuth(text: string, sourceFile: string, year = 2026): NormalizedEvent[] {
  const events: NormalizedEvent[] = []
  for (const raw of text.split(/\r?\n/)) {
    if (!raw.trim()) continue
    const m = raw.match(LINE)
    if (!m) continue
    const date = parseSyslogTimestamp(m[1], year)
    if (!date) continue
    const host = m[2]
    const proc = m[3]
    const message = m[5]
    const event = classifyAuth(message, proc)
    events.push({
      id: nextId(),
      timestamp: toIso(date),
      epochMs: date.getTime(),
      source: proc === 'sshd' || proc === 'sudo' || proc.startsWith('user') ? 'linux-auth' : 'linux-syslog',
      sourceFile,
      host,
      user: event.user,
      srcIp: event.srcIp,
      srcPort: event.srcPort,
      action: event.action,
      outcome: event.outcome,
      category: event.category,
      process: proc.replace(/\[\d+\]$/, ''),
      commandLine: event.commandLine,
      message,
      raw,
      fields: {
        program: proc,
        pid: m[4] ?? null,
        ...event.fields,
      },
    })
  }
  return events
}

function classifyAuth(message: string, proc: string) {
  const fields: Record<string, string | number | boolean | null> = {}
  let user: string | undefined
  let srcIp: string | undefined
  let srcPort: number | undefined
  let action = proc
  let outcome: NormalizedEvent['outcome'] = 'unknown'
  let category = 'host'
  let commandLine: string | undefined

  const failedInvalid = message.match(
    /Failed password for invalid user (\S+) from (\S+) port (\d+)/,
  )
  const failed = message.match(/Failed password for (\S+) from (\S+) port (\d+)/)
  const accepted = message.match(/Accepted (?:password|publickey) for (\S+) from (\S+) port (\d+)/)
  const invalidUser = message.match(/Invalid user (\S+) from (\S+)(?: port (\d+))?/)
  const disconnect = message.match(/Disconnected from (?:invalid user |authenticating user )?(\S+) (\S+) port (\d+)/)
  const sessionOpen = message.match(/session opened for user (\S+)/)
  const sessionClose = message.match(/session closed for user (\S+)/)
  const sudo = message.match(
    /^\s*(\S+)\s+:\s+TTY=\S+\s+;\s+PWD=(\S+)\s+;\s+USER=(\S+)\s+;\s+COMMAND=(.*)$/,
  )
  const sudoFail = message.match(/^\s*(\S+)\s+:\s+.*authentication failure/)
  const newUser = message.match(/new user: name=([^,]+)/)
  const addGroup = message.match(/add '([^']+)' to group '([^']+)'/)
  const cron = message.match(/\((\S+)\) CMD \((.+)\)$/)

  if (failedInvalid) {
    user = failedInvalid[1]
    srcIp = failedInvalid[2]
    srcPort = Number(failedInvalid[3])
    action = 'ssh_login'
    outcome = 'failure'
    category = 'authentication'
    fields.invalid_user = true
  } else if (failed) {
    user = failed[1]
    srcIp = failed[2]
    srcPort = Number(failed[3])
    action = 'ssh_login'
    outcome = 'failure'
    category = 'authentication'
  } else if (accepted) {
    user = accepted[1]
    srcIp = accepted[2]
    srcPort = Number(accepted[3])
    action = 'ssh_login'
    outcome = 'success'
    category = 'authentication'
  } else if (invalidUser) {
    user = invalidUser[1]
    srcIp = invalidUser[2]
    srcPort = invalidUser[3] ? Number(invalidUser[3]) : undefined
    action = 'ssh_invalid_user'
    outcome = 'failure'
    category = 'authentication'
  } else if (disconnect) {
    user = disconnect[1]
    srcIp = disconnect[2]
    srcPort = Number(disconnect[3])
    action = 'ssh_disconnect'
    category = 'authentication'
  } else if (sudo) {
    user = sudo[1]
    commandLine = sudo[4]
    action = 'sudo'
    outcome = message.includes('authentication failure') ? 'failure' : 'success'
    category = 'privilege'
    fields.target_user = sudo[3]
    fields.pwd = sudo[2]
  } else if (sudoFail) {
    user = sudoFail[1]
    action = 'sudo'
    outcome = 'failure'
    category = 'privilege'
  } else if (newUser) {
    user = newUser[1].trim()
    action = 'useradd'
    outcome = 'success'
    category = 'iam'
  } else if (addGroup) {
    user = addGroup[1]
    action = 'group_add'
    outcome = 'success'
    category = 'iam'
    fields.group = addGroup[2]
  } else if (sessionOpen) {
    user = sessionOpen[1]
    action = 'session_open'
    outcome = 'success'
    category = 'authentication'
  } else if (sessionClose) {
    user = sessionClose[1]
    action = 'session_close'
    category = 'authentication'
  } else if (cron) {
    user = cron[1]
    commandLine = cron[2]
    action = 'cron'
    category = 'execution'
  } else if (/authentication failure/i.test(message)) {
    action = 'auth_failure'
    outcome = 'failure'
    category = 'authentication'
    user = message.match(/user=(\S+)/)?.[1]
    srcIp = ipv4(message)
  }

  if (!srcIp) srcIp = ipv4(message)
  return { user, srcIp, srcPort, action, outcome, category, commandLine, fields }
}
