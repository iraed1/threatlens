export interface Technique {
  id: string
  name: string
  tactic: string
  tacticId: string
}

export const TACTICS: { id: string; name: string; short: string }[] = [
  { id: 'TA0043', name: 'Reconnaissance', short: 'Recon' },
  { id: 'TA0042', name: 'Resource Development', short: 'Resource' },
  { id: 'TA0001', name: 'Initial Access', short: 'Initial' },
  { id: 'TA0002', name: 'Execution', short: 'Exec' },
  { id: 'TA0003', name: 'Persistence', short: 'Persist' },
  { id: 'TA0004', name: 'Privilege Escalation', short: 'PrivEsc' },
  { id: 'TA0005', name: 'Defense Evasion', short: 'Evasion' },
  { id: 'TA0006', name: 'Credential Access', short: 'Creds' },
  { id: 'TA0007', name: 'Discovery', short: 'Discover' },
  { id: 'TA0008', name: 'Lateral Movement', short: 'Lateral' },
  { id: 'TA0009', name: 'Collection', short: 'Collect' },
  { id: 'TA0011', name: 'Command and Control', short: 'C2' },
  { id: 'TA0010', name: 'Exfiltration', short: 'Exfil' },
  { id: 'TA0040', name: 'Impact', short: 'Impact' },
]

export const TECHNIQUES: Technique[] = [
  { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance', tacticId: 'TA0043' },
  { id: 'T1595.002', name: 'Vulnerability Scanning', tactic: 'Reconnaissance', tacticId: 'TA0043' },
  { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access', tacticId: 'TA0001' },
  { id: 'T1133', name: 'External Remote Services', tactic: 'Initial Access', tacticId: 'TA0001' },
  { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access', tacticId: 'TA0001' },
  { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access', tacticId: 'TA0006' },
  { id: 'T1110.001', name: 'Password Guessing', tactic: 'Credential Access', tacticId: 'TA0006' },
  { id: 'T1110.003', name: 'Password Spraying', tactic: 'Credential Access', tacticId: 'TA0006' },
  { id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution', tacticId: 'TA0002' },
  { id: 'T1059.001', name: 'PowerShell', tactic: 'Execution', tacticId: 'TA0002' },
  { id: 'T1059.004', name: 'Unix Shell', tactic: 'Execution', tacticId: 'TA0002' },
  { id: 'T1505.003', name: 'Web Shell', tactic: 'Persistence', tacticId: 'TA0003' },
  { id: 'T1136', name: 'Create Account', tactic: 'Persistence', tacticId: 'TA0003' },
  { id: 'T1136.001', name: 'Local Account', tactic: 'Persistence', tacticId: 'TA0003' },
  { id: 'T1053', name: 'Scheduled Task/Job', tactic: 'Persistence', tacticId: 'TA0003' },
  { id: 'T1053.003', name: 'Cron', tactic: 'Persistence', tacticId: 'TA0003' },
  { id: 'T1548', name: 'Abuse Elevation Control Mechanism', tactic: 'Privilege Escalation', tacticId: 'TA0004' },
  { id: 'T1548.003', name: 'Sudo and Sudo Caching', tactic: 'Privilege Escalation', tacticId: 'TA0004' },
  { id: 'T1098', name: 'Account Manipulation', tactic: 'Persistence', tacticId: 'TA0003' },
  { id: 'T1070', name: 'Indicator Removal', tactic: 'Defense Evasion', tacticId: 'TA0005' },
  { id: 'T1070.001', name: 'Clear Windows Event Logs', tactic: 'Defense Evasion', tacticId: 'TA0005' },
  { id: 'T1027', name: 'Obfuscated Files or Information', tactic: 'Defense Evasion', tacticId: 'TA0005' },
  { id: 'T1083', name: 'File and Directory Discovery', tactic: 'Discovery', tacticId: 'TA0007' },
  { id: 'T1003', name: 'OS Credential Dumping', tactic: 'Credential Access', tacticId: 'TA0006' },
  { id: 'T1003.008', name: '/etc/passwd and /etc/shadow', tactic: 'Credential Access', tacticId: 'TA0006' },
  { id: 'T1105', name: 'Ingress Tool Transfer', tactic: 'Command and Control', tacticId: 'TA0011' },
  { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement', tacticId: 'TA0008' },
  { id: 'T1021.004', name: 'SSH', tactic: 'Lateral Movement', tacticId: 'TA0008' },
  { id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control', tacticId: 'TA0011' },
  { id: 'T1071.001', name: 'Web Protocols', tactic: 'Command and Control', tacticId: 'TA0011' },
  { id: 'T1087', name: 'Account Discovery', tactic: 'Discovery', tacticId: 'TA0007' },
  { id: 'T1068', name: 'Exploitation for Privilege Escalation', tactic: 'Privilege Escalation', tacticId: 'TA0004' },
  { id: 'T1218', name: 'System Binary Proxy Execution', tactic: 'Defense Evasion', tacticId: 'TA0005' },
  { id: 'T1033', name: 'System Owner/User Discovery', tactic: 'Discovery', tacticId: 'TA0007' },
  { id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery', tacticId: 'TA0007' },
  { id: 'T1018', name: 'Remote System Discovery', tactic: 'Discovery', tacticId: 'TA0007' },
  { id: 'T1005', name: 'Data from Local System', tactic: 'Collection', tacticId: 'TA0009' },
  { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration', tacticId: 'TA0010' },
  { id: 'T1485', name: 'Data Destruction', tactic: 'Impact', tacticId: 'TA0040' },
  { id: 'T1078.003', name: 'Local Accounts', tactic: 'Persistence', tacticId: 'TA0003' },
]

const BY_ID = new Map(TECHNIQUES.map((t) => [t.id.toLowerCase(), t]))

export function techniqueById(id: string): Technique | undefined {
  return BY_ID.get(id.toLowerCase())
}

export function techniquesFromTags(tags: string[]): string[] {
  const out: string[] = []
  for (const tag of tags) {
    const m = tag.match(/attack\.(t\d{4}(?:\.\d{3})?)/i)
    if (!m) continue
    const normalized = m[1].toUpperCase()
    if (!out.includes(normalized)) out.push(normalized)
  }
  return out
}

export function tacticsFromTags(tags: string[]): string[] {
  const tactics = new Set<string>()
  for (const tag of tags) {
    const tech = tag.match(/attack\.(t\d{4}(?:\.\d{3})?)/i)
    if (tech) {
      const found = techniqueById(tech[1])
      if (found) tactics.add(found.tactic)
    }
    const named = tag.replace(/^attack\./i, '').replace(/_/g, ' ')
    const hit = TACTICS.find((t) => t.name.toLowerCase() === named.toLowerCase())
    if (hit) tactics.add(hit.name)
  }
  return [...tactics]
}

export const TACTIC_ORDER = TACTICS.map((t) => t.name)
