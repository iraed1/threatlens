import type { SigmaRule } from '../types'

const GENERIC = [
  'Validate the alert against raw evidence and confirm the source parser mapped fields correctly.',
  'Identify the affected host, user, and source IP; check whether the activity is expected for that identity.',
  'Contain if confirmed: isolate the host or block the source IP at the perimeter.',
  'Preserve logs and capture a timeline before any remediation that could destroy evidence.',
  'Document findings, escalate according to severity, and open an incident ticket.',
]

const BY_TAG: { match: RegExp; steps: string[] }[] = [
  {
    match: /t1110/i,
    steps: [
      'Confirm the failure volume, source IP, and targeted accounts.',
      'Check whether any attempt succeeded after the failures.',
      'Lock or reset targeted accounts if a compromise is suspected.',
      'Block the source IP and review VPN / SSH / RDP exposure.',
      'Hunt for the same IP across web, VPN, and identity logs.',
    ],
  },
  {
    match: /t1190|t1505/i,
    steps: [
      'Inspect the request URI, payload, and response code for successful exploitation.',
      'Search for follow-on requests to unusual paths (webshells, upload directories).',
      'If a webshell is confirmed, isolate the web server and capture disk artifacts.',
      'Patch the vulnerable application and rotate application secrets.',
      'Review WAF / reverse-proxy logs for the same source.',
    ],
  },
  {
    match: /t1059\.001|powershell/i,
    steps: [
      'Decode any Base64 / -enc payload and record the recovered command.',
      'Identify parent process, user, and host; check for Office or WMI parents.',
      'Isolate the endpoint if the command is confirmed malicious.',
      'Hunt for the same command line or hash across the fleet.',
      'Reset credentials for the executing user.',
    ],
  },
  {
    match: /t1136|t1098|t1548/i,
    steps: [
      'Verify whether the account or group change was approved.',
      'Disable unauthorized accounts and remove unexpected group memberships.',
      'Review sudoers / privileged groups for additional persistence.',
      'Inspect subsequent logons by the new identity.',
      'Rotate credentials for administrators who could have been abused.',
    ],
  },
  {
    match: /t1070/i,
    steps: [
      'Treat log clearing as a high-confidence defense-evasion signal.',
      'Identify the account that cleared the log (Event 1102 SubjectUserName).',
      'Collect remaining telemetry from EDR, SIEM replicas, and network sensors.',
      'Isolate the host and begin full incident response.',
      'Do not reboot until volatile evidence is captured.',
    ],
  },
  {
    match: /t1003/i,
    steps: [
      'Confirm access to credential stores such as /etc/shadow or LSASS.',
      'Assume credentials on the host are compromised and rotate them.',
      'Hunt for subsequent authentications using those identities.',
      'Review privilege of the accessing account.',
    ],
  },
]

export function playbookFor(rule: SigmaRule): string[] {
  const blob = `${rule.tags.join(' ')} ${rule.title}`
  for (const entry of BY_TAG) {
    if (entry.match.test(blob)) return entry.steps
  }
  return GENERIC
}
