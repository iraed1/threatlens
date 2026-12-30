import { describe, expect, it } from 'vitest'
import { parseLinuxAuth } from './linuxAuth'
import { parseWebAccess } from './webAccess'
import { parseWindowsJson, parseWindowsXml } from './windows'
import { parseCsv, parseGenericJson } from './generic'
import { detectSource, ingestTexts, parseFile } from './index'

describe('Linux auth parser', () => {
  it('parses failed and accepted SSH plus sudo', () => {
    const text = [
      'Mar 18 03:05:01 web-prod-01 sshd[2201]: Failed password for invalid user root from 185.220.101.14 port 51000 ssh2',
      'Mar 18 03:38:12 web-prod-01 sshd[2401]: Accepted password for deploy from 185.220.101.14 port 51222 ssh2',
      'Mar 18 03:39:01 web-prod-01 sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/cat /etc/shadow',
      'Mar 18 03:44:01 web-prod-01 useradd[2501]: new user: name=svc_backup, UID=1008, GID=1008, home=/home/svc_backup, shell=/bin/bash',
    ].join('\n')
    const events = parseLinuxAuth(text, 'auth.log')
    expect(events).toHaveLength(4)
    expect(events[0].outcome).toBe('failure')
    expect(events[0].user).toBe('root')
    expect(events[0].srcIp).toBe('185.220.101.14')
    expect(events[1].outcome).toBe('success')
    expect(events[1].action).toBe('ssh_login')
    expect(events[2].action).toBe('sudo')
    expect(events[2].commandLine).toContain('/etc/shadow')
    expect(events[3].action).toBe('useradd')
    expect(events[3].user).toBe('svc_backup')
  })
})

describe('Web access parser', () => {
  it('parses Apache combined logs including attack URIs', () => {
    const line =
      '185.220.101.14 - - [18/Mar/2026:02:22:04 +0000] "GET /products.php?id=1 UNION SELECT username,password FROM users-- HTTP/1.1" 200 640 "-" "sqlmap/1.7.11"'
    const events = parseWebAccess(line, 'apache-access.log', 'apache')
    expect(events).toHaveLength(1)
    expect(events[0].srcIp).toBe('185.220.101.14')
    expect(events[0].url).toContain('UNION SELECT')
    expect(events[0].userAgent).toContain('sqlmap')
    expect(events[0].statusCode).toBe(200)
  })
})

describe('Windows parsers', () => {
  it('parses JSON security events', () => {
    const json = JSON.stringify([
      {
        EventID: 4625,
        TimeCreated: '2026-03-18T04:15:10.000Z',
        Computer: 'win-dc-01',
        TargetUserName: 'administrator',
        IpAddress: '45.155.205.77',
        LogonType: 3,
      },
      {
        EventID: 1102,
        TimeCreated: '2026-03-18T04:55:01.000Z',
        Computer: 'win-dc-01',
        SubjectUserName: 'helpdesk_svc',
      },
    ])
    const events = parseWindowsJson(json, 'windows-security.json')
    expect(events).toHaveLength(2)
    expect(events[0].eventId).toBe(4625)
    expect(events[0].outcome).toBe('failure')
    expect(events[1].action).toBe('audit_log_cleared')
  })

  it('parses XML security events', () => {
    const xml = `<Events><Event>
      <System>
        <EventID>4688</EventID>
        <TimeCreated SystemTime="2026-03-18T04:42:18.000Z"/>
        <Computer>win-dc-01</Computer>
      </System>
      <EventData>
        <Data Name="SubjectUserName">deploy</Data>
        <Data Name="NewProcessName">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
        <Data Name="CommandLine">powershell.exe -nop -w hidden -enc AAAA</Data>
      </EventData>
    </Event></Events>`
    const events = parseWindowsXml(xml, 'windows-security.xml')
    expect(events).toHaveLength(1)
    expect(events[0].eventId).toBe(4688)
    expect(events[0].commandLine).toContain('-enc')
    expect(events[0].process).toContain('powershell.exe')
  })
})

describe('Generic parsers', () => {
  it('parses CSV and JSONL', () => {
    const csv = 'timestamp,host,user,src_ip,action,outcome,message\n2026-03-18T11:02:00Z,vpn-gw-01,a.hassan,198.51.100.24,vpn_login,success,VPN session established\n'
    expect(parseCsv(csv, 'vpn.csv')[0].user).toBe('a.hassan')
    const jsonl = '{"timestamp":"2026-03-18T11:02:00Z","user":"a.hassan","src_ip":"1.1.1.1","message":"hello"}'
    expect(parseGenericJson(jsonl, 'events.json')[0].srcIp).toBe('1.1.1.1')
  })
})

describe('source detection', () => {
  it('detects common filenames and payloads', () => {
    expect(detectSource('auth.log', 'Mar 18 03:05:01 web-prod-01 sshd[1]: Failed password for root from 1.1.1.1 port 22 ssh2')).toBe(
      'linux-auth',
    )
    expect(
      detectSource(
        'access.log',
        '1.1.1.1 - - [18/Mar/2026:02:22:04 +0000] "GET / HTTP/1.1" 200 10 "-" "ua"',
      ),
    ).toBe('apache')
    const ingested = ingestTexts([
      {
        name: 'auth.log',
        text: 'Mar 18 03:38:12 web-prod-01 sshd[2401]: Accepted password for deploy from 185.220.101.14 port 51222 ssh2',
      },
    ])
    expect(ingested.events).toHaveLength(1)
    expect(parseFile('windows-security.json', '{"EventID":4624,"TimeCreated":"2026-03-18T08:10:12.000Z","Computer":"win-dc-01","TargetUserName":"a.hassan"}').events).toHaveLength(1)
  })
})
