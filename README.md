# ThreatLens

**Browser-based mini SIEM and threat-hunting console**  
Sigma detections · MITRE ATT&CK mapping · attack-chain reconstruction · fully client-side

[Live demo](https://iraed1.github.io/threatlens/) · [Source](https://github.com/iraed1/threatlens)

ThreatLens is a portfolio-grade security operations workbench. Analysts drop Linux, web, and Windows logs into the browser; the app normalizes events, evaluates Sigma rules, correlates incidents, and reconstructs the kill chain. **No log line is uploaded to a server.**

![ThreatLens overview after the bundled attack demo](docs/screenshots/overview.png)

## Why this project

SOC and detection-engineering interviews reward tools that show how telemetry becomes a decision. ThreatLens demonstrates:

- Multi-source parsing into a common event schema
- A real Sigma evaluation path (selections, modifiers, boolean conditions, count/timeframe)
- ATT&CK-oriented alert triage with evidence and playbooks
- Incident correlation across host, user, and IP
- Hunting and statistical anomaly detection on the same normalized store

## Features

- **Client-side ingest** of `auth.log` / syslog (SSH, sudo, useradd), Apache/Nginx combined access logs, Windows Security JSON or XML (4624/4625/4688/4720/4732/1102 and related), plus generic JSON/CSV
- **Web Worker parsing** so large files keep the UI responsive
- **Sigma engine** with `and` / `or` / `not`, `1 of`, `all of`, wildcards, `contains` / `startswith` / `endswith` / `re` / `cidr`, and `count() by …` + `timeframe`
- **Curated rule pack** covering brute force, password spraying, privilege escalation, new admin users, log clearing, encoded PowerShell, SQLi, XSS, path traversal, LFI, scanners, and webshell access
- **Custom Sigma rules** via paste or YAML upload
- **Alert queue** with severity, evidence, explanation, response playbook, and triage states (`new` / `investigating` / `closed`)
- **Incident reconstruction** with timeline and kill-chain stages
- **Entity graph** of users, hosts, IPs, and processes
- **Interactive ATT&CK heatmap**
- **Hunt query language** (`srcIp:185.220.101.14 AND outcome:failure`)
- **Anomaly detection**: rare logon hours, rare parent-child processes, volume spikes, impossible travel
- **Offline intel**: bundled demonstration GeoIP table and IOC matching (clearly labeled; no live lookups)
- **Export** JSON, HTML incident report, and print-to-PDF
- **One-click demo dataset** telling a coherent intrusion story
- **Bilingual UI** (English / Arabic with RTL)

## Detection methodology

1. **Normalize.** Each parser emits a `NormalizedEvent` with timestamp, host, user, source IP, action, outcome, process lineage, URL, and a raw evidence line.
2. **Evaluate Sigma.** Rules are scoped by logsource, selections are matched field-by-field (with aliases such as `EventID` → `eventId` and `IpAddress` → `srcIp`), then the condition AST is evaluated. Correlation rules slide a timeframe window and group by the `by` fields.
3. **Enrich.** Offline GeoIP and IOC lists add context. Statistical detectors look for baseline deviations that signatures miss.
4. **Correlate.** Alerts that share a host, user, or source IP inside a 12-hour window are merged into incidents. Kill-chain stages follow ATT&CK tactic order.
5. **Triage.** Analysts inspect evidence, follow the playbook, and move the alert through investigation states. Reports export the current workspace.

### Demo attack story

The bundled dataset follows one intrusion against `web-prod-01` and `win-dc-01`:

1. Scanner reconnaissance (Nikto, Gobuster)
2. SQL injection, XSS, path traversal, and LFI
3. Webshell access (`/uploads/.thumbs.php`)
4. SSH brute force and password spraying from `185.220.101.14`
5. Successful SSH as `deploy`, sudo to read `/etc/shadow`
6. Persistence via `svc_backup` and a cron wget cradle
7. Windows password spray, encoded PowerShell, new `helpdesk_svc` account, Administrators membership, and Security log clearing (Event 1102)

Loading the demo produces a critical incident with mapped techniques across reconnaissance, initial access, execution, persistence, privilege escalation, credential access, discovery, defense evasion, and command and control.

## Sigma support matrix

| Capability | Support |
| --- | --- |
| YAML rule load (`title`, `id`, `level`, `logsource`, `tags`, `detection`) | Yes |
| Field selections and lists (OR) | Yes |
| `\|contains` `\|startswith` `\|endswith` `\|re` `\|cidr` `\|all` | Yes |
| Wildcards `*` and `?` | Yes |
| Condition `and` / `or` / `not` and parentheses | Yes |
| `1 of selection*` / `all of them` | Yes |
| `count() by field > N` with `timeframe` | Yes |
| Full Sigma correlation specification (temporal ordered, value_count, …) | Partial — count/timeframe only |
| Near / aggregations other than count | No |
| Backend-specific pipelines (Splunk, Elastic) | Not applicable — evaluation is in-browser |

## Architecture

```mermaid
flowchart LR
  subgraph Browser
    UI[React SOC console]
    W[Ingest Web Worker]
    P[Parsers]
    N[Normalized event store]
    S[Sigma engine]
    A[Anomaly + intel]
    C[Incident correlator]
    R[Report exporter]
  end
  Files[Local log files] --> UI
  UI --> W --> P --> N
  N --> S --> C
  N --> A --> C
  C --> UI
  UI --> R
  Rules[Built-in + custom Sigma YAML] --> S
```

All processing stays in the tab. GitHub Pages only serves static assets.

## Tech stack

- TypeScript, React 19, Vite
- js-yaml for Sigma documents
- Vitest for parser and engine tests
- Lucide icons, IBM Plex / Noto Sans Arabic
- GitHub Actions → GitHub Pages

## Local setup

```bash
git clone https://github.com/iraed1/threatlens.git
cd threatlens
npm install
npm test
npm run dev
```

Production build:

```bash
npm run build
npm run preview
```

The GitHub Pages workflow builds with base path `/threatlens/`.

## Privacy

ThreatLens is a static site. Log files are read with the File API, parsed in a Web Worker, and held in memory. There is no backend, no analytics pipeline for telemetry, and no upload endpoint. Closing the tab discards the workspace (triage state is kept in `localStorage` only).

The GeoIP table and IOC list are **offline demonstration data** shipped with the app. They are not a live threat-intelligence feed.

## Screenshots

| Overview | Alert queue |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Alerts](docs/screenshots/alerts.png) |

| ATT&CK heatmap | Incident timeline |
| --- | --- |
| ![ATT&CK](docs/screenshots/attack.png) | ![Incidents](docs/screenshots/incidents.png) |

| Hunt | Entity graph |
| --- | --- |
| ![Hunt](docs/screenshots/hunt.png) | ![Graph](docs/screenshots/graph.png) |

## Roadmap

- Broader Sigma correlation (`temporal`, `value_count`)
- EVTX binary ingest
- Saved hunts and case notes
- Optional STIX/TAXII import that still runs locally
- More Windows and cloud identity parsers

## Author

**Raed Alomari**  
IT graduate, University of Jeddah  
GitHub: [@iraed1](https://github.com/iraed1)

ThreatLens is the flagship detection project in this portfolio, built to show practical SOC and detection-engineering skills: log normalization, Sigma content, ATT&CK mapping, and incident reconstruction.

## License

MIT
