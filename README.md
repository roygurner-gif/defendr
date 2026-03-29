# DefendR

**AI-powered SIEM + red team toolkit for Apple Silicon. Build your own cyber range on a Mac Mini.**

DefendR is a lightweight security operations center with AI-powered threat analysis and a MITRE ATT&CK-mapped red team attack suite. Run the SIEM on one Mac, the red team on another, and train your detection skills on your own hardware.

## Quick Start

### Blue Team (SIEM)

```bash
pip install fastapi uvicorn httpx
python defendr_siem.py
# Dashboard at http://localhost:8739
```

### Red Team (Attack Suite)

```bash
pip install requests
python red_team.py --target 192.168.1.100
```

### Optional: AI-Powered Analysis

```bash
brew install ollama
ollama pull llama3.2:3b
# DefendR will automatically use Ollama for threat analysis
```

## Architecture

```
[Red Team Mac]                    [Blue Team Mac]
  red_team.py ──attacks──>          defendr_siem.py
  - Port scanning                   - Log collection
  - HTTP enumeration                - Rule-based detection
  - API fuzzing                     - AI threat analysis
  - Data poisoning                  - Real-time dashboard
  - Brute force                     - Alert generation
  - Service disruption              - SSE live stream
       │                                  │
       └──attack logs──> POST /log ───────┘
```

## SIEM Features

- **Real-time log collection** — macOS system logs, network connections, running processes
- **Rule-based threat detection** — pattern matching against known attack signatures
- **AI analysis** — optional Ollama/local LLM integration for intelligent threat assessment
- **MITRE ATT&CK mapping** — threats mapped to ATT&CK techniques
- **Live dashboard** — dark-mode SOC interface with metrics, events, alerts, and AI insights
- **SSE event stream** — real-time event streaming at `/api/stream`
- **External log ingestion** — accept logs from any source via `POST /log`

## Red Team Features

- **6 attack phases** mapped to MITRE ATT&CK
- **Automatic SIEM reporting** — attacks self-report to the SIEM for training
- **Continuous mode** — run random attacks on a loop for sustained training
- **Configurable targets** — point at any service inventory

### MITRE ATT&CK Coverage

| Technique | ID | Tactic | Description |
|-----------|-----|--------|-------------|
| Network Service Scanning | T1046 | Discovery | Port scanning and service enumeration |
| Gather Victim Host Info | T1592 | Reconnaissance | HTTP enumeration, path traversal probes |
| Exploit Public-Facing App | T1190 | Initial Access | SQL injection, command injection, prompt injection |
| Data Manipulation | T1565 | Impact | RAG/data poisoning with false information |
| Brute Force | T1110 | Credential Access | Rapid request flooding |
| Network Denial of Service | T1498 | Impact | Malformed data, oversized headers |

## API Endpoints

### SIEM

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | SOC Dashboard |
| `GET` | `/health` | Health check |
| `GET` | `/api/events` | Security events |
| `GET` | `/api/alerts` | Active alerts |
| `GET` | `/api/stats` | Event statistics |
| `GET` | `/api/insights` | AI analysis insights |
| `GET` | `/api/stream` | SSE live event stream |
| `POST` | `/log` | Ingest external logs |

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `DEFENDR_PORT` | `8739` | SIEM dashboard port |
| `DEFENDR_LLM_URL` | `localhost:11434` | Ollama API URL |
| `DEFENDR_LLM_MODEL` | `llama3.2:3b` | LLM model for analysis |
| `DEFENDR_COLLECT_INTERVAL` | `5` | Log collection interval (seconds) |

## Use Cases

- **Home lab security training** — practice SOC skills on your own hardware
- **CTF preparation** — red team vs blue team exercises
- **Security education** — teach threat detection with real attacks
- **Dev environment monitoring** — lightweight SIEM for your development machines
- **AI security research** — test how LLMs perform at threat analysis

## Pairs Well With

- [Cloxy](https://github.com/roygurner-gif/cloxy) — give your SIEM AI-powered web access for threat intel
- [Zero Station](https://github.com/roygurner-gif/zero-station) — isolated VMs for red team targets

## License

MIT

## Author

Roy Gurner — [roygurner.com](https://roygurner.com)

## Disclaimer

The red team tools are for authorized security testing only. Only use against systems you own or have explicit written permission to test. Unauthorized use may violate computer fraud laws.
