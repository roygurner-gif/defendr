# DefendR

**AI-powered SIEM + red team toolkit for Apple Silicon. Build your own cyber range on a Mac Mini.**

DefendR is a lightweight security operations center with AI-powered threat analysis and a MITRE ATT&CK-mapped red team attack suite. Run the SIEM on one Mac, the red team on another, and train your detection skills on your own hardware.

## Quick Start

```bash
pip install defendr        # or: pipx install defendr
```

### Blue Team (SIEM)

```bash
defendr siem
# Dashboard at http://localhost:8739
# Options: --host 127.0.0.1 to keep it local, --port 9000
```

On first start the SIEM creates an API key at `~/.defendr/api_key` (mode 0600) and prints it. `POST /log` requires it in the `X-API-Key` header (or `Authorization: Bearer <key>`). Run `defendr key` to print it again, or set `DEFENDR_API_KEY` to use your own.

### Red Team (Attack Suite)

```bash
export DEFENDR_API_KEY=<key from the SIEM host>
defendr redteam --target 192.168.1.100
defendr redteam --target 192.168.1.100 --continuous --interval 30
```

### Sending your own logs

```bash
curl -X POST http://<siem-host>:8739/log \
  -H "X-API-Key: $DEFENDR_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"source": "nginx", "message": "GET /../../etc/passwd 404"}'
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
  defendr redteam ──attacks──>      defendr siem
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
| `POST` | `/log` | Ingest external logs (requires API key) |

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `DEFENDR_PORT` | `8739` | SIEM dashboard port |
| `DEFENDR_LLM_URL` | `localhost:11434` | Ollama API URL |
| `DEFENDR_LLM_MODEL` | `llama3.2:3b` | LLM model for analysis |
| `DEFENDR_COLLECT_INTERVAL` | `5` | Log collection interval (seconds) |
| `DEFENDR_API_KEY` | auto-generated | Key required on `POST /log`; also read by `defendr redteam` |
| `DEFENDR_HOME` | `~/.defendr` | Where the generated API key is stored |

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
