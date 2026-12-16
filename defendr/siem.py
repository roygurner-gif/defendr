#!/usr/bin/env python3
"""
DefendR SIEM — AI-Powered Security Monitoring for Apple Silicon
Real-time log collection, threat detection, and AI analysis.
Runs on a Mac Mini. Pair with red_team.py for a complete cyber range.

Usage:
    pip install defendr
    defendr siem
    # Dashboard at http://localhost:8739

Optional: AI analysis from a local model server (Ollama API) at DEFENDR_LLM_URL.

Air-gapped by default: defendr makes no outbound calls of its own, and the
dashboard loads nothing from the internet. DEFENDR_OFFLINE=1 (the default)
also refuses an LLM endpoint that is not on loopback or a private network.
Set DEFENDR_OFFLINE=0 to allow a public endpoint.
"""
import asyncio
import json
import subprocess
import re
import os
import secrets
import ipaddress
import logging
import socket
from pathlib import Path
from datetime import datetime
from collections import deque
from dataclasses import dataclass, asdict
from typing import Optional, List
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
import uvicorn

# --- Config ---
PORT = int(os.environ.get("DEFENDR_PORT", 8739))
LLM_URL = os.environ.get("DEFENDR_LLM_URL", "http://localhost:11434/api/generate")
LLM_MODEL = os.environ.get("DEFENDR_LLM_MODEL", "llama3.2:3b")
COLLECT_INTERVAL = int(os.environ.get("DEFENDR_COLLECT_INTERVAL", 5))
OFFLINE = os.environ.get("DEFENDR_OFFLINE", "1") != "0"
API_KEY_HEADER = "X-API-Key"

_api_key: Optional[str] = None


def key_file() -> Path:
    return Path(os.environ.get("DEFENDR_HOME", Path.home() / ".defendr")) / "api_key"


def get_api_key() -> str:
    """Key for POST /log. Order: $DEFENDR_API_KEY, then the key file, else generate
    one and save it (mode 0600) so it survives restarts."""
    global _api_key
    if _api_key:
        return _api_key
    env_key = os.environ.get("DEFENDR_API_KEY", "").strip()
    if env_key:
        _api_key = env_key
        return _api_key
    path = key_file()
    if path.exists():
        _api_key = path.read_text().strip()
    if not _api_key:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _api_key = secrets.token_urlsafe(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(_api_key + "\n")
    return _api_key


def _authorized(request: Request) -> bool:
    supplied = request.headers.get(API_KEY_HEADER, "")
    auth = request.headers.get("Authorization", "")
    if not supplied and auth.lower().startswith("bearer "):
        supplied = auth[7:].strip()
    return bool(supplied) and secrets.compare_digest(supplied, get_api_key())

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(message)s")
logger = logging.getLogger("defendr")

app = FastAPI(title="DefendR SIEM")

# --- Storage ---
MAX_EVENTS = 500
events: deque = deque(maxlen=MAX_EVENTS)
alerts: deque = deque(maxlen=100)
ai_insights: deque = deque(maxlen=50)

stats = {
    "total_events": 0, "critical": 0, "high": 0, "medium": 0,
    "low": 0, "info": 0, "ai_analyzed": 0, "threats_detected": 0,
    "start_time": datetime.now().isoformat()
}

# --- Threat Patterns (MITRE ATT&CK mapped) ---
THREAT_PATTERNS = {
    "brute_force": {
        "pattern": r"(failed|invalid|authentication failure|denied)",
        "severity": "HIGH", "mitre": "T1110",
        "description": "Possible brute force attack"
    },
    "privilege_escalation": {
        "pattern": r"(sudo|su |root|privilege|escalat)",
        "severity": "CRITICAL", "mitre": "T1548",
        "description": "Privilege escalation attempt"
    },
    "port_scan": {
        "pattern": r"(scan|probe|SYN|connection refused)",
        "severity": "MEDIUM", "mitre": "T1046",
        "description": "Possible port scanning"
    },
    "malware_indicator": {
        "pattern": r"(malware|virus|trojan|ransomware|cryptomine)",
        "severity": "CRITICAL", "mitre": "T1204",
        "description": "Malware indicator detected"
    },
    "data_exfil": {
        "pattern": r"(exfil|large transfer|unusual outbound)",
        "severity": "HIGH", "mitre": "T1041",
        "description": "Possible data exfiltration"
    },
    "suspicious_process": {
        "pattern": r"(nc -|netcat|nmap|masscan|curl.*\|.*sh|wget.*\|.*sh)",
        "severity": "HIGH", "mitre": "T1059",
        "description": "Suspicious process execution"
    },
    "path_traversal": {
        "pattern": r"(\.\./|\.\.\\|etc/passwd|etc/shadow)",
        "severity": "HIGH", "mitre": "T1083",
        "description": "Path traversal attempt"
    },
    "injection": {
        "pattern": r"(DROP TABLE|OR '1'='1|; cat |; rm |\$\(|`id`)",
        "severity": "CRITICAL", "mitre": "T1190",
        "description": "Injection attack attempt"
    }
}


@dataclass
class SecurityEvent:
    id: str
    timestamp: str
    source: str
    category: str
    severity: str
    message: str
    raw: str
    mitre: Optional[str] = None
    ai_analysis: Optional[str] = None
    threat_score: float = 0.0


def generate_event_id():
    return f"EVT-{datetime.now().strftime('%H%M%S')}-{stats['total_events']:04d}"


# --- AI Analysis ---

def is_local_endpoint(url: str) -> bool:
    """True if every address the URL's host resolves to is loopback, private
    (RFC 1918 / ULA) or link-local. Unresolvable or public hosts are not local."""
    host = urlparse(url).hostname
    if not host:
        return False
    try:
        addrs = {i[4][0] for i in socket.getaddrinfo(host, None)}
    except (socket.gaierror, UnicodeError):
        return False
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if not (ip.is_loopback or ip.is_private or ip.is_link_local):
            return False
    return bool(addrs)


_llm_allowed: Optional[bool] = None


def llm_allowed() -> bool:
    """Checked once: in offline mode the model endpoint must be local."""
    global _llm_allowed
    if _llm_allowed is None:
        _llm_allowed = (not OFFLINE) or is_local_endpoint(LLM_URL)
        if not _llm_allowed:
            logger.warning(f"AI analysis disabled: DEFENDR_LLM_URL {LLM_URL} is not on a local "
                           "network and DEFENDR_OFFLINE is on (set DEFENDR_OFFLINE=0 to allow it)")
    return _llm_allowed


async def analyze_with_ai(event_text: str) -> Optional[str]:
    if not llm_allowed():
        return None
    try:
        prompt = f"""Analyze this security log entry as a SIEM analyst.
Determine if it's malicious, suspicious, or benign. Be concise (1-2 sentences).
If it's a threat, identify the MITRE ATT&CK technique.

Log: {event_text[:500]}

Analysis:"""
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(LLM_URL, json={
                "model": LLM_MODEL, "prompt": prompt,
                "stream": False, "options": {"temperature": 0.3, "num_predict": 100}
            })
            if response.status_code == 200:
                stats["ai_analyzed"] += 1
                return response.json().get("response", "").strip()
    except Exception:
        pass
    return None


def rule_based_analysis(message: str) -> tuple:
    severity = "INFO"
    threat_score = 0.0
    analysis = None
    mitre = None

    message_lower = message.lower()
    for threat_name, threat_info in THREAT_PATTERNS.items():
        if re.search(threat_info["pattern"], message_lower, re.IGNORECASE):
            severity = threat_info["severity"]
            analysis = threat_info["description"]
            mitre = threat_info.get("mitre")
            threat_score = {"CRITICAL": 0.95, "HIGH": 0.75, "MEDIUM": 0.5, "LOW": 0.25}.get(severity, 0.1)
            break

    return severity, threat_score, analysis, mitre


# --- Log Collection ---

def collect_system_logs():
    try:
        result = subprocess.run(
            ["log", "show", "--last", "30s", "--style", "compact"],
            capture_output=True, text=True, timeout=5
        )
        return result.stdout.split('\n')[-20:]
    except:
        return []


def collect_network_connections():
    try:
        result = subprocess.run(
            ["netstat", "-an"], capture_output=True, text=True, timeout=5
        )
        lines = result.stdout.split('\n')
        return [l for l in lines if 'ESTABLISHED' in l or 'LISTEN' in l][:10]
    except:
        return []


def collect_processes():
    try:
        result = subprocess.run(
            ["ps", "aux"], capture_output=True, text=True, timeout=5
        )
        return result.stdout.split('\n')[1:11]
    except:
        return []


async def process_log_entry(log_line: str, source: str, category: str):
    if not log_line.strip():
        return

    severity, threat_score, rule_analysis, mitre = rule_based_analysis(log_line)

    ai_analysis = None
    if severity in ["CRITICAL", "HIGH"]:
        ai_analysis = await analyze_with_ai(log_line)
        if ai_analysis:
            threat_score = min(threat_score + 0.1, 1.0)

    event = SecurityEvent(
        id=generate_event_id(), timestamp=datetime.now().isoformat(),
        source=source, category=category, severity=severity,
        message=log_line[:200], raw=log_line, mitre=mitre,
        ai_analysis=ai_analysis or rule_analysis, threat_score=threat_score
    )

    events.appendleft(asdict(event))
    stats["total_events"] += 1
    stats[severity.lower()] = stats.get(severity.lower(), 0) + 1

    if severity in ["CRITICAL", "HIGH"]:
        stats["threats_detected"] += 1
        alerts.appendleft({
            "id": event.id, "timestamp": event.timestamp,
            "severity": severity, "mitre": mitre,
            "message": event.message[:100],
            "analysis": ai_analysis or rule_analysis
        })
        if ai_analysis:
            ai_insights.appendleft({
                "timestamp": event.timestamp,
                "event_id": event.id, "insight": ai_analysis
            })


# --- External Log Ingestion ---

@app.post("/log")
async def ingest_external_log(request: Request):
    """Accept external logs (from red team, other services, syslog).
    Requires the API key in the X-API-Key header (or Authorization: Bearer)."""
    if not _authorized(request):
        logger.warning(f"Rejected unauthenticated /log from {request.client.host if request.client else '?'}")
        return JSONResponse({"error": "invalid or missing API key"}, status_code=401)
    try:
        body = await request.json()
        msg = body.get("details", body.get("message", json.dumps(body)))
        source = body.get("source", "external")
        category = body.get("event_type", "external")
        await process_log_entry(str(msg), source, category)
        return {"status": "ingested"}
    except:
        text = (await request.body()).decode()
        await process_log_entry(text, "external", "raw")
        return {"status": "ingested"}


async def log_collector():
    while True:
        try:
            for log in collect_system_logs():
                await process_log_entry(log, "macOS", "system")
            for conn in collect_network_connections():
                await process_log_entry(conn, "network", "connection")
            for proc in collect_processes():
                await process_log_entry(proc, "process", "execution")
        except Exception as e:
            logger.error(f"Collector error: {e}")
        await asyncio.sleep(COLLECT_INTERVAL)


@app.on_event("startup")
async def startup():
    asyncio.create_task(log_collector())
    logger.info("DefendR SIEM started — collecting logs")


# --- API ---

@app.get("/health")
def health():
    return {
        "status": "operational", "service": "DefendR SIEM",
        "events": stats["total_events"], "threats": stats["threats_detected"],
        "ai_analyzed": stats["ai_analyzed"], "offline": OFFLINE,
        "timestamp": datetime.now().isoformat()
    }

@app.get("/api/events")
def get_events(limit: int = 50):
    return {"events": list(events)[:limit]}

@app.get("/api/alerts")
def get_alerts():
    return {"alerts": list(alerts)}

@app.get("/api/stats")
def get_stats():
    return stats

@app.get("/api/insights")
def get_insights():
    return {"insights": list(ai_insights)}

@app.get("/api/stream")
async def event_stream():
    async def generate():
        last_count = 0
        while True:
            if len(events) > last_count:
                new_events = list(events)[:len(events) - last_count]
                for event in reversed(new_events):
                    yield f"data: {json.dumps(event)}\n\n"
                last_count = len(events)
            await asyncio.sleep(1)
    return StreamingResponse(generate(), media_type="text/event-stream")


# --- Dashboard ---

# The browser may load nothing that is not served by defendr itself.
DASHBOARD_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; "
                 "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                 "connect-src 'self'; frame-ancestors 'none'")


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return HTMLResponse(DASHBOARD_HTML, headers={"Content-Security-Policy": DASHBOARD_CSP})


DASHBOARD_HTML = """<!DOCTYPE html>
<html>
<head>
    <title>DefendR SIEM</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif; background: #0a0a0f; color: #e0e0e0; min-height: 100vh; }
        .navbar { background: #111118; border-bottom: 1px solid #1e1e2e; padding: 0 32px; height: 64px; display: flex; align-items: center; justify-content: space-between; position: sticky; top: 0; z-index: 100; }
        .nav-brand { display: flex; align-items: center; gap: 12px; }
        .nav-logo { width: 36px; height: 36px; background: linear-gradient(135deg, #3b82f6, #1d4ed8); border-radius: 8px; display: flex; align-items: center; justify-content: center; }
        .nav-logo svg { width: 20px; height: 20px; fill: white; }
        .nav-title { font-size: 18px; font-weight: 600; }
        .nav-subtitle { font-size: 12px; color: #64748b; }
        .nav-status { display: flex; align-items: center; gap: 24px; }
        .status-indicator { display: flex; align-items: center; gap: 8px; padding: 8px 16px; background: rgba(34,197,94,0.1); border: 1px solid rgba(34,197,94,0.3); border-radius: 24px; }
        .status-dot { width: 8px; height: 8px; background: #22c55e; border-radius: 50%; animation: pulse 2s ease-in-out infinite; }
        @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.5; } }
        .status-text { font-size: 13px; font-weight: 500; color: #22c55e; }
        .nav-time { font-size: 13px; color: #64748b; }
        .container { max-width: 1440px; margin: 0 auto; padding: 24px 32px; }
        .metrics { display: grid; grid-template-columns: repeat(6, 1fr); gap: 16px; margin-bottom: 24px; }
        .metric { background: #111118; border-radius: 12px; padding: 20px; border: 1px solid #1e1e2e; }
        .metric:hover { border-color: #2e2e3e; }
        .metric-label { font-size: 12px; color: #64748b; font-weight: 500; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 8px; }
        .metric-value { font-size: 28px; font-weight: 700; }
        .metric.critical .metric-value { color: #ef4444; }
        .metric.high .metric-value { color: #f97316; }
        .metric.medium .metric-value { color: #eab308; }
        .metric.ai .metric-value { color: #a78bfa; }
        .grid { display: grid; grid-template-columns: 1fr 380px; gap: 24px; }
        .card { background: #111118; border-radius: 12px; border: 1px solid #1e1e2e; overflow: hidden; }
        .card-header { padding: 16px 20px; border-bottom: 1px solid #1e1e2e; display: flex; justify-content: space-between; align-items: center; }
        .card-title { font-size: 14px; font-weight: 600; }
        .card-body { max-height: 520px; overflow-y: auto; }
        .card-body::-webkit-scrollbar { width: 6px; }
        .card-body::-webkit-scrollbar-thumb { background: #2e2e3e; border-radius: 3px; }
        .btn { background: #3b82f6; color: white; border: none; padding: 8px 16px; border-radius: 6px; font-size: 13px; font-weight: 500; cursor: pointer; }
        .btn:hover { background: #2563eb; }
        .event-row { display: grid; grid-template-columns: 72px 72px 1fr 56px; gap: 16px; padding: 14px 20px; border-bottom: 1px solid #1a1a2a; align-items: center; }
        .event-row:hover { background: #0f0f1a; }
        .event-time { font-size: 12px; color: #64748b; }
        .event-badge { display: inline-block; padding: 4px 10px; border-radius: 4px; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; }
        .badge-critical { background: rgba(239,68,68,0.15); color: #ef4444; }
        .badge-high { background: rgba(249,115,22,0.15); color: #f97316; }
        .badge-medium { background: rgba(234,179,8,0.15); color: #eab308; }
        .badge-low { background: rgba(59,130,246,0.15); color: #3b82f6; }
        .badge-info { background: rgba(100,116,139,0.15); color: #64748b; }
        .event-msg { font-size: 13px; color: #94a3b8; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        .event-score { font-size: 12px; font-weight: 600; color: #64748b; text-align: right; }
        .sidebar { display: flex; flex-direction: column; gap: 24px; }
        .alert-item { padding: 16px 20px; border-bottom: 1px solid #1a1a2a; border-left: 3px solid #ef4444; }
        .alert-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
        .alert-time { font-size: 11px; color: #475569; }
        .alert-msg { font-size: 13px; color: #94a3b8; line-height: 1.5; }
        .alert-ai { margin-top: 10px; padding: 10px 12px; background: rgba(167,139,250,0.1); border-radius: 6px; font-size: 12px; color: #a78bfa; line-height: 1.5; }
        .alert-ai-label { font-weight: 600; margin-right: 4px; }
        .insight-item { padding: 14px 20px; border-bottom: 1px solid #1a1a2a; }
        .insight-time { font-size: 11px; color: #475569; margin-bottom: 6px; }
        .insight-text { font-size: 13px; color: #a78bfa; line-height: 1.5; }
        .empty-state { padding: 40px 20px; text-align: center; color: #475569; font-size: 13px; }
        @media(max-width:1024px) { .metrics { grid-template-columns: repeat(3, 1fr); } .grid { grid-template-columns: 1fr; } }
    </style>
</head>
<body>
    <nav class="navbar">
        <div class="nav-brand">
            <div class="nav-logo"><svg viewBox="0 0 24 24"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 10.99h7c-.53 4.12-3.28 7.79-7 8.94V12H5V6.3l7-3.11v8.8z"/></svg></div>
            <div><div class="nav-title">DefendR SIEM</div><div class="nav-subtitle">Security Operations Center</div></div>
        </div>
        <div class="nav-status">
            <div class="status-indicator"><div class="status-dot"></div><span class="status-text">Monitoring</span></div>
            <span class="nav-time" id="navTime"></span>
        </div>
    </nav>
    <div class="container">
        <div class="metrics">
            <div class="metric"><div class="metric-label">Total Events</div><div class="metric-value" id="total">0</div></div>
            <div class="metric critical"><div class="metric-label">Critical</div><div class="metric-value" id="critical">0</div></div>
            <div class="metric high"><div class="metric-label">High</div><div class="metric-value" id="high">0</div></div>
            <div class="metric medium"><div class="metric-label">Medium</div><div class="metric-value" id="medium">0</div></div>
            <div class="metric"><div class="metric-label">Threats</div><div class="metric-value" id="threats">0</div></div>
            <div class="metric ai"><div class="metric-label">AI Analyzed</div><div class="metric-value" id="ai">0</div></div>
        </div>
        <div class="grid">
            <div class="card">
                <div class="card-header"><span class="card-title">Security Events</span><button class="btn" onclick="loadEvents()">Refresh</button></div>
                <div class="card-body" id="events"></div>
            </div>
            <div class="sidebar">
                <div class="card"><div class="card-header"><span class="card-title">Active Alerts</span></div><div class="card-body" id="alerts" style="max-height:260px"></div></div>
                <div class="card"><div class="card-header"><span class="card-title">AI Threat Analysis</span></div><div class="card-body" id="insights" style="max-height:220px"></div></div>
            </div>
        </div>
    </div>
    <script>
        function updateTime(){document.getElementById('navTime').textContent=new Date().toLocaleString('en-US',{weekday:'short',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'})}
        updateTime();setInterval(updateTime,1000);
        async function loadStats(){const r=await fetch('/api/stats');const s=await r.json();document.getElementById('total').textContent=s.total_events.toLocaleString();document.getElementById('critical').textContent=s.critical||0;document.getElementById('high').textContent=s.high||0;document.getElementById('medium').textContent=s.medium||0;document.getElementById('threats').textContent=s.threats_detected;document.getElementById('ai').textContent=s.ai_analyzed}
        async function loadEvents(){const r=await fetch('/api/events?limit=30');const d=await r.json();document.getElementById('events').innerHTML=d.events.map(e=>`<div class="event-row"><span class="event-time">${new Date(e.timestamp).toLocaleTimeString('en-US',{hour:'2-digit',minute:'2-digit',second:'2-digit'})}</span><span class="event-badge badge-${e.severity.toLowerCase()}">${e.severity}</span><span class="event-msg" title="${e.message}">${e.message}</span><span class="event-score">${(e.threat_score*100).toFixed(0)}%</span></div>`).join('')||'<div class="empty-state">No events</div>'}
        async function loadAlerts(){const r=await fetch('/api/alerts');const d=await r.json();document.getElementById('alerts').innerHTML=d.alerts.slice(0,8).map(a=>`<div class="alert-item"><div class="alert-header"><span class="event-badge badge-${a.severity.toLowerCase()}">${a.severity}</span><span class="alert-time">${new Date(a.timestamp).toLocaleTimeString()}</span></div><div class="alert-msg">${a.message}</div>${a.analysis?`<div class="alert-ai"><span class="alert-ai-label">AI:</span>${a.analysis}</div>`:''}</div>`).join('')||'<div class="empty-state">No active alerts</div>'}
        async function loadInsights(){const r=await fetch('/api/insights');const d=await r.json();document.getElementById('insights').innerHTML=d.insights.slice(0,8).map(i=>`<div class="insight-item"><div class="insight-time">${new Date(i.timestamp).toLocaleTimeString()}</div><div class="insight-text">${i.insight}</div></div>`).join('')||'<div class="empty-state">AI insights will appear here</div>'}
        loadStats();loadEvents();loadAlerts();loadInsights();
        setInterval(loadStats,5000);setInterval(loadEvents,5000);setInterval(loadAlerts,5000);setInterval(loadInsights,10000);
    </script>
</body>
</html>"""


def run(host: str = "0.0.0.0", port: int = PORT):
    """Start the SIEM server (blocking)."""
    print("""
    ____        __               ______
   / __ \\___  / /__  ____  ____/ / __ \\
  / / / / _ \\/ / _ \\/ __ \\/ __  / /_/ /
 / /_/ /  __/ /  __/ / / / /_/ / _, _/
/_____/\\___/_/\\___/_/ /_/\\__,_/_/ |_|
      SIEM — Security Operations Center
""")
    print(f"  Dashboard: http://localhost:{port}")
    print(f"  AI Engine: {LLM_MODEL} via {LLM_URL}")
    print(f"  Collecting: System logs, Network, Processes")
    key = get_api_key()
    source = "$DEFENDR_API_KEY" if os.environ.get("DEFENDR_API_KEY") else str(key_file())
    print(f"  Log ingestion: POST /log  (header {API_KEY_HEADER})")
    print(f"  API key:   {key}")
    print(f"             from {source}")
    print(f"  Red team:  DEFENDR_API_KEY={key} defendr redteam --target <this-host>")
    print()
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    run()
