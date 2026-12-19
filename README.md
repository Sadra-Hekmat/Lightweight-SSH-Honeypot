# 🍯 Lightweight SSH Honeypot

A lightweight SSH honeypot built in Python that captures attacker credentials and (after a few tries) the commands they run in a **fake, emulated shell**,
enriches with geolocation/reputation data, fires real-time alerts, and generates
automated daily HTML/PDF threat reports.

---

## Architecture

```
┌─────────────────────────────────────────────┐
│              SSH Honeypot System             │
│                                              │
│  ┌──────────┐   ┌────────────┐  ┌─────────┐ │
│  │honeypot  │──▶│enrichment  │  │alerting │ │
│  │.py       │   │.py         │  │.py      │ │
│  │(FR-1,FR-2│   │(FR-3)      │  │(FR-5)   │ │
│  └──────────┘   └────────────┘  └─────────┘ │
│       │                              │       │
│       ▼                              ▼       │
│  ┌──────────┐                 ┌──────────┐  │
│  │logs/     │                 │Webhook / │  │
│  │YYYY-MM-DD│                 │Email     │  │
│  │.json     │                 └──────────┘  │
│  └────┬─────┘                               │
│       │                                     │
│       ▼                                     │
│  ┌──────────┐                               │
│  │reporter  │──▶ reports/report_YYYY.html   │
│  │.py (FR-4)│──▶ reports/report_YYYY.pdf    │
│  └──────────┘                               │
└─────────────────────────────────────────────┘
```

---

## Quick Start

**Docker (Mac / Linux)** — Docker Desktop must be running:
```bash
./setup.sh                      # builds, starts, creates the host key on first run
docker logs -f ssh_honeypot
ssh -p 2222 root@localhost      # test it: enter any password; attempt #5+ "succeeds"
```

**Native on macOS (no Docker)**
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python main.py                  # host key auto-generated in keys/
python reporter.py 2026-01-31   # report for one date (default: yesterday)
```
PDF output needs weasyprint's native libs (`brew install pango`); without them you still get HTML.

**Tests (no dependencies):** `python3 -m unittest discover -s tests`

---

## Configuration (`config.yaml`)

| Key | Default | Description |
|-----|---------|-------------|
| `server.port` | `2222` | Listening port |
| `fake_shell.enabled` | `true` | `false` = always reject (credentials only) |
| `fake_shell.accept_after_attempts` | `5` | Per-IP attempt number from which logins succeed |
| `alerting.threshold` / `window_seconds` | `10` / `60` | Alert when one IP reaches N attempts in the window |
| `reporting.schedule` | `"00:00"` | Daily run (UTC); reports on the **previous** day |
| `security.max_connections(_per_ip)` | `500` / `10` | Flood limits |

Secrets via environment: `ABUSEIPDB_API_KEY`, `ALERT_WEBHOOK_URL`.

---

## Log Format (JSON — FR-2.1)

```json
{
  "timestamp":      "2026-06-15T20:00:00+00:00",
  "src_ip":         "198.51.100.42",
  "username":       "root",
  "password":       "admin123",
  "client_version": "SSH-2.0-libssh2_1.10.0",
  "geo": {
    "country":     "China",
    "city":        "Beijing",
    "asn":         "AS4134 Chinanet",
    "abuse_score": 87
  }
}
```

---

## Production Deployment Notes

- Move your real sshd off port 22 first, then set `ports: "22:2222"` in `docker-compose.yml`.
- The fake shell is **pure emulation** (`fakeshell.py`): no command is ever executed and no host file is read.
- The container needs outbound internet (GeoIP, webhook) but **must not reach your LAN** — enforce with a firewall/VLAN; Docker's bridge alone does not do this.
- Logs contain attacker-supplied passwords/commands: treat them as untrusted data, restrict access, and set a retention policy (GDPR).
- GeoIP uses plain-HTTP ip-api.com (free tier, 45 req/min); attacker IPs are sent to that service.

---

## Legal & Ethical Notice

This tool is intended for **research, education, and threat intelligence** on
infrastructure you own or have explicit permission to monitor. Do not deploy
on networks you do not own. Captured credential data may be subject to GDPR
(Art. 5 & 32) — ensure appropriate data minimization and access controls.

---

## Requirements Traceability

| File | Requirements Covered |
|------|----------------------|
| `honeypot.py` | FR-1, FR-2, FR-5, NFR-1, NFR-2, NFR-4 |
| `enrichment.py` | FR-3 |
| `alerting.py` | FR-5, US-09, US-10 |
| `reporter.py` | FR-4, US-06, US-07, US-08 |
| `scheduler.py` | FR-4.1, US-06 |
| `config.yaml` | FR-1.4, FR-5.1, US-02, US-10 |
| `Dockerfile` | NFR-4, NFR-6, US-11, US-12 |
| `docker-compose.yml` | FR-6, NFR-2, US-11, US-12 |
| `fakeshell.py`, `util.py`, `storage.py`, `config.py` | fake shell, bounded state, daily-rotating log, config/env loading |
