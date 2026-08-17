# SENTRY — Security Operations Dashboard

A web-based security monitoring dashboard built with Python (Flask) + HTML/CSS/JS.
Designed to mirror real SOC tools like Splunk — clarity over decoration.

---

## What It Does

| Feature | Detail |
|---|---|
| **Live Log Feed** | Auto-refreshing table of the 100 most recent events |
| **KPI Cards** | Total events, failed logins, critical alerts, unique IPs |
| **Timeline Chart** | Area chart of events/failures per hour over 24h |
| **Top Attackers** | Ranked list of IPs by failure count with mini progress bars |
| **Anomaly Detection** | Flags brute-force, port scans, volumetric spikes |
| **Event Breakdown** | Horizontal bar chart of event type distribution |
| **Alert Ticker** | Most recent critical alert displayed prominently |
| **Timestamps** | Displayed in UTC+8 across all logs and header clock |
| **Graceful Shutdown** | Ctrl+C prints shutdown confirmation before exiting |

---

## Setup & Run

```bash
# 1. Install dependency (only Flask needed, Flask version 3.0.0 or higher)
pip install "flask>=3.0.0"

# 2. Run the server
python app.py

# 3. Open your browser
#    http://127.0.0.1:5000
```

---

## Project Structure

```
security-dashboard/
├── app.py              ← Flask backend: log generation, anomaly detection, API
├── requirements.txt    ← Python dependencies
├── README.md
└── templates/
    └── dashboard.html  ← Single-file frontend: HTML + CSS + JavaScript
```

---

## Architecture

```
Browser
  │
  ├── GET /              → renders dashboard.html (Flask serve)
  ├── GET /api/stats     → aggregate stats for charts + KPIs (polled every 5s)
  ├── GET /api/logs      → last 100 raw events (polled every 5s)
  └── GET /api/alerts    → last 20 critical events

Flask (app.py)
  │
  ├── log_store[]        → in-memory list of all events (max 5000)
  ├── alert_store[]      → in-memory list of critical events (max 500)
  ├── seed_historical_logs()      → fills 24h of fake data on startup
  ├── background_log_generator()  → daemon thread: adds 1 event every 2-4s
  └── detect_anomalies()          → rule-based: brute force, port scan, volume spike
```

---

## Color System (SOC Convention)

| Color | Hex | Meaning |
|---|---|---|
| 🔴 Critical | `#FF3B3B` | Immediate action required |
| 🟡 Warning | `#FFB800` | Investigate soon |
| 🔵 Info | `#4FC3F7` | Normal / informational |
| 🟢 OK | `#00E676` | Healthy / resolved |
