"""
Security Monitoring Dashboard - Flask Backend
==============================================
This is the main application file. It does three things:
  1. Generates realistic fake security log data (so we don't need a real database)
  2. Runs anomaly detection on that data (spike detection, geo-anomalies, etc.)
  3. Exposes JSON API endpoints that the frontend polls every few seconds

Architecture:
  - All data lives in memory (a Python list) and is regenerated on each server start
  - A background thread continuously appends new "live" log events
  - The frontend fetches /api/logs, /api/stats, /api/alerts via plain fetch() calls
"""

import random
import time
import threading
#import warnings
from datetime import datetime, timedelta, timezone
from collections import defaultdict
from flask import Flask, jsonify, render_template

SGT = timezone(timedelta(hours=8))  # Singapore Time (UTC+8)
#warnings.filterwarnings("ignore", category=DeprecationWarning)

# ──────────────────────────────────────────────
# App Setup
# ──────────────────────────────────────────────
app = Flask(__name__)

# ──────────────────────────────────────────────
# Seed Data: IPs, users, locations, user agents
# These are used to generate realistic-looking logs.
# ──────────────────────────────────────────────

# Suspicious IPs — these will trigger more failed logins and alerts
SUSPICIOUS_IPS = [
    "185.220.101.42",  # Known Tor exit node range
    "194.165.16.11",
    "45.142.212.100",
    "91.108.4.0",
    "103.21.244.0",
]

# Normal office/user IPs
NORMAL_IPS = [
    "192.168.1." + str(i) for i in range(10, 30)  # Internal network
] + [
    "203.0.113.10", "198.51.100.22", "10.0.0.5", "172.16.0.8"
]

ALL_IPS = SUSPICIOUS_IPS + NORMAL_IPS

# Sample usernames — mix of real-looking and obvious brute-force targets
USERNAMES = [
    "admin", "alice.chen", "bob.marley", "root", "j.smith",
    "carol.white", "administrator", "test", "david.lee", "guest",
    "m.nguyen", "service_account", "deploy", "backup_user"
]

# Geo-locations paired with IPs (simplified — real apps would use MaxMind GeoIP)
GEO_MAP = {
    "185.220.101.42": ("Russia", "🇷🇺"),
    "194.165.16.11":  ("China", "🇨🇳"),
    "45.142.212.100": ("Netherlands", "🇳🇱"),   # Many VPNs route through NL
    "91.108.4.0":     ("Iran", "🇮🇷"),
    "103.21.244.0":   ("Unknown", "🌐"),
}

# Event types that can appear in logs
EVENT_TYPES = ["login_success", "login_failure", "logout", "privilege_escalation",
               "file_access", "config_change", "port_scan", "brute_force"]

# Threat severity levels — maps to color coding in the UI
SEVERITY = {
    "login_success":        "info",
    "login_failure":        "warning",
    "logout":               "info",
    "privilege_escalation": "critical",
    "file_access":          "info",
    "config_change":        "warning",
    "port_scan":            "critical",
    "brute_force":          "critical",
}

# ──────────────────────────────────────────────
# Global Log Store
# This is a simple in-memory list. In production
# you'd use Elasticsearch, Splunk, or a database.
# ──────────────────────────────────────────────
log_store = []          # All events
alert_store = []        # Only high-severity events
log_lock = threading.Lock()   # Thread safety for background writes


# ──────────────────────────────────────────────
# Log Generation
# ──────────────────────────────────────────────

def generate_event(timestamp=None, force_suspicious=False):
    """
    Generate a single fake security log event.

    Parameters:
        timestamp   - datetime to use; defaults to now
        force_suspicious - if True, pick from suspicious IPs and use failure events

    Returns a dict that mirrors what a real SIEM log entry looks like.
    """
    if timestamp is None:
        timestamp = datetime.now(SGT) #datetime.utcnow() cause deprec error, timezone.utc is UTC

    # Suspicious IPs are weighted toward failure/attack events
    if force_suspicious or random.random() < 0.25:
        ip = random.choice(SUSPICIOUS_IPS)
        # Suspicious actors mostly fail logins or run scans
        event_type = random.choices(
            ["login_failure", "port_scan", "brute_force", "privilege_escalation"],
            weights=[50, 25, 20, 5]
        )[0]
    else:
        ip = random.choice(NORMAL_IPS)
        event_type = random.choices(
            ["login_success", "login_failure", "logout", "file_access", "config_change"],
            weights=[45, 15, 25, 10, 5]
        )[0]

    geo_country, geo_flag = GEO_MAP.get(ip, ("Singapore", "🇸🇬"))

    return {
        "id":         int(time.time() * 1000) + random.randint(0, 999),
        "timestamp":  timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ip":         ip,
        "username":   random.choice(USERNAMES),
        "event_type": event_type,
        "severity":   SEVERITY[event_type],
        "country":    geo_country,
        "flag":       geo_flag,
        "port":       random.choice([22, 80, 443, 3389, 8080, 5432]) if "scan" in event_type else None,
        "message":    _build_message(event_type, ip),
    }


def _build_message(event_type, ip):
    """Return a human-readable message for a given event type."""
    messages = {
        "login_success":        f"Successful authentication from {ip}",
        "login_failure":        f"Failed login attempt from {ip}",
        "logout":               f"Session terminated for user from {ip}",
        "privilege_escalation": f"ALERT: Privilege escalation attempt from {ip}",
        "file_access":          f"Sensitive file accessed by session from {ip}",
        "config_change":        f"System configuration modified from {ip}",
        "port_scan":            f"ALERT: Port scan detected originating from {ip}",
        "brute_force":          f"CRITICAL: Brute-force attack pattern detected from {ip}",
    }
    return messages.get(event_type, f"Unknown event from {ip}")


def seed_historical_logs(hours=24, events_per_hour=30):
    """
    Pre-populate the log store with 24 hours of historical data.

    This gives the dashboard meaningful charts on first load.
    We also inject two 'attack spikes' to make anomaly detection visible.
    """
    global log_store, alert_store

    now = datetime.now(SGT)
    logs = []

    for h in range(hours, 0, -1):
        hour_start = now - timedelta(hours=h)

        # Inject attack spike at hours 6 and 14 (for visible anomaly on chart)
        is_spike = h in (6, 14)
        count = events_per_hour * 4 if is_spike else events_per_hour

        for _ in range(count):
            # Spread events randomly within the hour
            offset = timedelta(minutes=random.randint(0, 59),
                               seconds=random.randint(0, 59))
            ts = hour_start + offset
            event = generate_event(timestamp=ts, force_suspicious=is_spike)
            logs.append(event)

    # Sort chronologically
    logs.sort(key=lambda e: e["timestamp"])

    with log_lock:
        log_store.extend(logs)
        # Alerts = only critical events
        alert_store.extend([e for e in logs if e["severity"] == "critical"])


def background_log_generator():
    """
    Runs in a daemon thread. Every 2-4 seconds it appends a new live event.
    This simulates a real-time log stream so the dashboard feels 'live'.
    """
    while True:
        sleep_time = random.uniform(2, 4)
        time.sleep(sleep_time)

        event = generate_event()
        with log_lock:
            log_store.append(event)
            # Keep the last 5000 events to avoid unbounded memory growth
            if len(log_store) > 5000:
                log_store.pop(0)

            if event["severity"] == "critical":
                alert_store.append(event)
                if len(alert_store) > 500:
                    alert_store.pop(0)


# ──────────────────────────────────────────────
# Anomaly Detection
# ──────────────────────────────────────────────

def detect_anomalies(logs):
    """
    Very simplified anomaly detection — looks for:
      1. Failed login spikes per IP (>10 failures = brute force flag)
      2. Port scan activity
      3. Privilege escalation events (always anomalous)
      4. High event volume in the last 5 minutes (volumetric spike)

    In a real SIEM this would use statistical baselines, ML models,
    or rule engines (Sigma rules, YARA, etc.)

    Returns a list of anomaly dicts for display in the UI.
    """
    anomalies = []
    fail_counts = defaultdict(int)
    scan_ips = set()

    for event in logs:
        if event["event_type"] == "login_failure":
            fail_counts[event["ip"]] += 1
        if event["event_type"] in ("port_scan", "brute_force"):
            scan_ips.add(event["ip"])

    # Rule 1: Brute-force detection — >10 failures from one IP
    for ip, count in fail_counts.items():
        if count > 10:
            anomalies.append({
                "type":        "Brute Force Detected",
                "description": f"{count} failed login attempts from {ip}",
                "ip":          ip,
                "severity":    "critical",
                "count":       count,
            })

    # Rule 2: Port scan detection
    for ip in scan_ips:
        anomalies.append({
            "type":        "Port Scan Activity",
            "description": f"Systematic port scan behavior from {ip}",
            "ip":          ip,
            "severity":    "critical",
            "count":       None,
        })

    # Rule 3: Volumetric spike — events in last 5 minutes vs. baseline
    now = datetime.now(SGT)
    five_min_ago = now - timedelta(minutes=5)
    recent = [e for e in logs if e["timestamp"] > five_min_ago.strftime("%Y-%m-%dT%H:%M:%SZ")]
    if len(recent) > 25:   # Threshold: >25 events in 5 min = suspicious
        anomalies.append({
            "type":        "Volumetric Spike",
            "description": f"{len(recent)} events in the last 5 minutes (threshold: 25)",
            "ip":          "Multiple",
            "severity":    "warning",
            "count":       len(recent),
        })

    return anomalies


# ──────────────────────────────────────────────
# API Endpoints
# The frontend fetches these via JavaScript fetch()
# ──────────────────────────────────────────────

@app.route("/")
def index():
    """Serve the main dashboard HTML page."""
    return render_template("dashboard.html")


@app.route("/api/logs")
def api_logs():
    """
    Returns the 100 most recent log events.
    The frontend polls this every 3 seconds to update the live feed.
    """
    with log_lock:
        recent = list(log_store[-100:])   # Last 100 events
    recent.reverse()  # Newest first for the UI table
    return jsonify(recent)


@app.route("/api/stats")
def api_stats():
    """
    Returns aggregate statistics for the summary cards and charts.

    Includes:
      - Total events, failed logins, critical alerts
      - Hourly breakdown for the timeline chart (last 24 hours)
      - Top attacking IPs by failure count
      - Anomaly list from the detection engine
    """
    with log_lock:
        logs = list(log_store)
        alerts = list(alert_store)

    # ── Summary counts ──
    total_events   = len(logs)
    failed_logins  = sum(1 for e in logs if e["event_type"] == "login_failure")
    critical_alerts = sum(1 for e in logs if e["severity"] == "critical")
    unique_ips     = len(set(e["ip"] for e in logs))

    # ── Hourly breakdown for the area chart ──
    # We bucket events into hourly slots for the last 24 hours
    now = datetime.now(SGT)
    hourly = []
    for h in range(23, -1, -1):
        slot_start = now - timedelta(hours=h + 1)
        slot_end   = now - timedelta(hours=h)
        label = slot_start.strftime("%H:%M")

        slot_events = [
            e for e in logs
            if slot_start.strftime("%Y-%m-%dT%H:%M:%SZ") <= e["timestamp"]
            <  slot_end.strftime("%Y-%m-%dT%H:%M:%SZ")
        ]

        hourly.append({
            "hour":     label,
            "total":    len(slot_events),
            "failures": sum(1 for e in slot_events if e["event_type"] == "login_failure"),
            "critical": sum(1 for e in slot_events if e["severity"] == "critical"),
        })

    # ── Top attacker IPs ──
    ip_failures = defaultdict(int)
    for e in logs:
        if e["event_type"] == "login_failure":
            ip_failures[e["ip"]] += 1
    top_attackers = sorted(ip_failures.items(), key=lambda x: x[1], reverse=True)[:5]
    top_attackers = [
        {"ip": ip, "failures": count, "geo": GEO_MAP.get(ip, ("Unknown", "🌐"))[0]}
        for ip, count in top_attackers
    ]

    # ── Event type breakdown (for the donut/bar chart) ──
    event_counts = defaultdict(int)
    for e in logs:
        event_counts[e["event_type"]] += 1

    # ── Anomaly detection ──
    anomalies = detect_anomalies(logs)

    return jsonify({
        "summary": {
            "total_events":    total_events,
            "failed_logins":   failed_logins,
            "critical_alerts": critical_alerts,
            "unique_ips":      unique_ips,
        },
        "hourly":        hourly,
        "top_attackers": top_attackers,
        "event_types":   dict(event_counts),
        "anomalies":     anomalies,
        "last_updated":  now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    })


@app.route("/api/alerts")
def api_alerts():
    """Returns the 20 most recent critical alerts."""
    with log_lock:
        recent_alerts = list(alert_store[-20:])
    recent_alerts.reverse()
    return jsonify(recent_alerts)


# ──────────────────────────────────────────────
# Startup
# ──────────────────────────────────────────────
if __name__ == "__main__":
    print("[ SENTRY ] Seeding 24 hours of historical log data...")
    seed_historical_logs()
    print(f"[ SENTRY ] Seeded {len(log_store)} events, {len(alert_store)} alerts.")

    # Start the live log generator in a background daemon thread
    # daemon=True means it dies when the main process exits
    gen_thread = threading.Thread(target=background_log_generator, daemon=True)
    gen_thread.start()
    print("[ SENTRY ] Live log generator started.")

    print("[ SENTRY ] Dashboard running at http://127.0.0.1:5000")
    #app.run(debug=False, port=5000)
    try:
        app.run(debug=False, port=5000)
    except KeyboardInterrupt:
        pass
    finally:
        print("\n[ SENTRY ] Dashboard closed.")