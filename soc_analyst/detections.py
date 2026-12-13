"""Detection rules mapped to MITRE ATT&CK. Deterministic: the LLM never decides what is an attack."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .parsers import Event

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Alert:
    rule: str
    severity: str
    mitre: str
    ip: str
    summary: str
    count: int = 1
    evidence: list[str] = field(default_factory=list)


WEB_SIGNATURES = [
    ("SQL injection attempt", "high", "T1190 Exploit Public-Facing Application",
     r"(\bunion\b.+\bselect\b|'\s*or\s*'?\d+'?\s*=\s*'?\d|;\s*drop\s+table|sleep\(\d+\)|--\s*$)"),
    ("Cross-site scripting attempt", "medium", "T1190 Exploit Public-Facing Application",
     r"(<script|javascript:|onerror\s*=|onload\s*=)"),
    ("Path traversal attempt", "high", "T1083 File and Directory Discovery",
     r"(\.\./|\.\.\\|/etc/passwd|win\.ini)"),
    ("Sensitive file probing", "medium", "T1595.003 Active Scanning: Wordlist Scanning",
     r"(/\.env\b|/\.git/|/wp-config\.php|/\.aws/|/backup\.(zip|sql)|/phpmyadmin)"),
    ("Command injection attempt", "critical", "T1059 Command and Scripting Interpreter",
     r"(;|\|\||&&|\$\()\s*(cat|wget|curl|bash|sh|nc)\b"),
]
SCANNER_AGENTS = r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei)"


def detect_web(events: list[Event]) -> list[Alert]:
    grouped: dict[tuple[str, str], Alert] = {}
    for ev in (e for e in events if e.source == "web"):
        hits = [(n, s, m) for n, s, m, rx in WEB_SIGNATURES if re.search(rx, ev.path, re.I)]
        if re.search(SCANNER_AGENTS, ev.agent, re.I):
            hits.append(("Known scanner user-agent", "medium", "T1595 Active Scanning"))
        for name, sev, mitre in hits:
            key = (name, ev.ip)
            if key not in grouped:
                grouped[key] = Alert(name, sev, mitre, ev.ip, f"{name} from {ev.ip}", 0)
            a = grouped[key]
            a.count += 1
            if len(a.evidence) < 3:
                a.evidence.append(ev.raw[:220])
            if sev == "high" and ev.status == 200 and a.severity != "critical":
                a.severity, a.summary = "critical", f"{name} from {ev.ip} got HTTP 200 (possible success)"
    return list(grouped.values())


def detect_ssh(events: list[Event], threshold: int = 5, window: timedelta = timedelta(minutes=5)) -> list[Alert]:
    alerts, failures = [], defaultdict(list)
    brute: set[str] = set()
    for ev in (e for e in events if e.source == "ssh"):
        if ev.action in ("failed", "invalid_user"):
            failures[ev.ip].append(ev)
            recent = [f for f in failures[ev.ip] if ev.ts - f.ts <= window]
            if len(recent) >= threshold and ev.ip not in brute:
                brute.add(ev.ip)
                users = sorted({f.user for f in recent})
                alerts.append(Alert("SSH brute force", "high", "T1110 Brute Force", ev.ip,
                                    f"{len(recent)} failed logins in {window} from {ev.ip} (users: {', '.join(users[:5])})",
                                    len(recent), [f.raw for f in recent[:3]]))
        elif ev.action == "accepted" and ev.ip in brute:
            alerts.append(Alert("Successful login after brute force", "critical", "T1078 Valid Accounts", ev.ip,
                                f"{ev.ip} logged in as '{ev.user}' after a brute-force attack: likely compromised account",
                                1, [ev.raw]))
    return alerts


def detect_all(events: list[Event]) -> list[Alert]:
    alerts = detect_ssh(events) + detect_web(events)
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER[a.severity], -a.count))


def iocs(alerts: list[Alert]) -> dict[str, dict]:
    """Indicators of compromise: one entry per attacking IP with its worst severity and techniques."""
    out: dict[str, dict] = {}
    for a in alerts:
        entry = out.setdefault(a.ip, {"severity": a.severity, "techniques": set(), "alerts": 0})
        entry["alerts"] += a.count
        entry["techniques"].add(a.mitre.split()[0])
        if SEVERITY_ORDER[a.severity] < SEVERITY_ORDER[entry["severity"]]:
            entry["severity"] = a.severity
    return {ip: {**v, "techniques": sorted(v["techniques"])} for ip, v in out.items()}
