"""Parse common log formats into normalized events."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_plus


@dataclass
class Event:
    ts: datetime
    source: str            # "ssh" | "web"
    ip: str
    action: str            # ssh: failed / accepted / invalid_user ; web: request
    user: str = ""
    path: str = ""
    status: int = 0
    agent: str = ""
    raw: str = field(default="", repr=False)


SSH_RX = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}) \S+ sshd\[\d+\]: "
    r"(?P<msg>Failed password for (?:invalid user )?(?P<fuser>\S+)|Accepted \w+ for (?P<auser>\S+)|Invalid user (?P<iuser>\S+))"
    r" from (?P<ip>[\d.]+)")
WEB_RX = re.compile(
    r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<agent>[^"]*)"')


def parse_ssh(line: str, year: int = 2026) -> Event | None:
    m = SSH_RX.search(line)
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
    if m["auser"]:
        action, user = "accepted", m["auser"]
    elif m["fuser"]:
        action, user = "failed", m["fuser"]
    else:
        action, user = "invalid_user", m["iuser"]
    return Event(ts, "ssh", m["ip"], action, user=user, raw=line)


def parse_web(line: str) -> Event | None:
    m = WEB_RX.search(line)
    if not m:
        return None
    ts = datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S")
    return Event(ts, "web", m["ip"], "request", path=unquote_plus(m["path"]), status=int(m["status"]),
                 agent=m["agent"], raw=line)


def parse_file(path: Path) -> list[Event]:
    events = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        ev = parse_ssh(line) or parse_web(line)
        if ev:
            events.append(ev)
    return sorted(events, key=lambda e: e.ts)
