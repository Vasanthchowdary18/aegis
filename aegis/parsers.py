"""Log parsers: raw log line -> normalized Event.

Supported sources
  * Linux sshd auth.log (syslog)              -> source="auth"
  * Windows Security + Sysmon events (JSONL)  -> source="windows"
  * Apache/Nginx combined access log          -> source="web"
  * AI-agent / MCP tool-call telemetry (JSONL)-> source="agent"
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote_plus, urlparse

from .schema import Event

# ---------------------------------------------------------------- auth.log
SYSLOG_RE = re.compile(r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s(?P<time>\d\d:\d\d:\d\d)\s(?P<host>\S+)\s(?P<proc>[\w\-/]+)(?:\[\d+\])?:\s(?P<msg>.*)$")
SSH_FAIL_RE = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
SSH_OK_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")
SUDO_RE = re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$")


def parse_auth_line(line: str, year: int = 2026) -> Event | None:
    m = SYSLOG_RE.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    msg, host, proc = m["msg"], m["host"], m["proc"]
    ev = Event(timestamp=ts, source="auth", host=host, process=proc, raw=line.strip())
    if f := SSH_FAIL_RE.search(msg):
        ev.user, ev.src_ip, ev.action, ev.outcome = f["user"], f["ip"], "login_failed", "failure"
        ev.extra["invalid_user"] = "invalid user" in msg
    elif s := SSH_OK_RE.search(msg):
        ev.user, ev.src_ip, ev.action, ev.outcome = s["user"], s["ip"], "login_success", "success"
    elif proc == "sudo" and (su := SUDO_RE.search(msg)):
        ev.user, ev.command_line, ev.action, ev.outcome = su["user"], su["cmd"].strip(), "sudo_command", "success"
    else:
        ev.action = "other"
    ev.content = msg
    return ev


# ---------------------------------------------------------------- Windows
WIN_ACTIONS = {
    "4624": "login_success", "4625": "login_failed", "4688": "process_create",
    "4720": "user_created", "4732": "group_member_added", "1102": "log_cleared",
    "4698": "scheduled_task_created", "1": "process_create", "3": "network_connect",
    "10": "process_access", "11": "file_create",
}


ACTOR_IS_SUBJECT = {"4720", "4732", "4698", "1102"}


def parse_windows_line(line: str) -> Event | None:
    try:
        r = json.loads(line)
    except json.JSONDecodeError:
        return None
    d = r.get("EventData", {})
    eid = str(r.get("EventID", ""))
    channel = r.get("Channel", "")
    # Sysmon EventID 1 and Security 4688 collide in meaning but not number: keep channel.
    ev = Event(
        timestamp=datetime.fromisoformat(r["TimeCreated"].replace("Z", "")),
        source="windows",
        host=r.get("Computer", ""),
        event_id=eid,
        # actor-centric user: for account-management events the actor is the Subject
        user=(d.get("SubjectUserName", "") if eid in ACTOR_IS_SUBJECT
              else d.get("TargetUserName") or d.get("User") or d.get("SubjectUserName", "")).split("\\")[-1],
        src_ip=d.get("IpAddress") or d.get("SourceIp", ""),
        dst_ip=d.get("DestinationIp", ""),
        process=d.get("Image") or d.get("NewProcessName") or d.get("SourceImage", ""),
        parent_process=d.get("ParentImage") or d.get("ParentProcessName", ""),
        command_line=d.get("CommandLine", ""),
        action=WIN_ACTIONS.get(eid, "other"),
        raw=line.strip(),
    )
    ev.outcome = "failure" if eid == "4625" else "success"
    ev.extra = {"Channel": channel, "EventID": eid, **{k: v for k, v in d.items()}}
    if ev.src_ip in ("-", "::1", "127.0.0.1"):
        ev.src_ip = ""
    return ev


# ---------------------------------------------------------------- web access
WEB_RE = re.compile(
    r'^(?P<ip>[\d.]+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+|-) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)


def parse_web_line(line: str, host: str = "web01") -> Event | None:
    m = WEB_RE.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S")
    decoded = unquote_plus(unquote_plus(m["url"]))      # double-decode: attackers double-encode
    ev = Event(
        timestamp=ts, source="web", host=host, src_ip=m["ip"],
        user="" if m["user"] == "-" else m["user"],
        http_method=m["method"], url=decoded, status=int(m["status"]),
        user_agent=m["ua"], action="http_request",
        outcome="success" if int(m["status"]) < 400 else "failure", raw=line.strip(),
    )
    ev.extra["url_path"] = urlparse(decoded).path
    return ev


# ---------------------------------------------------------------- AI agent / MCP
def parse_agent_line(line: str) -> Event | None:
    """Telemetry emitted by an MCP-connected AI agent (OpenTelemetry-style JSON).

    event_type: user_prompt | context_ingest | tool_call | tool_result | llm_response
    """
    try:
        r = json.loads(line)
    except json.JSONDecodeError:
        return None
    args = r.get("args") or {}
    args_s = json.dumps(args) if isinstance(args, dict) else str(args)
    dest = ""
    if isinstance(args, dict) and args.get("url"):
        dest = urlparse(args["url"]).hostname or ""
    return Event(
        timestamp=datetime.fromisoformat(r["ts"].replace("Z", "")),
        source="agent", host=r.get("host", "ai-gw01"), user=r.get("user", ""),
        agent_id=r.get("agent_id", ""), session_id=r.get("session_id", ""),
        action=r.get("event_type", ""), tool=r.get("tool", ""), tool_args=args_s,
        content=r.get("content", ""), dest_domain=dest, src_ip=r.get("client_ip", ""),
        outcome=r.get("status", "success"),
        extra={"mcp_server": r.get("mcp_server", ""), "content_origin": r.get("origin", "")},
        raw=line.strip(),
    )


PARSERS = {
    "auth.log": parse_auth_line,
    "windows_events.jsonl": parse_windows_line,
    "web_access.log": parse_web_line,
    "agent_telemetry.jsonl": parse_agent_line,
}


def load_directory(log_dir: str | Path) -> list[Event]:
    """Parse every known log file in a directory; return events sorted by time."""
    events: list[Event] = []
    bad = 0
    for name, fn in PARSERS.items():
        p = Path(log_dir) / name
        if not p.exists():
            continue
        for line in p.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            ev = fn(line)
            if ev is None:
                bad += 1
            else:
                events.append(ev)
    events.sort(key=lambda e: e.timestamp)
    if bad:
        print(f"[ingest] skipped {bad} unparseable lines")
    return events


def iter_follow(path: Path) -> Iterator[str]:  # pragma: no cover - used for live mode
    """tail -f style generator for live ingestion."""
    import time
    with path.open() as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line
