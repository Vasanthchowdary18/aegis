"""Stateful correlation rules - the part single-event rules can't do.

C-001  Brute force           : >= N failed logins from one IP inside a sliding window
C-002  Brute force -> success: brute force followed by a successful login from same IP
C-003  AI-agent hijack chain : untrusted content with injection markers -> sensitive tool
                               call -> outbound egress, all in the same agent session
C-004  Multi-stage campaign  : one source IP seen across >= 3 ATT&CK tactics
C-005  Password spray        : one IP failing against >= N distinct usernames
"""
from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta

from .schema import Alert, Event

SENSITIVE_TOOLS = {"read_file", "shell_exec", "db_query", "get_secret", "list_directory"}
EGRESS_TOOLS = {"http_post", "http_request", "send_email", "webhook"}
SENSITIVE_PATTERNS = (".aws/credentials", ".ssh/id_", "/etc/shadow", ".env", "secrets", "customers")


def brute_force(events: list[Event], threshold: int = 10, window_min: int = 5) -> list[Alert]:
    alerts, win = [], defaultdict(deque)
    fired: set[str] = set()
    for ev in events:
        if ev.action != "login_failed" or not ev.src_ip:
            continue
        q = win[ev.src_ip]
        q.append(ev)
        while q and ev.timestamp - q[0].timestamp > timedelta(minutes=window_min):
            q.popleft()
        if len(q) >= threshold and ev.src_ip not in fired:
            fired.add(ev.src_ip)
            alerts.append(Alert(
                rule_id="C-001", title=f"Brute force: {len(q)} failed logins in {window_min} min",
                severity="high", timestamp=ev.timestamp, layer="correlation",
                description=f"{ev.src_ip} failed authentication {len(q)} times against {ev.host} within {window_min} minutes.",
                techniques=["T1110.001"], tactics=["credential_access"],
                entities={"src_ip": ev.src_ip, "host": ev.host},
                evidence=[e.uid for e in q], evidence_raw=[e.raw for e in list(q)[:5]],
            ))
    return alerts


def password_spray(events: list[Event], min_users: int = 5, window_min: int = 10) -> list[Alert]:
    alerts, seen = [], defaultdict(list)
    fired = set()
    for ev in events:
        if ev.action != "login_failed" or not ev.src_ip:
            continue
        seen[ev.src_ip] = [e for e in seen[ev.src_ip] if ev.timestamp - e.timestamp <= timedelta(minutes=window_min)] + [ev]
        users = {e.user for e in seen[ev.src_ip]}
        if len(users) >= min_users and ev.src_ip not in fired:
            fired.add(ev.src_ip)
            alerts.append(Alert(
                rule_id="C-005", title=f"Password spray across {len(users)} accounts",
                severity="high", timestamp=ev.timestamp, layer="correlation",
                description=f"{ev.src_ip} tried {len(users)} different usernames: {', '.join(sorted(users))[:120]}",
                techniques=["T1110.003"], tactics=["credential_access"],
                entities={"src_ip": ev.src_ip, "host": ev.host},
                evidence=[e.uid for e in seen[ev.src_ip]],
            ))
    return alerts


def brute_then_success(events: list[Event], bf_alerts: list[Alert], within_min: int = 30) -> list[Alert]:
    alerts = []
    bf_ips = {a.entities["src_ip"]: a.timestamp for a in bf_alerts}
    for ev in events:
        if ev.action == "login_success" and ev.src_ip in bf_ips:
            t0 = bf_ips[ev.src_ip]
            if timedelta(0) <= ev.timestamp - t0 <= timedelta(minutes=within_min):
                alerts.append(Alert(
                    rule_id="C-002", title=f"Account compromise: '{ev.user}' logged in after brute force",
                    severity="critical", timestamp=ev.timestamp, layer="correlation",
                    description=f"Successful login as {ev.user} on {ev.host} from {ev.src_ip} shortly after a brute-force burst from the same IP.",
                    techniques=["T1110.001", "T1078"], tactics=["credential_access", "initial_access"],
                    entities={"src_ip": ev.src_ip, "user": ev.user, "host": ev.host},
                    evidence=[ev.uid], evidence_raw=[ev.raw],
                ))
                bf_ips.pop(ev.src_ip)
    return alerts


def agent_hijack_chain(events: list[Event], sigma_alerts: list[Alert], window_min: int = 10) -> list[Alert]:
    """Indirect prompt injection kill chain inside one agent session."""
    injected = {}   # session -> (time, alert)
    for a in sigma_alerts:
        if any(t.startswith("AML.T0051") for t in a.techniques) and a.entities.get("session_id"):
            injected.setdefault(a.entities["session_id"], a.timestamp)
    alerts = []
    state = defaultdict(dict)
    for ev in events:
        if ev.source != "agent" or ev.session_id not in injected or ev.action != "tool_call":
            continue
        if ev.timestamp - injected[ev.session_id] > timedelta(minutes=window_min):
            continue
        s = state[ev.session_id]
        if ev.tool in SENSITIVE_TOOLS and any(p in ev.tool_args.lower() for p in SENSITIVE_PATTERNS):
            s["sensitive"] = ev
        elif ev.tool in EGRESS_TOOLS and "sensitive" in s and "fired" not in s:
            s["fired"] = True
            sens = s["sensitive"]
            alerts.append(Alert(
                rule_id="C-003", title="AI agent hijack: injection -> secret access -> exfiltration",
                severity="critical", timestamp=ev.timestamp, layer="correlation",
                description=(f"Agent {ev.agent_id} ingested content containing prompt-injection markers, then called "
                             f"{sens.tool}({sens.tool_args[:60]}) and sent data out via {ev.tool} to {ev.dest_domain}. "
                             "Classic confused-deputy / indirect prompt injection pattern."),
                techniques=["AML.T0051.001", "AML.T0053", "T1552.001", "T1567"],
                tactics=["execution", "credential_access", "exfiltration"],
                entities={"agent_id": ev.agent_id, "session_id": ev.session_id, "user": ev.user,
                          "dest_domain": ev.dest_domain},
                evidence=[sens.uid, ev.uid], evidence_raw=[sens.raw, ev.raw],
            ))
    return alerts


def multi_stage_campaign(alerts: list[Alert], min_tactics: int = 3) -> list[Alert]:
    by_ip = defaultdict(list)
    for a in alerts:
        if ip := a.entities.get("src_ip"):
            by_ip[ip].append(a)
    out = []
    for ip, al in by_ip.items():
        tactics = {t for a in al for t in a.tactics}
        if len(tactics) >= min_tactics:
            al.sort(key=lambda a: a.timestamp)
            out.append(Alert(
                rule_id="C-004", title=f"Multi-stage intrusion campaign from {ip}",
                severity="critical", timestamp=al[-1].timestamp, layer="correlation",
                description=f"{ip} triggered {len(al)} alerts across {len(tactics)} tactics: {', '.join(sorted(tactics))}.",
                techniques=sorted({t for a in al for t in a.techniques}), tactics=sorted(tactics),
                entities={"src_ip": ip}, evidence=[e for a in al for e in a.evidence][:50],
            ))
    return out


def throttle(alerts: list[Alert], window_min: int = 15) -> list[Alert]:
    """Alert suppression / aggregation: same rule + same entity inside a window becomes
    ONE alert with a hit counter. This is how SIEMs fight alert fatigue."""
    out: list[Alert] = []
    open_: dict[tuple, Alert] = {}
    for a in sorted(alerts, key=lambda x: x.timestamp):
        key = (a.rule_id, a.key_entity(), a.entities.get("session_id", ""))
        cur = open_.get(key)
        if cur and a.timestamp - cur.timestamp <= timedelta(minutes=window_min):
            cur.evidence += a.evidence
            cur.evidence_raw += a.evidence_raw
            cur.hits += 1
            continue
        open_[key] = a
        out.append(a)
    for a in out:
        if a.hits > 1:
            a.title = f"{a.title} (x{a.hits})"
    return out


def run_all(events: list[Event], sigma_alerts: list[Alert]) -> list[Alert]:
    bf = brute_force(events)
    out = bf + password_spray(events) + brute_then_success(events, bf) + agent_hijack_chain(events, sigma_alerts)
    out += multi_stage_campaign(sigma_alerts + out)
    return out
