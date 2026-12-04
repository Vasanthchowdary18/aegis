"""User & Entity Behaviour Analytics (UEBA).

Learns a baseline from a training window (default: everything before the
last 24h of data) and flags deviations in the detection window:

  U-001  Login at an unusual hour for this user (z-score on circular hour stats)
  U-002  Login from a source IP never seen for this user
  U-003  AI agent invoked a tool it has never used before (tool-call divergence)
  U-004  Rare parent -> child process pair on a host
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import timedelta

from .schema import Alert, Event


def _circular_hour_stats(hours: list[int]) -> tuple[float, float]:
    """Mean/std on a 24h circle so 23:00 and 01:00 are 2h apart, not 22h."""
    angles = [h / 24 * 2 * math.pi for h in hours]
    s, c = sum(map(math.sin, angles)) / len(angles), sum(map(math.cos, angles)) / len(angles)
    mean = (math.atan2(s, c) / (2 * math.pi) * 24) % 24
    r = min(1.0, math.hypot(s, c))
    std = math.sqrt(-2 * math.log(r)) / (2 * math.pi) * 24 if r > 0 else 12.0
    return mean, max(std, 0.75)


def _hour_distance(a: float, b: float) -> float:
    d = abs(a - b) % 24
    return min(d, 24 - d)


class UEBA:
    def __init__(self, z_threshold: float = 3.0, min_samples: int = 5):
        self.z = z_threshold
        self.min_samples = min_samples
        self.login_hours: dict[str, list[int]] = defaultdict(list)
        self.user_ips: dict[str, set] = defaultdict(set)
        self.agent_tools: dict[str, Counter] = defaultdict(Counter)
        self.proc_pairs: dict[str, Counter] = defaultdict(Counter)

    @staticmethod
    def split(events: list[Event], detect_hours: int = 24):
        if not events:
            return [], []
        cutoff = events[-1].timestamp - timedelta(hours=detect_hours)
        return [e for e in events if e.timestamp < cutoff], [e for e in events if e.timestamp >= cutoff]

    def fit(self, events: list[Event]) -> "UEBA":
        for e in events:
            if e.action == "login_success" and e.user:
                self.login_hours[e.user].append(e.timestamp.hour)
                if e.src_ip:
                    self.user_ips[e.user].add(e.src_ip)
            elif e.source == "agent" and e.action == "tool_call":
                self.agent_tools[e.agent_id][e.tool] += 1
            elif e.action == "process_create" and e.parent_process:
                self.proc_pairs[e.host][(e.parent_process.lower().split("\\")[-1],
                                         e.process.lower().split("\\")[-1])] += 1
        return self

    def detect(self, events: list[Event]) -> list[Alert]:
        alerts, seen = [], set()

        def emit(key, **kw):
            if key in seen:
                return
            seen.add(key)
            alerts.append(Alert(layer="ueba", severity=kw.pop("severity", "medium"), ueba_anomaly=True, **kw))

        for e in events:
            if e.action == "login_success" and e.user:
                hist = self.login_hours.get(e.user, [])
                if len(hist) >= self.min_samples:
                    mean, std = _circular_hour_stats(hist)
                    z = _hour_distance(e.timestamp.hour, mean) / std
                    if z >= self.z:
                        emit(("U-001", e.user, e.timestamp.hour), rule_id="U-001",
                             title=f"Unusual login hour for {e.user} ({e.timestamp:%H:%M}, z={z:.1f})",
                             timestamp=e.timestamp, description=f"Baseline login hour ~{mean:.1f}h +/- {std:.1f}h over {len(hist)} logins.",
                             techniques=["T1078"], tactics=["initial_access"],
                             entities={"user": e.user, "src_ip": e.src_ip, "host": e.host},
                             evidence=[e.uid], evidence_raw=[e.raw])
                if self.user_ips.get(e.user) and e.src_ip and e.src_ip not in self.user_ips[e.user]:
                    emit(("U-002", e.user, e.src_ip), rule_id="U-002",
                         title=f"First-seen source IP for {e.user}: {e.src_ip}", timestamp=e.timestamp,
                         description=f"Known IPs for user: {', '.join(sorted(self.user_ips[e.user]))[:100]}",
                         techniques=["T1078"], tactics=["initial_access"],
                         entities={"user": e.user, "src_ip": e.src_ip, "host": e.host},
                         evidence=[e.uid], evidence_raw=[e.raw])
            elif e.source == "agent" and e.action == "tool_call" and self.agent_tools.get(e.agent_id):
                if e.tool not in self.agent_tools[e.agent_id]:
                    emit(("U-003", e.agent_id, e.tool), rule_id="U-003", severity="high",
                         title=f"Tool-call divergence: {e.agent_id} used never-seen tool '{e.tool}'",
                         timestamp=e.timestamp,
                         description=f"Baseline tools: {', '.join(sorted(self.agent_tools[e.agent_id]))}. "
                                     "New tool use right after untrusted content is a strong indirect-injection signal.",
                         techniques=["AML.T0053"], tactics=["execution"],
                         entities={"agent_id": e.agent_id, "session_id": e.session_id, "user": e.user},
                         evidence=[e.uid], evidence_raw=[e.raw])
            elif e.action == "process_create" and e.parent_process and self.proc_pairs.get(e.host):
                pair = (e.parent_process.lower().split("\\")[-1], e.process.lower().split("\\")[-1])
                if pair not in self.proc_pairs[e.host]:
                    emit(("U-004", e.host, pair), rule_id="U-004",
                         title=f"Rare process lineage on {e.host}: {pair[0]} -> {pair[1]}",
                         timestamp=e.timestamp, description="Parent/child pair never observed during baseline.",
                         techniques=["T1059"], tactics=["execution"],
                         entities={"host": e.host, "user": e.user}, evidence=[e.uid], evidence_raw=[e.raw])
        return alerts
