"""Normalized event + alert schema (a lightweight subset of Elastic Common Schema).

Every parser converts its raw log line into an `Event`. Every detection layer
(Sigma rules, correlation, UEBA) produces `Alert` objects. Keeping one schema
is what lets a SOC correlate an SSH log with a Windows event with an AI-agent
tool call - the same idea real SIEMs (Splunk CIM, Elastic ECS, Sentinel ASIM) use.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Optional


@dataclass
class Event:
    timestamp: datetime
    source: str                      # auth | windows | web | agent
    host: str = ""
    user: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    event_id: str = ""               # Windows EventID / sshd action / http status
    action: str = ""                 # normalized verb: login_failed, process_create ...
    outcome: str = ""                # success | failure | unknown
    process: str = ""
    parent_process: str = ""
    command_line: str = ""
    url: str = ""
    http_method: str = ""
    status: int = 0
    user_agent: str = ""
    # AI-agent (MCP) telemetry
    agent_id: str = ""
    session_id: str = ""
    tool: str = ""
    tool_args: str = ""
    content: str = ""
    dest_domain: str = ""
    extra: dict = field(default_factory=dict)
    raw: str = ""

    @property
    def uid(self) -> str:
        return hashlib.sha1(f"{self.timestamp.isoformat()}|{self.source}|{self.raw}".encode()).hexdigest()[:12]

    def flat(self) -> dict[str, Any]:
        """Flat dict used by the Sigma engine (extra fields are merged at top level)."""
        d = asdict(self)
        extra = d.pop("extra") or {}
        d.update(extra)
        d["timestamp"] = self.timestamp.isoformat()
        return d

    def to_json(self) -> str:
        return json.dumps(self.flat(), default=str)


SEVERITY_BASE = {"informational": 10, "low": 25, "medium": 45, "high": 70, "critical": 90}


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    timestamp: datetime
    layer: str                        # sigma | correlation | ueba
    description: str = ""
    techniques: list[str] = field(default_factory=list)   # ATT&CK / ATLAS ids
    tactics: list[str] = field(default_factory=list)
    entities: dict[str, str] = field(default_factory=dict)  # src_ip, user, host, agent_id
    evidence: list[str] = field(default_factory=list)       # event uids
    evidence_raw: list[str] = field(default_factory=list)
    intel: list[dict] = field(default_factory=list)
    ueba_anomaly: bool = False
    risk_score: int = 0
    priority: str = ""
    false_positives: list[str] = field(default_factory=list)
    hits: int = 1                     # raw matches folded in by throttling
    alert_id: Optional[int] = None

    def key_entity(self) -> str:
        """Entity used to group alerts into one case/incident."""
        e = self.entities
        return e.get("src_ip") or e.get("agent_id") or e.get("user") or e.get("host") or "unknown"
