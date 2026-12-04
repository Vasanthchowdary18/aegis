"""Risk-based alerting: turn a raw severity into a 0-100 risk score + P1..P4 priority.

score = severity base
      + 15 if a threat-intel feed knows the IOC
      + asset criticality bonus (crown jewels such as a domain controller)
      + 10 if UEBA also flagged the same entity
      + 5 per extra ATT&CK tactic in a correlated alert
"""
from __future__ import annotations

from pathlib import Path

import yaml

from .schema import SEVERITY_BASE, Alert


def load_assets(path: str | Path) -> dict:
    p = Path(path)
    return yaml.safe_load(p.read_text()) if p.exists() else {"assets": {}}


def score(alerts: list[Alert], assets: dict) -> None:
    crit = {name: info.get("criticality", 0) for name, info in assets.get("assets", {}).items()}
    ueba_entities = {v for a in alerts if a.ueba_anomaly for v in a.entities.values()}
    for a in alerts:
        s = SEVERITY_BASE.get(a.severity, 30)
        if a.intel:
            s += 15
        s += {3: 15, 2: 8, 1: 3}.get(crit.get(a.entities.get("host", ""), 0), 0)
        if not a.ueba_anomaly and ueba_entities & set(a.entities.values()):
            s += 10
        if a.layer == "correlation":
            s += 5 * max(0, len(set(a.tactics)) - 1)
        a.risk_score = min(100, s)
        a.priority = "P1" if s >= 85 else "P2" if s >= 65 else "P3" if s >= 40 else "P4"
