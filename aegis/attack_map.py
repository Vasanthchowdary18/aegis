"""MITRE ATT&CK + MITRE ATLAS reference data and Navigator layer export."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .schema import Alert

TECHNIQUES = {
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "Persistence"),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "Credential Access"),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", "Credential Access"),
    "T1566.001": ("Phishing: Spearphishing Attachment", "Initial Access"),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Credential Access"),
    "T1567": ("Exfiltration Over Web Service", "Exfiltration"),
    "T1548.003": ("Abuse Elevation Control: Sudo", "Privilege Escalation"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    # MITRE ATLAS (AI systems)
    "AML.T0051": ("LLM Prompt Injection", "ATLAS: Execution"),
    "AML.T0051.000": ("LLM Prompt Injection: Direct", "ATLAS: Execution"),
    "AML.T0051.001": ("LLM Prompt Injection: Indirect", "ATLAS: Execution"),
    "AML.T0053": ("AI Agent Tool Invocation", "ATLAS: Execution"),
    "AML.T0054": ("LLM Jailbreak", "ATLAS: Privilege Escalation"),
    "AML.T0057": ("LLM Data Leakage", "ATLAS: Exfiltration"),
}


def describe(tid: str) -> str:
    name, tactic = TECHNIQUES.get(tid, ("(unmapped)", ""))
    return f"{tid} {name}" + (f" [{tactic}]" if tactic else "")


def navigator_layer(alerts: list[Alert], out: str | Path) -> Path:
    """Export ATT&CK Navigator layer (open at https://mitre-attack.github.io/attack-navigator/)."""
    counts = Counter(t for a in alerts for t in a.techniques if not t.startswith("AML"))
    layer = {
        "name": "AegisSOC - detections fired", "versions": {"layer": "4.5", "navigator": "4.9.5"},
        "domain": "enterprise-attack", "description": "Techniques observed by AegisSOC in this run",
        "gradient": {"colors": ["#ffe766", "#ff6666"], "minValue": 0, "maxValue": max(counts.values(), default=1)},
        "techniques": [{"techniqueID": t, "score": c, "comment": TECHNIQUES.get(t, ("",))[0]} for t, c in counts.items()],
    }
    p = Path(out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(layer, indent=2))
    return p


def coverage_matrix(rule_techniques: list[str]) -> dict[str, list[str]]:
    by_tactic: dict[str, list[str]] = {}
    for t in sorted(set(rule_techniques)):
        tactic = TECHNIQUES.get(t, ("", "Other"))[1]
        by_tactic.setdefault(tactic, []).append(t)
    return by_tactic
