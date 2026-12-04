"""Incident report generator (Markdown), structured like a real SOC L1/L2 handover."""
from __future__ import annotations

from pathlib import Path

from .attack_map import describe

RECOMMENDATIONS = {
    "T1110": "Enforce MFA on SSH/VPN, key-only SSH auth, fail2ban / account lockout after 5 failures.",
    "T1078": "Reset the compromised credentials, review all sessions for this account, enable MFA.",
    "T1059.001": "Enable PowerShell Script Block Logging (4104) and Constrained Language Mode; restrict via AppLocker/WDAC.",
    "T1003.001": "Enable LSA Protection (RunAsPPL) and Credential Guard; rotate all credentials used on the host.",
    "T1136.001": "Remove the rogue account; alert on 4720/4732 outside change windows.",
    "T1053.005": "Delete the malicious scheduled task; baseline tasks with Autoruns.",
    "T1070.001": "Forward logs off-host in real time so clearing local logs does not destroy evidence.",
    "T1190": "Patch / WAF-protect the vulnerable endpoint; use parameterized queries.",
    "AML.T0051": "Treat all retrieved content (tickets, docs, web) as untrusted; strip/flag instructions; add an LLM firewall.",
    "AML.T0053": "Least-privilege tool scopes per agent; human approval for sensitive + egress tools; allow-list egress domains.",
    "T1567": "Egress filtering / proxy allow-list for agent runtimes; DLP on outbound payloads.",
    "T1552.001": "Move secrets to a vault; agents must never have filesystem read on credential paths.",
}


def _recs(techniques: list[str]) -> list[str]:
    out = []
    for t in techniques:
        for k, v in RECOMMENDATIONS.items():
            if t.startswith(k) and v not in out:
                out.append(v)
    return out


# Verdicts that mean "no real attack": remediation advice would be wrong, tuning advice is right.
NON_MALICIOUS = {
    "Closed - Benign": "Activity was authorized. Document the business reason and add a scoped allow-list / "
                       "baseline exception so this pattern does not re-alert.",
    "Closed - False Positive": "Detection logic fired on non-malicious activity. Tune the rule (tighter selection "
                               "or a filter) and add this event as a regression test.",
}


def recommendations(case: dict) -> list[str]:
    if case.get("status") in NON_MALICIOUS:
        return [NON_MALICIOUS[case["status"]]]
    return _recs(case["techniques"]) or ["Review the evidence and decide whether escalation to L2 is needed."]


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def case_report(case: dict) -> str:
    L = [f"# Incident Report - CASE-{case['id']:04d}", "",
         f"**Title:** {case['title']}  ",
         f"**Priority:** {case['priority']}  |  **Risk score:** {case['risk']}/100  |  **Status:** {case['status']}  ",
         f"**Window:** {case['first_seen']}  ->  {case['last_seen']}  ",
         f"**Alerts in case:** {case['alert_count']}", "",
         "## 1. Executive summary", ""]
    tactics = sorted({t for a in case["alerts"] for t in a["tactics"]})
    L.append(f"AegisSOC correlated {_plural(case['alert_count'], 'alert')} into a single incident spanning "
             f"{_plural(len(tactics), 'attack stage')} ({', '.join(tactics) or 'n/a'}). "
             f"Key entities: " + "; ".join(f"{k}: {', '.join(v[:4])}" for k, v in case["entities"].items()) + ".")
    L += ["", "## 2. Timeline", "", "| Time | Layer | Pri | Alert | ATT&CK / ATLAS |", "|---|---|---|---|---|"]
    for a in case["alerts"]:
        L.append(f"| {a['ts'][11:19]} | {a['layer']} | {a['priority']} | {a['title']} | {', '.join(a['techniques'])} |")
    L += ["", "## 3. Techniques observed", ""] + [f"- {describe(t)}" for t in case["techniques"]]
    iocs = sorted({f"{i['type']}: {i['indicator']} ({i['source']}, {i['category']})"
                   for a in case["alerts"] for i in a["intel"]})
    L += ["", "## 4. Indicators of compromise", ""] + ([f"- {i}" for i in iocs] or ["- No threat-intel matches"])
    # Prefer evidence from Sigma/correlation alerts; UEBA alerts often repeat the same log line.
    # A case made only of UEBA alerts still needs its evidence, so fall back to those.
    ev = [r for a in case["alerts"] if a["layer"] != "ueba" for r in a["evidence_raw"][:1]][:8] \
        or [r for a in case["alerts"] for r in a["evidence_raw"][:1]][:8]
    L += ["", "## 5. Key evidence (raw logs)", ""]
    L += (["```"] + ev + ["```"]) if ev else ["- No raw log evidence attached"]
    L += ["", "## 6. Response actions taken", ""]
    L += [f"- `{x['action']}` on **{x['target']}** ({x['mode']}) - playbook *{x.get('playbook', 'manual')}*"
          for x in case["actions"]] or ["- None yet"]
    L += ["", "## 7. Recommendations", ""] + [f"- {r}" for r in recommendations(case)]
    fps = sorted({fp for a in case["alerts"] for fp in a["false_positives"]})
    if fps:
        L += ["", "## 8. False-positive considerations", ""] + [f"- {f}" for f in fps]
    if case.get("notes"):
        L += ["", "## Analyst notes", "", "```", case["notes"].strip(), "```"]
    return "\n".join(L) + "\n"


def write_reports(store, out_dir: str | Path) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = []
    for row in store.q("SELECT id FROM cases ORDER BY id"):
        c = store.case(row["id"])
        p = out / f"CASE-{c['id']:04d}.md"
        p.write_text(case_report(c), encoding="utf-8")
        paths.append(p)
    return paths
