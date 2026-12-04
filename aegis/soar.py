"""SOAR - automated response playbooks (Security Orchestration, Automation & Response).

Default mode is DRY-RUN: every action is written as the exact command an analyst
would run (iptables / PowerShell / EDR API) plus an audit log, and nothing on the
host is changed. Set AEGIS_SOAR_LIVE=1 to let `notify` really post to Slack/Teams.
"""
from __future__ import annotations

import ipaddress
import json
import os
import urllib.request
from datetime import datetime
from pathlib import Path

import yaml

from .intel import is_internal
from .schema import Alert
from .store import Store


def _external(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not is_internal(ip)


class SOAR:
    def __init__(self, playbook_file: str | Path, out_dir: str | Path, store: Store):
        self.playbooks = yaml.safe_load(Path(playbook_file).read_text())["playbooks"]
        self.out = Path(out_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.store = store
        self.live = os.getenv("AEGIS_SOAR_LIVE") == "1"
        self.audit = self.out / "soar_audit.log"
        self.done: set[tuple] = set()

    # ------------------------------------------------------------ matching
    @staticmethod
    def _matches(pb: dict, a: Alert) -> bool:
        w = pb.get("when", {})
        if a.risk_score < w.get("min_risk", 0):
            return False
        if "rule_ids" in w and a.rule_id not in w["rule_ids"]:
            return False
        if "techniques" in w and not set(w["techniques"]) & set(a.techniques):
            return False
        if "technique_prefix" in w and not any(t.startswith(w["technique_prefix"]) for t in a.techniques):
            return False
        if w.get("external_src_ip") and not _external(a.entities.get("src_ip", "")):
            return False
        return True

    # ------------------------------------------------------------ actions
    def _act(self, action: str, a: Alert, playbook: str = "manual") -> dict | None:
        e = a.entities
        cmd = None
        target = ""
        if action == "block_ip" and (ip := e.get("src_ip")):
            target = ip
            cmd = (f"iptables -I INPUT -s {ip} -j DROP && "
                   f"New-NetFirewallRule -DisplayName 'AEGIS-block-{ip}' -Direction Inbound -RemoteAddress {ip} -Action Block")
            with (self.out / "blocklist.txt").open("a") as f:
                f.write(ip + "\n")
        elif action == "disable_user" and (u := e.get("user")):
            target = u
            cmd = f"usermod -L {u} && pkill -KILL -u {u}   |   Disable-ADAccount -Identity {u}"
        elif action == "force_password_reset" and (u := e.get("user")):
            target = u
            cmd = f"Set-ADUser -Identity {u} -ChangePasswordAtLogon $true; chage -d 0 {u}"
        elif action == "isolate_host" and (h := e.get("host")):
            target = h
            cmd = f"POST /edr/api/v1/hosts/{h}/isolate   (network-contain host, keep EDR channel)"
        elif action in ("quarantine_agent", "revoke_agent_token") and (ag := e.get("agent_id")):
            target = ag
            cmd = (f"kill-switch: disable MCP tools for {ag}; revoke OAuth token; "
                   f"terminate session {e.get('session_id', '*')}")
            q = self.out / "agent_quarantine.json"
            data = json.loads(q.read_text()) if q.exists() else {}
            data[ag] = {"quarantined_at": datetime.now().isoformat(timespec="seconds"), "reason": a.title}
            q.write_text(json.dumps(data, indent=2))
        elif action == "block_domain" and (d := e.get("dest_domain")):
            target = d
            cmd = f"echo '0.0.0.0 {d}' >> /etc/hosts  |  add {d} to proxy/DNS sinkhole denylist"
        elif action == "notify":
            target = "soc-channel"
            msg = f"[{a.priority}] {a.title} | risk={a.risk_score} | {json.dumps(a.entities)}"
            cmd = f"slack: {msg}"
            if self.live and (hook := os.getenv("SLACK_WEBHOOK_URL")):  # pragma: no cover - network
                try:
                    urllib.request.urlopen(urllib.request.Request(
                        hook, data=json.dumps({"text": msg}).encode(),
                        headers={"Content-Type": "application/json"}), timeout=5)
                except Exception as ex:
                    cmd += f"  (send failed: {ex})"
        if not cmd:
            return None
        key = (action, target)
        if key in self.done:
            return None
        self.done.add(key)
        rec = {"time": datetime.now().isoformat(timespec="seconds"), "action": action, "target": target,
               "command": cmd, "mode": "live" if self.live and action == "notify" else "dry-run",
               "alert": a.title, "playbook": playbook}
        with self.audit.open("a") as f:
            f.write(json.dumps(rec) + "\n")
        return rec

    def run(self, alerts: list[Alert]) -> list[dict]:
        executed = []
        case_of = {r["id"]: r["case_id"] for r in self.store.q("SELECT id, case_id FROM alerts")}
        for a in sorted(alerts, key=lambda x: -x.risk_score):
            for pb in self.playbooks:
                if not self._matches(pb, a):
                    continue
                for action in pb["actions"]:
                    rec = self._act(action, a, pb["name"])
                    if rec:
                        executed.append(rec)
                        if a.alert_id and (cid := case_of.get(a.alert_id)):
                            self.store.update_case(cid, status="Contained" if action != "notify" else None,
                                                   action=rec, actor="SOAR")
        return executed
