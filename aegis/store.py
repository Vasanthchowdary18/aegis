"""SQLite storage: events (for threat hunting), alerts, and cases (incidents).

Alerts that share an entity (attacker IP, compromised user, agent session)
are merged into one case with union-find - so the analyst sees ONE incident
with a full timeline instead of 40 disconnected alerts (alert fatigue fix).
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path

from .schema import Alert, Event

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(uid TEXT PRIMARY KEY, ts TEXT, source TEXT, host TEXT, user TEXT,
  src_ip TEXT, action TEXT, process TEXT, command_line TEXT, url TEXT, tool TEXT, raw TEXT);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT, title TEXT,
  severity TEXT, layer TEXT, ts TEXT, risk INTEGER, priority TEXT, techniques TEXT, tactics TEXT,
  entities TEXT, intel TEXT, evidence_raw TEXT, description TEXT, false_positives TEXT, case_id INTEGER);
CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, status TEXT,
  priority TEXT, risk INTEGER, first_seen TEXT, last_seen TEXT, entities TEXT, techniques TEXT,
  alert_count INTEGER, notes TEXT DEFAULT '', actions TEXT DEFAULT '[]', updated TEXT,
  assignee TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS case_activity(id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER, ts TEXT,
  actor TEXT, kind TEXT, text TEXT);
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, events INTEGER, alerts INTEGER,
  cases INTEGER, actions INTEGER, seconds REAL);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_alerts_case ON alerts(case_id);
CREATE INDEX IF NOT EXISTS ix_activity_case ON case_activity(case_id);
"""

IGNORE_ENTITY_VALUES = {"", "-", "system", "local service", "network service", "anonymous logon"}
# agent_id is deliberately NOT a link key: one agent serves many users, so linking on it
# would merge unrelated sessions. session_id is the agent-world equivalent of a logon session.
LINK_KEYS = ("src_ip", "user", "session_id")


class Store:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        # Migrate databases created before the assignee column existed.
        cols = {r["name"] for r in self.db.execute("PRAGMA table_info(cases)")}
        if "assignee" not in cols:
            self.db.execute("ALTER TABLE cases ADD COLUMN assignee TEXT DEFAULT ''")
            self.db.commit()

    def reset(self):
        # Run history is kept across resets; everything derived from the logs is rebuilt.
        self.db.executescript("DELETE FROM events; DELETE FROM alerts; DELETE FROM cases; "
                              "DELETE FROM case_activity; "
                              "DELETE FROM sqlite_sequence WHERE name IN ('alerts','cases','case_activity');")

    def record_run(self, events: int, alerts: int, cases: int, actions: int, seconds: float):
        self.db.execute("INSERT INTO runs(ts,events,alerts,cases,actions,seconds) VALUES(?,?,?,?,?,?)",
                        (datetime.now().isoformat(timespec="seconds"), events, alerts, cases, actions,
                         round(seconds, 2)))
        self.db.commit()

    def log_activity(self, cid: int, actor: str, kind: str, text: str):
        self.db.execute("INSERT INTO case_activity(case_id,ts,actor,kind,text) VALUES(?,?,?,?,?)",
                        (cid, datetime.now().isoformat(timespec="seconds"), actor, kind, text))

    def save_events(self, events: list[Event]):
        self.db.executemany(
            "INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            [(e.uid, e.timestamp.isoformat(), e.source, e.host, e.user, e.src_ip, e.action,
              e.process, e.command_line, e.url, e.tool, e.raw) for e in events])
        self.db.commit()

    # ---------------------------------------------------------- case building
    @staticmethod
    def group(alerts: list[Alert]) -> list[list[Alert]]:
        parent = list(range(len(alerts)))

        def find(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        owner: dict[str, int] = {}
        for i, a in enumerate(alerts):
            for k in LINK_KEYS:
                v = a.entities.get(k, "")
                if v.lower() in IGNORE_ENTITY_VALUES:
                    continue
                key = f"{k}={v}"
                if key in owner:
                    parent[find(i)] = find(owner[key])
                else:
                    owner[key] = i
        groups: dict[int, list[Alert]] = {}
        for i, a in enumerate(alerts):
            groups.setdefault(find(i), []).append(a)
        return list(groups.values())

    def save_alerts_and_cases(self, alerts: list[Alert]) -> list[int]:
        case_ids = []
        for grp in sorted(self.group(alerts), key=lambda g: -max(a.risk_score for a in g)):
            grp.sort(key=lambda a: a.timestamp)
            top = max(grp, key=lambda a: (a.risk_score, a.layer == "correlation", len(set(a.tactics))))
            ents: dict[str, set] = {}
            for a in grp:
                for k, v in a.entities.items():
                    ents.setdefault(k, set()).add(v)
            techniques = sorted({t for a in grp for t in a.techniques})
            title = top.title if len(grp) == 1 else f"{top.title} (+{len(grp) - 1} related alerts)"
            cur = self.db.execute(
                "INSERT INTO cases(title,status,priority,risk,first_seen,last_seen,entities,techniques,alert_count,updated)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)",
                (title, "New", top.priority, top.risk_score, grp[0].timestamp.isoformat(),
                 grp[-1].timestamp.isoformat(), json.dumps({k: sorted(v) for k, v in ents.items()}),
                 json.dumps(techniques), len(grp), datetime.now().isoformat(timespec="seconds")))
            cid = cur.lastrowid
            case_ids.append(cid)
            for a in grp:
                c = self.db.execute(
                    "INSERT INTO alerts(rule_id,title,severity,layer,ts,risk,priority,techniques,tactics,entities,"
                    "intel,evidence_raw,description,false_positives,case_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (a.rule_id, a.title, a.severity, a.layer, a.timestamp.isoformat(), a.risk_score, a.priority,
                     json.dumps(a.techniques), json.dumps(a.tactics), json.dumps(a.entities), json.dumps(a.intel),
                     json.dumps(a.evidence_raw[:5]), a.description, json.dumps(a.false_positives), cid))
                a.alert_id = c.lastrowid
        self.db.commit()
        return case_ids

    # ---------------------------------------------------------- queries
    def q(self, sql: str, args=()):
        return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def case(self, cid: int) -> dict | None:
        rows = self.q("SELECT * FROM cases WHERE id=?", (cid,))
        if not rows:
            return None
        c = rows[0]
        c["entities"] = json.loads(c["entities"])
        c["techniques"] = json.loads(c["techniques"])
        c["actions"] = json.loads(c["actions"] or "[]")
        c["alerts"] = self.q("SELECT * FROM alerts WHERE case_id=? ORDER BY ts", (cid,))
        for a in c["alerts"]:
            for k in ("techniques", "tactics", "entities", "intel", "evidence_raw", "false_positives"):
                a[k] = json.loads(a[k] or "[]")
        return c

    def update_case(self, cid: int, status: str | None = None, note: str | None = None,
                    action: dict | None = None, assignee: str | None = None, actor: str = "analyst"):
        """Change a case and write every change to its activity log (who, what, when)."""
        c = self.case(cid)
        if not c:
            return
        stamp = f"{datetime.now():%Y-%m-%d %H:%M}"
        notes = c["notes"] + (f"[{stamp}] {actor}: {note}\n" if note else "")
        actions = c["actions"] + ([action] if action else [])
        new_status = status or c["status"]
        new_assignee = c["assignee"] if assignee is None else assignee
        if new_status != c["status"]:
            self.log_activity(cid, actor, "status", f"Status {c['status']} -> {new_status}")
        if new_assignee != c["assignee"]:
            self.log_activity(cid, actor, "assign", f"Assigned to {new_assignee or 'nobody'}")
        if note:
            self.log_activity(cid, actor, "note", note)
        if action:
            self.log_activity(cid, actor, "response",
                              f"{action['action']} on {action['target']} ({action['mode']})")
        self.db.execute("UPDATE cases SET status=?, notes=?, actions=?, assignee=?, updated=? WHERE id=?",
                        (new_status, notes, json.dumps(actions), new_assignee,
                         datetime.now().isoformat(timespec="seconds"), cid))
        self.db.commit()

    def activity(self, cid: int) -> list[dict]:
        return self.q("SELECT * FROM case_activity WHERE case_id=? ORDER BY id DESC", (cid,))
