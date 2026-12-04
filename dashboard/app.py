"""AegisSOC analyst console (Flask).

Run:  python dashboard/app.py   ->  http://127.0.0.1:5000

Pages: Overview, Cases, Case investigation, Alerts, Threat hunt, Assets, Detections,
ATT&CK coverage, Response & SOAR, Data sources (log upload + pipeline runs), REST API.

Optional environment variables (none are required):
  AEGIS_ANALYST     name shown as the signed-in analyst and written to the case audit trail
  AEGIS_SECRET_KEY  session key for CSRF tokens; a random one is generated if unset
"""
import csv
import html
import io
import json
import os
import re
import secrets
import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml
from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template, request, session,
                   url_for)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from charts import donut, gauge, stacked_bars  # noqa: E402

from aegis import pipeline  # noqa: E402
from aegis.attack_map import TECHNIQUES  # noqa: E402
from aegis.intel import is_internal  # noqa: E402
from aegis.parsers import PARSERS  # noqa: E402
from aegis.report import case_report  # noqa: E402
from aegis.sigma import SigmaEngine  # noqa: E402
from aegis.store import Store  # noqa: E402

DB = ROOT / "data/aegis.db"
LOG_DIR = ROOT / "data/logs"
OUT = ROOT / "data/out"
STATUSES = ["New", "Investigating", "Contained", "Closed - True Positive", "Closed - False Positive", "Closed - Benign"]
OPEN_STATUSES = ("New", "Investigating", "Contained")
TEAM = ["", "analyst", "l2-oncall", "ir-lead"]
SOURCES = {  # source id -> (label, log file, description)
    "auth": ("Linux SSH / auth", "auth.log", "sshd + sudo from /var/log/auth.log"),
    "windows": ("Windows Security + Sysmon", "windows_events.jsonl", "Event IDs 4624/4625/4688/4720/4732/4698/1102, Sysmon 1/3/10"),
    "web": ("Web server access", "web_access.log", "Apache/Nginx combined log format"),
    "agent": ("AI agent / MCP telemetry", "agent_telemetry.jsonl", "Prompts, retrieved content and tool calls"),
}
# Kill-chain order for ATT&CK tactics, then MITRE ATLAS tactics for AI systems.
TACTIC_ORDER = ["Reconnaissance", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
                "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Command and Control",
                "Exfiltration", "Impact", "ATLAS: Execution", "ATLAS: Privilege Escalation", "ATLAS: Exfiltration"]
PRIO_COLOR = {"P1": "--critical", "P2": "--serious", "P3": "--warning", "P4": "--neutral"}
LAYERS = [("sigma", "Sigma rules", "--sigma"), ("correlation", "Correlation", "--correlation"),
          ("ueba", "UEBA", "--ueba")]
BEHAVIOUR_RULES = [  # stateful detections that live in code, not YAML
    ("C-001", "correlation", "Brute force", "10+ failed logins from one IP inside a 5-minute sliding window", ["T1110.001"]),
    ("C-002", "correlation", "Brute force then success", "A successful login from an IP that just brute-forced: account compromised", ["T1078", "T1110.001"]),
    ("C-003", "correlation", "AI agent hijack chain", "Injected content -> sensitive tool call -> egress, all in one agent session", ["AML.T0051.001", "AML.T0053", "T1567"]),
    ("C-004", "correlation", "Multi-stage campaign", "One source IP seen across 3 or more ATT&CK tactics", ["T1078"]),
    ("C-005", "correlation", "Password spray", "One IP failing against 5+ distinct usernames within 10 minutes", ["T1110.003"]),
    ("U-001", "ueba", "Unusual login hour", "Login hour z-score > 3 against the user's circular-time baseline", ["T1078"]),
    ("U-002", "ueba", "First-seen source IP", "User logs in from an IP never seen in the 7-day baseline", ["T1078"]),
    ("U-003", "ueba", "AI tool-call divergence", "An AI agent invokes a tool it never used during the baseline", ["AML.T0053"]),
    ("U-004", "ueba", "Rare process lineage", "Parent -> child process pair never seen on this host", ["T1059"]),
]

app = Flask(__name__)
app.secret_key = os.getenv("AEGIS_SECRET_KEY") or secrets.token_hex(32)
app.config.update(MAX_CONTENT_LENGTH=20 * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
app.jinja_env.globals["TECH"] = TECHNIQUES
app.jinja_env.globals["PRIO_COLOR"] = PRIO_COLOR
ANALYST = os.getenv("AEGIS_ANALYST", "analyst")


def store() -> Store:
    if not DB.exists():
        from simulator.generate_logs import main as simulate
        simulate(str(LOG_DIR))
        pipeline.run(verbose=False)
    return Store(DB)


def _j(rows: list[dict], *fields: str) -> list[dict]:
    """SQLite stores lists/dicts as JSON text; decode the named columns in place."""
    for r in rows:
        for f in fields:
            if isinstance(r.get(f), str):
                r[f] = json.loads(r[f] or "null")
    return rows


def _tactic(t: str) -> str:
    """'credential_access' -> 'Credential Access' (matches the ATT&CK names in TECHNIQUES)."""
    return " ".join(w.capitalize() if w not in ("and", "of") else w for w in t.split("_"))


def _raw_hits(title: str) -> int:
    m = re.search(r"\(x(\d+)\)$", title)
    return int(m.group(1)) if m else 1


def _md(text: str) -> str:
    """Tiny, safe Markdown renderer for incident reports (escape first, then add tags)."""
    out, in_code, in_list, table = [], False, False, []

    def inline(s):
        s = html.escape(s)
        s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        return re.sub(r"\*(.+?)\*", r"<i>\1</i>", s)

    def flush():
        nonlocal in_list, table
        if in_list:
            out.append("</ul>")
            in_list = False
        if table:
            rows = [r for r in table if not re.match(r"^\|[-| ]+\|$", r)]
            cells = [[c.strip() for c in r.strip("|").split("|")] for r in rows]
            out.append("<table><thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in cells[0]) + "</tr></thead><tbody>"
                       + "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>" for r in cells[1:])
                       + "</tbody></table>")
            table = []

    for line in text.splitlines():
        if line.startswith("```"):
            flush()
            out.append("</pre>" if in_code else '<pre class="raw">')
            in_code = not in_code
        elif in_code:
            out.append(html.escape(line) + "\n")
        elif line.startswith("|"):
            table.append(line)
        elif line.startswith("- "):
            if table:
                flush()
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{inline(line[2:])}</li>")
        else:
            flush()
            if line.startswith("# "):
                out.append(f"<h1>{inline(line[2:])}</h1>")
            elif line.startswith("## "):
                out.append(f"<h2>{inline(line[3:])}</h2>")
            elif line.strip():
                out.append(f"<p>{inline(line)}</p>")
    flush()
    return "".join(out)


# ------------------------------------------------------------------ security
def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    # Every state-changing request must carry the per-session token (blocks cross-site form posts).
    if request.method == "POST" and not app.config.get("TESTING"):
        sent = request.form.get("csrf_token", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Missing or invalid CSRF token - reload the page and try again.")


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                            "script-src 'self'; frame-ancestors 'none'; form-action 'self'")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    return resp


@app.context_processor
def nav_counts():
    if request.endpoint in (None, "static", "favicon") or request.path.startswith("/api/"):
        return {}
    s = store()
    cases = s.q("SELECT priority, status FROM cases")
    open_ = [c for c in cases if c["status"] in OPEN_STATUSES]
    last = s.q("SELECT * FROM runs ORDER BY id DESC LIMIT 1")
    return {"nav": {
        "open_cases": len(open_), "p1_open": sum(c["priority"] == "P1" for c in open_),
        "alerts": s.q("SELECT COUNT(*) n FROM alerts")[0]["n"], "last_run": last[0] if last else None,
        "analyst": ANALYST, "soar_live": os.getenv("AEGIS_SOAR_LIVE") == "1"}}


# ------------------------------------------------------------------ pages
@app.route("/")
def index():
    s = store()
    cases = s.q("SELECT * FROM cases ORDER BY CASE priority WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 "
                "WHEN 'P3' THEN 3 ELSE 4 END, risk DESC")
    alerts = _j(s.q("SELECT * FROM alerts"), "techniques", "tactics", "entities", "intel")
    day = max((a["ts"][:10] for a in alerts), default="")
    hours = [f"{day}T{h:02d}" for h in range(24)]
    by_layer = {lid: Counter(a["ts"][:13] for a in alerts if a["layer"] == lid) for lid, _, _ in LAYERS}
    alert_chart = stacked_bars([h[-2:] for h in hours],
                               [(name, color, [by_layer[lid].get(h, 0) for h in hours]) for lid, name, color in LAYERS],
                               tip_labels=[f"{day} {h[-2:]}:00" for h in hours])
    ev_hourly = Counter(r["h"] for r in s.q("SELECT substr(ts,1,13) h FROM events WHERE ts >= ?", (day,)))
    event_chart = stacked_bars([h[-2:] for h in hours], [("Events", "--accent", [ev_hourly.get(h, 0) for h in hours])],
                               height=120, tip_labels=[f"{day} {h[-2:]}:00" for h in hours])
    sev = Counter(a["severity"] for a in alerts)
    sev_items = [(k.capitalize(), c, sev.get(k, 0)) for k, c in
                 (("critical", "--critical"), ("high", "--serious"), ("medium", "--warning"), ("low", "--neutral"))]
    tactics = Counter(_tactic(t) for a in alerts for t in a["tactics"])
    chain = [(t, tactics.get(t, 0)) for t in TACTIC_ORDER[:11]]
    attackers = defaultdict(lambda: {"alerts": 0, "intel": "", "cases": set(), "risk": 0})
    for a in alerts:
        ip = a["entities"].get("src_ip")
        if ip:
            d = attackers[ip]
            d["alerts"] += 1
            d["cases"].add(a["case_id"])
            d["risk"] = max(d["risk"], a["risk"])
            d["intel"] = d["intel"] or next((i["category"] for i in a["intel"] if i["type"] == "ip"), "")
    top_ips = sorted(attackers.items(), key=lambda kv: (-kv[1]["risk"], -kv[1]["alerts"]))[:6]
    sources = {r["source"]: r["n"] for r in s.q("SELECT source, COUNT(*) n FROM events GROUP BY source")}
    open_cases = [c for c in cases if c["status"] in OPEN_STATUSES]
    actions = sum(len(json.loads(c["actions"] or "[]")) for c in cases)
    kpi = {
        "open": len(open_cases), "p1": sum(c["priority"] == "P1" for c in open_cases),
        "alerts": len(alerts), "cases": len(cases),
        "noise": round(100 - len(cases) * 100 / max(len(alerts), 1)),
        "events": sum(sources.values()), "sources": len(sources),
        "rules": len(SigmaEngine(ROOT / "rules/sigma").rules) + len(BEHAVIOUR_RULES),
        "actions": actions, "contained": sum(c["status"] == "Contained" for c in cases),
    }
    techs = Counter(t for a in alerts for t in a["techniques"]).most_common(8)
    return render_template("overview.html", kpi=kpi, day=day, alert_chart=alert_chart, event_chart=event_chart,
                           sev_donut=donut(sev_items, center=str(len(alerts))), sev_items=sev_items,
                           layers=LAYERS, chain=chain, top_ips=top_ips, is_internal=is_internal,
                           queue=open_cases[:6], techs=techs, sources=sources, SOURCES=SOURCES)


@app.route("/cases")
def cases():
    view = request.args.get("view", "open")
    prio = request.args.get("priority", "")
    sql, args = "SELECT * FROM cases WHERE 1=1", []
    if view == "open":
        sql += f" AND status IN ({','.join('?' * len(OPEN_STATUSES))})"
        args += list(OPEN_STATUSES)
    elif view == "closed":
        sql += " AND status LIKE 'Closed%'"
    elif view == "mine":
        sql += " AND assignee = ?"
        args.append(ANALYST)
    if prio:
        sql += " AND priority = ?"
        args.append(prio)
    rows = _j(store().q(sql + " ORDER BY CASE priority WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 "
                              "ELSE 4 END, risk DESC", args), "entities", "techniques")
    counts = Counter(r["priority"] for r in store().q("SELECT priority FROM cases"))
    return render_template("cases.html", rows=rows, view=view, prio=prio, counts=counts)


@app.route("/case/<int:cid>")
def case(cid):
    s = store()
    c = s.case(cid)
    if not c:
        abort(404)
    report = case_report(c)
    tactics = Counter(_tactic(t) for a in c["alerts"] for t in a["tactics"])
    chain = [(t, tactics.get(t, 0)) for t in TACTIC_ORDER if tactics.get(t) or t in TACTIC_ORDER[:11]]
    layer_counts = Counter(a["layer"] for a in c["alerts"])
    iocs = sorted({(i["type"], i["indicator"], i["category"], i["source"]) for a in c["alerts"] for i in a["intel"]})
    return render_template("case.html", c=c, report_html=_md(report), chain=chain, iocs=iocs,
                           gauge=gauge(c["risk"], PRIO_COLOR.get(c["priority"], "--neutral")),
                           layer_counts=layer_counts, activity=s.activity(cid), statuses=STATUSES, team=TEAM,
                           analyst=ANALYST)


@app.post("/case/<int:cid>/update")
def case_update(cid):
    s = store()
    if not s.case(cid):
        abort(404)
    status = request.form.get("status") or None
    if status and status not in STATUSES:
        abort(400, "Unknown status")
    assignee = request.form.get("assignee")
    if assignee is not None and assignee not in TEAM:
        abort(400, "Unknown assignee")
    note = (request.form.get("note") or "").strip()[:4000] or None
    s.update_case(cid, status=status, note=note, assignee=assignee, actor=ANALYST)
    # Keep the Markdown file in data/out/reports in step with the new status and notes.
    if c := s.case(cid):
        (OUT / "reports").mkdir(parents=True, exist_ok=True)
        (OUT / "reports" / f"CASE-{cid:04d}.md").write_text(case_report(c), encoding="utf-8")
    flash(f"CASE-{cid:04d} updated", "ok")
    return redirect(url_for("case", cid=cid, _anchor=request.form.get("tab", "overview")))


@app.route("/case/<int:cid>/report.md")
def case_report_md(cid):
    c = store().case(cid)
    if not c:
        abort(404)
    return Response(case_report(c), mimetype="text/markdown",
                    headers={"Content-Disposition": f"attachment; filename=CASE-{cid:04d}.md"})


@app.route("/alerts")
def alerts():
    f = {k: request.args.get(k, "") for k in ("layer", "severity", "priority")}
    sql, args = "SELECT a.*, c.status case_status FROM alerts a LEFT JOIN cases c ON c.id = a.case_id WHERE 1=1", []
    for k, v in f.items():
        if v:
            sql += f" AND a.{k} = ?"
            args.append(v)
    rows = _j(store().q(sql + " ORDER BY a.ts DESC", args), "techniques", "entities", "intel", "evidence_raw")
    return render_template("alerts.html", rows=rows, f=f, layers=LAYERS)


def _hunt_query():
    p = {k: request.args.get(k, "").strip() for k in ("q", "source", "host", "user", "start", "end")}
    sql, args = "SELECT * FROM events WHERE 1=1", []
    if p["q"]:
        sql += " AND (raw LIKE ? OR src_ip = ? OR user = ? OR host = ? OR process LIKE ? OR url LIKE ?)"
        args += [f"%{p['q']}%", p["q"], p["q"], p["q"], f"%{p['q']}%", f"%{p['q']}%"]
    for col in ("source", "host", "user"):
        if p[col]:
            sql += f" AND {col} = ?"
            args.append(p[col])
    if p["start"]:
        sql += " AND ts >= ?"
        args.append(p["start"])
    if p["end"]:
        sql += " AND ts <= ?"
        args.append(p["end"] + ":59" if len(p["end"]) == 16 else p["end"])
    return p, sql, args


@app.route("/hunt")
def hunt():
    p, sql, args = _hunt_query()
    s = store()
    searched = any(p.values())
    rows, chart, total = [], None, 0
    if searched:
        total = s.q(sql.replace("SELECT *", "SELECT COUNT(*) n", 1), args)[0]["n"]
        rows = s.q(sql + " ORDER BY ts LIMIT 500", args)
        per_day = Counter(r["d"] for r in s.q(sql.replace("SELECT *", "SELECT substr(ts,1,10) d", 1), args))
        days = sorted({r["d"] for r in s.q("SELECT DISTINCT substr(ts,1,10) d FROM events")})
        chart = stacked_bars([d[5:] for d in days], [("Matching events", "--accent", [per_day.get(d, 0) for d in days])],
                             height=120, width=1140, label_every=1)
    hosts = [r["host"] for r in s.q("SELECT DISTINCT host FROM events WHERE host != '' ORDER BY host")]
    users = [r["user"] for r in s.q("SELECT DISTINCT user FROM events WHERE user != '' ORDER BY user")]
    span = s.q("SELECT min(ts) a, max(ts) b FROM events")[0]
    examples = [("Attacker IP", "203.0.113.66"), ("Encoded PowerShell", "-enc"), ("LSASS access", "lsass"),
                ("Prompt injection", "ignore previous"), ("AI egress", "http_post"), ("SSH failures", "Failed password")]
    return render_template("hunt.html", p=p, rows=rows, total=total, chart=chart, searched=searched, hosts=hosts,
                           users=users, span=span, examples=examples, sources=SOURCES)


@app.route("/hunt.csv")
def hunt_csv():
    _, sql, args = _hunt_query()
    rows = store().q(sql + " ORDER BY ts LIMIT 50000", args)
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["ts", "source", "host", "user", "src_ip", "action", "process", "command_line", "url", "tool", "raw"]
    w.writerow(cols)
    for r in rows:
        w.writerow([r[c] for c in cols])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=aegis_hunt.csv"})


@app.route("/assets")
def assets():
    s = store()
    inv = yaml.safe_load((ROOT / "config/assets.yml").read_text())["assets"]
    alerts = _j(s.q("SELECT entities, priority, ts, case_id FROM alerts"), "entities")
    events = {r["host"]: r for r in s.q("SELECT host, COUNT(*) n, max(ts) last FROM events GROUP BY host")}
    open_case_ids = {c["id"] for c in s.q("SELECT id, status FROM cases") if c["status"] in OPEN_STATUSES}
    rows = []
    for host in sorted(set(inv) | set(events)):
        hits = [a for a in alerts if a["entities"].get("host") == host]
        info = inv.get(host, {})
        rows.append({"host": host, "role": info.get("role", "Not in inventory"), "owner": info.get("owner", "-"),
                     "crit": info.get("criticality", 0), "events": events.get(host, {}).get("n", 0),
                     "last": events.get(host, {}).get("last", ""), "alerts": len(hits),
                     "top": min((a["priority"] for a in hits), default=""),
                     "open_cases": sorted({a["case_id"] for a in hits if a["case_id"] in open_case_ids})})
    rows.sort(key=lambda r: (r["top"] or "P9", -r["crit"], -r["alerts"]))
    return render_template("assets.html", rows=rows)


@app.route("/detections")
def detections():
    s = store()
    rules = SigmaEngine(ROOT / "rules/sigma").rules
    hits = Counter()
    for r in s.q("SELECT rule_id, title FROM alerts"):
        hits[r["rule_id"]] += _raw_hits(r["title"])
    return render_template("detections.html", rules=rules, hits=hits, behaviour=BEHAVIOUR_RULES,
                           sources=SOURCES)


@app.route("/detections/<rule_id>")
def rule(rule_id):
    r = next((x for x in SigmaEngine(ROOT / "rules/sigma").rules if x.id == rule_id), None)
    if not r:
        abort(404)
    rows = _j(store().q("SELECT * FROM alerts WHERE rule_id = ? ORDER BY ts", (rule_id,)), "entities", "evidence_raw")
    return render_template("rule.html", r=r, yaml_text=Path(r.path).read_text(encoding="utf-8"), rows=rows,
                           sources=SOURCES)


@app.route("/coverage")
def coverage():
    rules = SigmaEngine(ROOT / "rules/sigma").rules
    techs = {t for r in rules for t in r.techniques} | {t for b in BEHAVIOUR_RULES for t in b[4]}
    fired = Counter(t for a in store().q("SELECT techniques FROM alerts") for t in json.loads(a["techniques"]))
    matrix = {t: [] for t in TACTIC_ORDER}
    for t in sorted(techs):
        matrix.setdefault(TECHNIQUES.get(t, ("", "Other"))[1], []).append(t)
    matrix = {k: v for k, v in matrix.items() if v}
    covered = len(techs)
    return render_template("coverage.html", matrix=matrix, fired=fired, covered=covered,
                           fired_n=sum(1 for t in techs if fired[t]))


@app.route("/response")
def response():
    audit = OUT / "soar_audit.log"
    log = [json.loads(line) for line in audit.read_text().splitlines() if line.strip()] if audit.exists() else []
    playbooks = yaml.safe_load((ROOT / "rules/playbooks.yml").read_text())["playbooks"]
    runs = Counter(x["playbook"] for x in log)
    blocklist = (OUT / "blocklist.txt").read_text().split() if (OUT / "blocklist.txt").exists() else []
    q = OUT / "agent_quarantine.json"
    quarantine = json.loads(q.read_text()) if q.exists() else {}
    by_action = Counter(x["action"] for x in log)
    return render_template("response.html", log=log, playbooks=playbooks, runs=runs, blocklist=sorted(set(blocklist)),
                           quarantine=quarantine, by_action=by_action,
                           live=os.getenv("AEGIS_SOAR_LIVE") == "1")


@app.route("/sources")
def sources():
    s = store()
    stats = {r["source"]: r for r in s.q("SELECT source, COUNT(*) n, min(ts) first, max(ts) last, "
                                         "COUNT(DISTINCT host) hosts FROM events GROUP BY source")}
    files = {sid: (LOG_DIR / f).stat().st_size if (LOG_DIR / f).exists() else 0 for sid, (_, f, _) in SOURCES.items()}
    runs = s.q("SELECT * FROM runs ORDER BY id DESC LIMIT 15")
    return render_template("sources.html", stats=stats, files=files, runs=runs, sources=SOURCES)


@app.post("/sources/upload")
def upload():
    sid = request.form.get("source", "")
    f = request.files.get("file")
    if sid not in SOURCES or not f or not f.filename:
        flash("Choose a log type and a file to upload.", "error")
        return redirect(url_for("sources"))
    target = LOG_DIR / SOURCES[sid][1]
    parser = PARSERS[SOURCES[sid][1]]
    text = f.read().decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    good = [ln for ln in lines if parser(ln) is not None]
    if not good:
        flash(f"No line in {f.filename} could be parsed as {SOURCES[sid][0]} - nothing was imported.", "error")
        return redirect(url_for("sources"))
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    mode = "w" if request.form.get("mode") == "replace" else "a"
    with target.open(mode, encoding="utf-8") as out:
        if mode == "a" and target.exists() and target.stat().st_size and not target.read_text(encoding="utf-8").endswith("\n"):
            out.write("\n")
        out.write("\n".join(good) + "\n")
    res = pipeline.run(verbose=False)
    flash(f"Imported {len(good):,} of {len(lines):,} lines into {SOURCES[sid][0]}"
          f"{f' ({len(lines) - len(good)} unparseable skipped)' if len(good) < len(lines) else ''}. "
          f"Detections rerun: {len(res['alerts'])} alerts in {len(res['cases'])} cases.", "ok")
    return redirect(url_for("sources"))


@app.post("/run")
def rerun():
    res = pipeline.run(verbose=False)
    flash(f"Detections rerun: {len(res['events']):,} events, {len(res['alerts'])} alerts, "
          f"{len(res['cases'])} cases, {len(res['actions'])} response actions.", "ok")
    nxt = request.form.get("next", "/")
    return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") and "/case/" not in nxt else "/")


@app.route("/favicon.ico")
def favicon():
    # HTML pages use an inline SVG icon; this stops 404 noise from pages without <head> (the JSON API).
    return "", 204


# ------------------------------------------------------------------ REST API
@app.route("/api/cases")
def api_cases():
    return jsonify(_j(store().q("SELECT * FROM cases ORDER BY risk DESC"), "entities", "techniques", "actions"))


@app.route("/api/cases/<int:cid>")
def api_case(cid):
    c = store().case(cid)
    if not c:
        abort(404)
    return jsonify(c)


@app.route("/api/alerts")
def api_alerts():
    rows = store().q("SELECT id, rule_id, title, severity, layer, priority, risk, ts, techniques, entities, case_id "
                     "FROM alerts ORDER BY ts")
    return jsonify(_j(rows, "techniques", "entities"))


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(413)
def error_page(e):
    if request.path.startswith("/api/"):
        return jsonify(error=e.name, detail=e.description), e.code
    return render_template("error.html", e=e), e.code


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
