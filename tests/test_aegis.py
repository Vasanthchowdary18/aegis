"""Run:  pytest -q"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegis import pipeline  # noqa: E402
from aegis.parsers import parse_auth_line, parse_web_line  # noqa: E402
from aegis.sigma import evaluate_condition  # noqa: E402
from simulator.generate_logs import main as simulate  # noqa: E402


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    d = tmp_path_factory.mktemp("run")
    simulate(str(d / "logs"))
    return pipeline.run(log_dir=d / "logs", db=d / "t.db", out=d / "out", verbose=False)


def rules_fired(result):
    return {a.rule_id for a in result["alerts"]} | {a.title.split(" (x")[0] for a in result["alerts"]}


# ---------------------------------------------------------------- unit
def test_condition_parser():
    r = {"sel_a": True, "sel_b": False, "filter": True}
    assert evaluate_condition("sel_a and not sel_b", r)
    assert not evaluate_condition("sel_a and not filter", r)
    assert evaluate_condition("1 of sel_*", r)
    assert not evaluate_condition("all of sel_*", r)
    assert evaluate_condition("(sel_b or sel_a) and filter", r)


def test_auth_parser():
    e = parse_auth_line("Dec  4 02:10:00 bastion01 sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 1 ssh2")
    assert (e.action, e.user, e.src_ip) == ("login_failed", "admin", "203.0.113.9")


def test_web_parser_decodes_payload():
    e = parse_web_line('1.2.3.4 - - [04/Dec/2026:01:40:00 +0530] "GET /p?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1" 500 10 "-" "sqlmap"')
    assert "' or '1'='1" in e.url.lower()


# ---------------------------------------------------------------- detections
@pytest.mark.parametrize("expected", [
    "C-001", "C-002", "C-003", "C-004", "C-005", "U-001", "U-003", "U-004",
    "SQL Injection Attempt in URL", "Suspicious Process Accessing LSASS Memory",
    "Hidden Encoded PowerShell Command", "Indirect Prompt Injection in Content Ingested by AI Agent",
    "AI Agent Sent Data to Non-Approved Domain", "Direct Jailbreak Attempt Against AI Assistant",
])
def test_attack_chain_detected(result, expected):
    assert expected in rules_fired(result)


def test_benign_defender_lsass_access_not_flagged(result):
    assert not any("MsMpEng" in r for a in result["alerts"] for r in a.evidence_raw)


def test_benign_copilot_egress_not_flagged(result):
    assert not any("ci.corp.internal" in r for a in result["alerts"] for r in a.evidence_raw if a.layer == "sigma")


def test_main_incident_is_single_p1_case(result):
    top = result["store"].case(result["cases"][0])
    assert top["priority"] == "P1" and top["alert_count"] >= 20
    assert "203.0.113.66" in top["entities"]["src_ip"] and "s-9f3a1c" in top["entities"]["session_id"]


def test_jailbreak_is_separate_case(result):
    titles = [c["title"] for c in result["store"].q("SELECT title FROM cases")]
    assert any(t.startswith("Direct Jailbreak") for t in titles)


def test_soar_contains_attacker_and_agent(result):
    acts = {(a["action"], a["target"]) for a in result["actions"]}
    assert ("block_ip", "203.0.113.66") in acts
    assert ("quarantine_agent", "helpdesk-bot") in acts
    assert ("disable_user", "devops") in acts
    assert not any(t == "10.0.5.50" for _, t in acts), "internal scanner must not be auto-blocked"


# ---------------------------------------------------------------- reports + API
def _ueba_only_case(result):
    s = result["store"]
    for row in s.q("SELECT id FROM cases"):
        c = s.case(row["id"])
        if all(a["layer"] == "ueba" for a in c["alerts"]):
            return s, c
    pytest.fail("simulation should produce a UEBA-only case (alice working late)")


def test_ueba_only_report_has_evidence(result):
    from aegis.report import case_report
    _, c = _ueba_only_case(result)
    section = case_report(c).split("## 5. Key evidence (raw logs)")[1].split("## 6.")[0]
    assert "alice" in section and "No raw log evidence" not in section


def test_benign_verdict_replaces_remediation_advice(result):
    from aegis.report import case_report
    s, c = _ueba_only_case(result)
    assert "Reset the compromised credentials" in case_report(c)
    c["status"] = "Closed - Benign"
    recs = case_report(c).split("## 7. Recommendations")[1]
    assert "Reset the compromised credentials" not in recs and "allow-list" in recs
    assert "1 alert into" in case_report(c)


@pytest.fixture
def dash(result, monkeypatch, tmp_path):
    sys.path.insert(0, str(ROOT / "dashboard"))
    import app as dash
    monkeypatch.setattr(dash, "store", lambda: result["store"])
    monkeypatch.setattr(dash, "OUT", tmp_path / "out")
    monkeypatch.setattr(dash, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(dash.pipeline, "run", lambda **k: {"events": [], "alerts": [], "cases": [], "actions": []})
    dash.app.config["TESTING"] = True
    yield dash
    dash.app.config["TESTING"] = False


def test_api_returns_decoded_json(dash):
    client = dash.app.test_client()
    alert = client.get("/api/alerts").get_json()[0]
    case = client.get("/api/cases").get_json()[0]
    assert isinstance(alert["entities"], dict) and isinstance(alert["techniques"], list)
    assert isinstance(case["entities"], dict) and isinstance(case["actions"], list)


def test_every_console_page_renders(dash, result):
    client = dash.app.test_client()
    rule_id = dash.SigmaEngine(ROOT / "rules/sigma").rules[0].id
    for url in ["/", "/cases", "/cases?view=all&priority=P1", "/case/1", "/alerts?layer=ueba", "/hunt",
                "/hunt?q=203.0.113.66&source=web", "/hunt.csv?q=lsass", "/assets", "/detections",
                f"/detections/{rule_id}", "/coverage", "/response", "/sources", "/case/1/report.md"]:
        assert client.get(url).status_code == 200, url
    assert client.get("/case/9999").status_code == 404
    r = client.get("/")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"] and r.headers["X-Frame-Options"] == "DENY"


def test_post_without_csrf_token_is_rejected(dash):
    dash.app.config["TESTING"] = False
    assert dash.app.test_client().post("/case/1/update", data={"status": "Investigating"}).status_code == 400


def test_triage_update_writes_audit_trail(dash, result):
    s = result["store"]
    cid = s.q("SELECT id FROM cases ORDER BY id DESC LIMIT 1")[0]["id"]
    r = dash.app.test_client().post(f"/case/{cid}/update",
                                    data={"status": "Investigating", "assignee": "analyst", "note": "checked VPN logs"})
    assert r.status_code == 302
    c, log = s.case(cid), s.activity(cid)
    assert (c["status"], c["assignee"]) == ("Investigating", "analyst")
    assert {x["kind"] for x in log} >= {"status", "assign", "note"}
    assert dash.app.test_client().post(f"/case/{cid}/update", data={"status": "Hacked"}).status_code == 400


def test_upload_validates_lines_before_import(dash):
    import io
    client = dash.app.test_client()
    bad = client.post("/sources/upload", data={"source": "auth", "file": (io.BytesIO(b"not a log line\n"), "x.log")},
                      content_type="multipart/form-data", follow_redirects=True)
    assert b"nothing was imported" in bad.data and not (dash.LOG_DIR / "auth.log").exists()
    line = b"Dec  4 10:00:00 bastion01 sshd[1]: Failed password for bob from 198.51.100.7 port 1 ssh2\n"
    ok = client.post("/sources/upload", data={"source": "auth", "file": (io.BytesIO(line + b"junk\n"), "y.log")},
                     content_type="multipart/form-data", follow_redirects=True)
    assert b"Imported 1 of 2 lines" in ok.data
    assert (dash.LOG_DIR / "auth.log").read_text().count("Failed password") == 1
