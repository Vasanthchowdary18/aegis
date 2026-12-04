"""End-to-end pipeline: ingest -> normalize -> detect -> correlate -> UEBA -> enrich
-> score -> case -> SOAR -> report."""
from __future__ import annotations

import json
import time
from pathlib import Path

from . import correlate
from .attack_map import navigator_layer
from .intel import ThreatIntel
from .parsers import load_directory
from .report import write_reports
from .scoring import load_assets, score
from .sigma import SigmaEngine
from .soar import SOAR
from .store import Store
from .ueba import UEBA

ROOT = Path(__file__).resolve().parent.parent


def run(log_dir=ROOT / "data/logs", db=ROOT / "data/aegis.db", out=ROOT / "data/out", verbose=True) -> dict:
    t0 = time.time()
    out = Path(out)
    for f in ("soar_audit.log", "blocklist.txt", "agent_quarantine.json"):
        (out / f).unlink(missing_ok=True)

    say = print if verbose else (lambda *a, **k: None)
    events = load_directory(log_dir)
    say(f"[1/8] ingested {len(events):,} events "
        f"({', '.join(f'{s}={sum(e.source == s for e in events)}' for s in ('auth', 'windows', 'web', 'agent'))})")

    store = Store(db)
    store.reset()
    store.save_events(events)

    engine = SigmaEngine(ROOT / "rules/sigma")
    raw_hits = engine.run(events)
    sigma_alerts = correlate.throttle(raw_hits)
    say(f"[2/8] sigma: {len(engine.rules)} rules -> {len(raw_hits)} hits -> {len(sigma_alerts)} alerts after throttling")

    corr = correlate.run_all(events, sigma_alerts)
    say(f"[3/8] correlation -> {len(corr)} alerts")

    train, detect = UEBA.split(events)
    ueba_alerts = UEBA().fit(train).detect(detect)
    say(f"[4/8] UEBA baseline on {len(train):,} events -> {len(ueba_alerts)} anomalies")

    alerts = sigma_alerts + corr + ueba_alerts
    ThreatIntel(ROOT / "intel").enrich(alerts)
    say(f"[5/8] threat intel: {sum(bool(a.intel) for a in alerts)} alerts matched IOC feeds")

    score(alerts, load_assets(ROOT / "config/assets.yml"))
    case_ids = store.save_alerts_and_cases(alerts)
    say(f"[6/8] {len(alerts)} alerts grouped into {len(case_ids)} cases")

    actions = SOAR(ROOT / "rules/playbooks.yml", out, store).run(alerts)
    say(f"[7/8] SOAR executed {len(actions)} response actions (dry-run)")

    reports = write_reports(store, out / "reports")
    navigator_layer(alerts, out / "attack_navigator_layer.json")
    (out / "alerts.jsonl").write_text("\n".join(json.dumps({
        "ts": a.timestamp.isoformat(), "rule": a.rule_id, "title": a.title, "risk": a.risk_score,
        "priority": a.priority, "techniques": a.techniques, "entities": a.entities}) for a in alerts))
    store.record_run(len(events), len(alerts), len(case_ids), len(actions), time.time() - t0)
    say(f"[8/8] wrote {len(reports)} incident reports + ATT&CK Navigator layer in {time.time() - t0:.2f}s")
    return {"events": events, "alerts": alerts, "cases": case_ids, "actions": actions, "store": store}
