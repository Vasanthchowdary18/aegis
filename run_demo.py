"""One command to see the whole SOC pipeline:  python run_demo.py

1. generates 8 days of logs with the "Operation Ghost Prompt" attack
2. runs ingest -> Sigma -> correlation -> UEBA -> threat intel -> scoring -> cases -> SOAR -> reports
3. prints the case queue an analyst would see
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from aegis import pipeline  # noqa: E402
from simulator.generate_logs import main as simulate  # noqa: E402

if __name__ == "__main__":
    print("== Generating attack simulation ==")
    simulate(str(ROOT / "data/logs"))
    print("\n== Running AegisSOC pipeline ==")
    res = pipeline.run()
    store = res["store"]
    print("\n== Case queue ==")
    print(f"{'CASE':<10}{'PRI':<5}{'RISK':<6}{'ALERTS':<8}{'STATUS':<11}TITLE")
    for c in store.q("SELECT * FROM cases ORDER BY risk DESC"):
        print(f"CASE-{c['id']:04d} {c['priority']:<5}{c['risk']:<6}{c['alert_count']:<8}{c['status']:<11}{c['title'][:80]}")
    print("\nReports: data/out/reports/   ATT&CK layer: data/out/attack_navigator_layer.json")
    print("Dashboard: python dashboard/app.py  ->  http://127.0.0.1:5000")
