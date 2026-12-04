"""Threat-intelligence enrichment.

Offline feeds (CSV) are always used, so the project runs without internet.
If ABUSEIPDB_API_KEY / OTX_API_KEY are set, live lookups are added on top.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
import urllib.request
from functools import lru_cache
from pathlib import Path

from .schema import Alert


# Only RFC 1918 + loopback count as "ours". (Python's is_private also returns True
# for the RFC 5737 documentation ranges the simulator uses, which would hide attackers.)
INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


def is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in INTERNAL_NETS)


class ThreatIntel:
    def __init__(self, intel_dir: str | Path):
        self.ips: dict[str, dict] = {}
        self.domains: dict[str, dict] = {}
        d = Path(intel_dir)
        if (d / "bad_ips.csv").exists():
            for row in csv.DictReader((d / "bad_ips.csv").open()):
                self.ips[row["indicator"]] = row
        if (d / "bad_domains.csv").exists():
            for row in csv.DictReader((d / "bad_domains.csv").open()):
                self.domains[row["indicator"]] = row
        self.abuse_key = os.getenv("ABUSEIPDB_API_KEY")

    @staticmethod
    def is_internal(ip: str) -> bool:
        return is_internal(ip)

    @lru_cache(maxsize=2048)
    def _abuseipdb(self, ip: str) -> dict | None:  # pragma: no cover - network
        if not self.abuse_key:
            return None
        try:
            req = urllib.request.Request(
                f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
                headers={"Key": self.abuse_key, "Accept": "application/json"})
            data = json.load(urllib.request.urlopen(req, timeout=5))["data"]
            if data["abuseConfidenceScore"] >= 50:
                return {"indicator": ip, "source": "AbuseIPDB", "category": "reported_abuse",
                        "confidence": str(data["abuseConfidenceScore"])}
        except Exception:
            return None
        return None

    def lookup_ip(self, ip: str) -> dict | None:
        if not ip or self.is_internal(ip):
            return None
        return self.ips.get(ip) or self._abuseipdb(ip)

    def enrich(self, alerts: list[Alert]) -> None:
        for a in alerts:
            hits = []
            if hit := self.lookup_ip(a.entities.get("src_ip", "")):
                hits.append({"type": "ip", **hit})
            dom = a.entities.get("dest_domain", "")
            for raw in a.evidence_raw:
                for d, row in self.domains.items():
                    if d in raw or d == dom:
                        hits.append({"type": "domain", **row})
            # de-duplicate
            a.intel = [dict(t) for t in {tuple(sorted(h.items())) for h in hits}]
