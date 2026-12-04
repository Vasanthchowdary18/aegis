"""A small, dependency-free Sigma rule engine.

Sigma (https://github.com/SigmaHQ/sigma) is the vendor-neutral detection-rule
format used across the industry; rules written here can be converted to
Splunk SPL / Elastic EQL / Sentinel KQL with `sigma-cli` (pySigma).

Supported subset
  * logsource.product  -> event.source (linux, windows, webserver, ai_agent)
  * selections as dict (AND) or list of dicts (OR); list values are OR
  * keyword selections (list of strings searched in the raw line)
  * modifiers: contains, startswith, endswith, re, all, gt, lt
  * condition: and / or / not / parentheses / "1 of sel*" / "all of sel*" / "1 of them"
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .schema import Alert, Event

PRODUCT_TO_SOURCE = {"linux": "auth", "windows": "windows", "webserver": "web", "ai_agent": "agent"}


@dataclass
class SigmaRule:
    id: str
    title: str
    level: str
    description: str
    source: str
    detection: dict
    condition: str
    tags: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    path: str = ""

    @property
    def techniques(self) -> list[str]:
        out = []
        for t in self.tags:
            t = t.lower()
            if re.match(r"attack\.t\d{4}", t):
                out.append(t.split(".", 1)[1].upper())
            elif t.startswith("atlas.aml"):
                out.append(t.split(".", 1)[1].upper())
        return out

    @property
    def tactics(self) -> list[str]:
        return [t.split(".", 1)[1] for t in self.tags
                if t.lower().startswith(("attack.", "atlas.")) and not re.search(r"\.(t\d{4}|aml\.)", t.lower())]


# ------------------------------------------------------------ field matching
def _match_value(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    if actual is None:
        actual = ""
    if "gt" in modifiers or "lt" in modifiers:
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return a > e if "gt" in modifiers else a < e
    a, e = str(actual), str(expected)
    if "re" in modifiers:
        return re.search(e, a, re.IGNORECASE) is not None
    a, e = a.lower(), e.lower()
    if "contains" in modifiers:
        return e in a
    if "startswith" in modifiers:
        return a.startswith(e)
    if "endswith" in modifiers:
        return a.endswith(e)
    return a == e


def _match_field(event: dict, key: str, expected: Any) -> bool:
    name, *mods = key.split("|")
    actual = event.get(name)
    values = expected if isinstance(expected, list) else [expected]
    if "all" in mods:
        return all(_match_value(actual, v, mods) for v in values)
    return any(_match_value(actual, v, mods) for v in values)


def _match_selection(event: dict, sel: Any) -> bool:
    if isinstance(sel, dict):
        return all(_match_field(event, k, v) for k, v in sel.items())
    if isinstance(sel, list):
        if all(isinstance(x, str) for x in sel):            # keyword search
            raw = str(event.get("raw", "")).lower()
            return any(k.lower() in raw for k in sel)
        return any(_match_selection(event, s) for s in sel)
    return False


# ------------------------------------------------------------ condition parser
TOKEN_RE = re.compile(r"\(|\)|\b1 of\b|\ball of\b|\band\b|\bor\b|\bnot\b|[\w\*]+", re.IGNORECASE)


class _Cond:
    """Recursive-descent parser:  expr := term (or term)* ; term := factor (and factor)* ;
    factor := not factor | ( expr ) | 1 of X | all of X | name"""

    def __init__(self, text: str, results: dict[str, bool]):
        self.toks = TOKEN_RE.findall(text)
        self.i = 0
        self.r = results

    def peek(self):
        return self.toks[self.i].lower() if self.i < len(self.toks) else None

    def take(self):
        t = self.toks[self.i]
        self.i += 1
        return t

    def parse(self) -> bool:
        v = self.expr()
        if self.peek() is not None:
            raise ValueError(f"unexpected token {self.peek()!r}")
        return v

    def expr(self):
        v = self.term()
        while self.peek() == "or":
            self.take()
            rhs = self.term()
            v = v or rhs
        return v

    def term(self):
        v = self.factor()
        while self.peek() == "and":
            self.take()
            rhs = self.factor()
            v = v and rhs
        return v

    def _group(self, pattern: str) -> list[bool]:
        if pattern.lower() == "them":
            return list(self.r.values())
        rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
        return [v for k, v in self.r.items() if rx.match(k)]

    def factor(self):
        t = self.peek()
        if t == "not":
            self.take()
            return not self.factor()
        if t == "(":
            self.take()
            v = self.expr()
            if self.take() != ")":
                raise ValueError("missing )")
            return v
        if t == "1 of":
            self.take()
            return any(self._group(self.take()))
        if t == "all of":
            self.take()
            g = self._group(self.take())
            return bool(g) and all(g)
        name = self.take()
        if name not in self.r:
            raise ValueError(f"unknown selection {name!r}")
        return self.r[name]


def evaluate_condition(condition: str, results: dict[str, bool]) -> bool:
    return _Cond(condition, results).parse()


# ------------------------------------------------------------ engine
class SigmaEngine:
    def __init__(self, rules_dir: str | Path):
        self.rules: list[SigmaRule] = []
        for p in sorted(Path(rules_dir).glob("*.yml")):
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
            det = dict(doc["detection"])
            cond = det.pop("condition")
            self.rules.append(SigmaRule(
                id=doc["id"], title=doc["title"], level=doc.get("level", "medium"),
                description=doc.get("description", ""),
                source=PRODUCT_TO_SOURCE.get(doc["logsource"].get("product", ""), "any"),
                detection=det, condition=cond, tags=doc.get("tags", []),
                falsepositives=doc.get("falsepositives", []), path=str(p),
            ))

    def match(self, event: Event) -> list[SigmaRule]:
        flat = event.flat()
        hits = []
        for rule in self.rules:
            if rule.source not in ("any", event.source):
                continue
            results = {name: _match_selection(flat, sel) for name, sel in rule.detection.items()}
            if evaluate_condition(rule.condition, results):
                hits.append(rule)
        return hits

    def run(self, events: list[Event]) -> list[Alert]:
        alerts = []
        for ev in events:
            for rule in self.match(ev):
                alerts.append(Alert(
                    rule_id=rule.id, title=rule.title, severity=rule.level,
                    timestamp=ev.timestamp, layer="sigma", description=rule.description,
                    techniques=rule.techniques, tactics=rule.tactics,
                    entities={k: v for k, v in {
                        "src_ip": ev.src_ip, "user": ev.user, "host": ev.host,
                        "agent_id": ev.agent_id, "session_id": ev.session_id}.items() if v},
                    evidence=[ev.uid], evidence_raw=[ev.raw[:400]],
                    false_positives=rule.falsepositives,
                ))
        return alerts
