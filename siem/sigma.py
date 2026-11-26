"""Minimal Sigma rule engine.

Supports: field matching with modifiers (contains, startswith, endswith, re, all),
list values (OR), list-of-maps selections (OR), and conditions with and/or/not,
parentheses, '1 of sel*', 'all of sel*', '1 of them', 'all of them'.
Rule fields refer to the normalised event schema (see siem/parsers.py COLUMNS).
"""
from __future__ import annotations

import fnmatch
import re
from collections import defaultdict
from pathlib import Path

import pandas as pd
import yaml

from . import mitre
from .detection import alerts_frame, make_alert

LEVELS = {"informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def load_rules(directory: Path | str) -> list[dict]:
    rules = []
    files = sorted(list(Path(directory).glob("*.yml")) + list(Path(directory).glob("*.yaml")))
    for f in files:
        rule = yaml.safe_load(f.read_text())
        if isinstance(rule, dict) and "detection" in rule:
            rule["_file"] = f.stem
            rule["_tokens"] = re.findall(r"\(|\)|[^\s()]+", str(rule["detection"].get("condition", "selection")))
            rules.append(rule)
    return rules


def _missing(v) -> bool:
    try:
        return v is None or bool(pd.isna(v))
    except (TypeError, ValueError):
        return False


def _s(v) -> str:
    return str(int(v)) if isinstance(v, float) and v.is_integer() else str(v)


def _cmp(value: str, expected: str, mod: str) -> bool:
    v, e = value.lower(), expected.lower()
    if mod == "contains":
        return e in v
    if mod == "startswith":
        return v.startswith(e)
    if mod == "endswith":
        return v.endswith(e)
    if mod == "re":
        return re.search(expected, value, re.I) is not None
    return v == e


def _match_selection(event: dict, sel) -> bool:
    if isinstance(sel, list):
        return any(_match_selection(event, s) for s in sel if isinstance(s, dict))
    for key, expected in sel.items():
        field, *mods = key.split("|")
        mod = next((m for m in mods if m != "all"), "equals")
        vals = expected if isinstance(expected, list) else [expected]
        ev = event.get(field)
        if _missing(ev):
            ok = any(v is None for v in vals)
        else:
            res = [v is not None and _cmp(_s(ev), _s(v), mod) for v in vals]
            ok = all(res) if "all" in mods else any(res)
        if not ok:
            return False
    return True


class _Cond:
    """Recursive-descent evaluator for Sigma condition strings."""

    def __init__(self, tokens: list[str], results: dict[str, bool]):
        self.t, self.i, self.r = tokens, 0, results

    def peek(self):
        return self.t[self.i].lower() if self.i < len(self.t) else None

    def eat(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def or_(self):
        v = self.and_()
        while self.peek() == "or":
            self.eat()
            rhs = self.and_()
            v = v or rhs
        return v

    def and_(self):
        v = self.not_()
        while self.peek() == "and":
            self.eat()
            rhs = self.not_()
            v = v and rhs
        return v

    def not_(self):
        if self.peek() == "not":
            self.eat()
            return not self.not_()
        return self.atom()

    def atom(self):
        tok = self.eat()
        if tok == "(":
            v = self.or_()
            self.eat()  # ')'
            return v
        if tok.lower() in ("1", "all") and self.peek() == "of":
            self.eat()
            pat = self.eat()
            names = list(self.r) if pat.lower() == "them" else fnmatch.filter(self.r, pat)
            vals = [self.r[n] for n in names]
            return bool(vals) and (all(vals) if tok.lower() == "all" else any(vals))
        return self.r.get(tok, False)


def event_matches(event: dict, rule: dict) -> bool:
    det = rule["detection"]
    results = {n: _match_selection(event, s) for n, s in det.items() if n not in ("condition", "timeframe")}
    return bool(_Cond(rule["_tokens"], results).or_())


def run_sigma(df: pd.DataFrame, rules: list[dict]) -> pd.DataFrame:
    """Evaluate every rule against every event; aggregate hits per rule + source IP/host."""
    if df.empty or not rules:
        return alerts_frame([])
    hits: dict[tuple, list[dict]] = defaultdict(list)
    for rec in df.to_dict("records"):
        for idx, rule in enumerate(rules):
            if event_matches(rec, rule):
                key = rec.get("src_ip") if not _missing(rec.get("src_ip")) else rec.get("host")
                hits[(idx, key)].append(rec)
    rows = []
    for (idx, _), recs in hits.items():
        rule = rules[idx]
        rows.append(make_alert(
            f"SIGMA-{rule.get('id', rule['_file'])}", rule["title"],
            LEVELS.get(str(rule.get("level", "medium")).lower(), "medium"),
            min(r["timestamp"] for r in recs),
            description=f"{rule.get('description', '').strip()} ({len(recs)} matching event(s))",
            src_ip=recs[0].get("src_ip"), user=recs[0].get("user"), host=recs[0].get("host"),
            mitre_id=mitre.from_sigma_tags(rule.get("tags")), evidence=len(recs)))
    return alerts_frame(rows)
