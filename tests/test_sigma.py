from siem import config, sigma
from siem.sigma import _Cond, _match_selection, event_matches


def test_modifiers():
    ev = {"path": "/a/UNION SELECT x", "http_status": 404.0, "user": None}
    assert _match_selection(ev, {"path|contains": ["union select"]})
    assert _match_selection(ev, {"path|startswith": "/a", "http_status": 404})
    assert _match_selection(ev, {"path|re": r"select\s+x$"})
    assert not _match_selection(ev, {"path|contains|all": ["union", "nothere"]})
    assert _match_selection(ev, {"user": None})


def test_condition_grammar():
    r = {"a": True, "b": False, "sel_1": False, "sel_2": True}
    ev = lambda s: _Cond(s.split() if "(" not in s else __import__("re").findall(r"\(|\)|[^\s()]+", s), r).or_()  # noqa: E731
    assert ev("a and not b")
    assert not ev("a and b")
    assert ev("b or (a and not b)")
    assert ev("1 of sel_*")
    assert not ev("all of sel_*")
    assert ev("1 of them")


def test_rules_load_and_fire(events):
    rules = sigma.load_rules(config.SIGMA_DIR)
    assert len(rules) >= 6
    out = sigma.run_sigma(events, rules)
    ids = set(out.rule_id)
    assert {"SIGMA-siem-sigma-0001", "SIGMA-siem-sigma-0002", "SIGMA-siem-sigma-0004", "SIGMA-siem-sigma-0005"} <= ids
    sudo = out[out.rule_id == "SIGMA-siem-sigma-0004"].iloc[0]
    assert sudo.mitre_id == "T1548" and sudo.tactic == "Privilege Escalation" and sudo.user == "admin"


def test_filter_negation():
    rule = {"detection": {"selection": {"path|contains": "/.env"}, "filter": {"http_status": 304}, "condition": "selection and not filter"},
            "_tokens": ["selection", "and", "not", "filter"]}
    assert event_matches({"path": "/.env", "http_status": 404}, rule)
    assert not event_matches({"path": "/.env", "http_status": 304}, rule)
