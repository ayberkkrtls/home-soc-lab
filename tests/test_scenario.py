"""Offline checks: the scenario is consistent with detection-as-code and the data is well formed."""
from datetime import datetime, timezone

from lab.baseline import baseline_events
from lab.hunt import load_rules
from lab.scenario import STEPS, scenario_events

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_expected_rules_exist_and_run_in_lab():
    rules = {r.key: r for r in load_rules()}
    for step in STEPS:
        for key in step.expected_rules:
            assert key in rules, f"{step.id}: unknown rule {key}"
            assert rules[key].query, f"{step.id}: {key} has no Elastic query"


def test_every_windows_rule_is_exercised_by_the_scenario():
    windows = {r.key for r in load_rules() if r.logsource.startswith("windows") and r.query}
    used = {k for s in STEPS for k in s.expected_rules}
    assert windows == used, f"not exercised: {sorted(windows - used)}"


def test_step_techniques_match_rule_tags():
    rules = {r.key: r for r in load_rules()}
    for step in STEPS:
        tagged = {t for k in step.expected_rules for t in rules[k].attack}
        assert set(step.techniques) <= tagged, f"{step.id}: {set(step.techniques) - tagged}"


def test_events_are_labelled_and_ordered():
    events = scenario_events(START)
    assert [e["labels"]["lab_step"] for e in events] == [s.id for s in STEPS]
    assert events == sorted(events, key=lambda e: e["@timestamp"])


def test_baseline_is_deterministic_and_unlabelled():
    a, b = baseline_events(START), baseline_events(START)
    strip = lambda evs: [(e["@timestamp"], e["host"]["name"], e["message"]) for e in evs]  # noqa: E731
    assert strip(a) == strip(b)
    assert all(e["labels"]["lab_step"] == "baseline" for e in a)
    assert len(a) > 300
