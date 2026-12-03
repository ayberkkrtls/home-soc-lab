"""Offline purple-team check: evaluate the original Sigma rules on the lab events.

This needs pySigma (installed from detections/requirements.txt) and is skipped otherwise.
The Elasticsearch run in CI then proves the compiled Lucene queries behave the same way.
"""
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

pytest.importorskip("sigma")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "detections"))
from sigma.rule import SigmaRule  # noqa: E402
from tools.sigma_eval import matches  # noqa: E402  (from detection-as-code)

from lab.baseline import baseline_events  # noqa: E402
from lab.scenario import STEPS, scenario_events  # noqa: E402

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def to_sigma(e: dict) -> dict:
    """Flatten a Winlogbeat-style ECS event back to Sigma's Windows field names."""
    proc = e.get("process", {})
    flat = dict(e["winlog"]["event_data"])
    flat.update({"EventID": e["event"]["code"], "Provider_Name": e["winlog"]["provider_name"]})
    if proc.get("pe", {}).get("description"):
        flat["Description"] = proc["pe"]["description"]
    return flat


def logsource_matches(rule: SigmaRule, e: dict) -> bool:
    ls, chan, code = rule.logsource, e["winlog"]["channel"], e["event"]["code"]
    if ls.product != "windows":
        return False
    if ls.category == "process_creation":
        return chan.endswith("Sysmon/Operational") and code == "1"
    if ls.category == "process_access":
        return chan.endswith("Sysmon/Operational") and code == "10"
    return ls.service is not None and chan.lower() == ls.service.lower()


RULES = {p.stem: SigmaRule.from_yaml(p.read_text()) for p in (ROOT / "detections" / "rules").rglob("*.yml")}
EVENTS = scenario_events(START) + baseline_events(START)


def fired(e):
    return {k for k, r in RULES.items() if logsource_matches(r, e) and matches(r, to_sigma(e))}


@pytest.mark.parametrize("step", STEPS, ids=lambda s: s.id)
def test_step_fires_exactly_expected_rules(step):
    got = set().union(*(fired(e) for e in step.events(START)))
    assert got == set(step.expected_rules)


def test_no_false_positives_on_baseline():
    fps = [(e["host"]["name"], e["message"], fired(e)) for e in baseline_events(START) if fired(e)]
    assert fps == []
