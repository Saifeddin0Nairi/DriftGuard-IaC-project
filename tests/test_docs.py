"""The numbers in the documents must be the measured ones."""
import json

from conftest import ROOT

METRICS = json.loads((ROOT / "results" / "metrics.json").read_text("utf-8"))
ALERT, SCAN = METRICS["change_to_alert_seconds"], METRICS["gate_scan_seconds"]


def test_readme_and_impact_use_the_measured_numbers():
    readme = (ROOT / "README.md").read_text("utf-8")
    impact = " ".join((ROOT / "docs" / "IMPACT.md").read_text("utf-8").split())
    assert f"| {ALERT['median']} s | {ALERT['max']} s | {len(ALERT['values'])} |" in readme
    assert f"| {SCAN['median']} s | {SCAN['max']} s | {len(SCAN['values'])} |" in readme
    assert f"{ALERT['median']} seconds after the manual change in the median case, and {ALERT['max']} seconds" in impact


def test_there_were_ten_runs():
    assert len(ALERT["values"]) == len(METRICS["runs"]) == 10
    assert METRICS["watch_interval_seconds"] == 30
