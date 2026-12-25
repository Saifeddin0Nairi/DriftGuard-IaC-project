from conftest import finding

from driftguard.dashboard import build
from driftguard.detector import CLEAN, Check
from driftguard.events import record_alerts, record_check, record_failure
from driftguard.incidents import Incidents


def test_empty_dashboard(settings):
    settings.data.mkdir(parents=True)
    assert "No check yet" in build(settings).read_text("utf-8")


def test_a_hostile_name_cannot_run_code(settings, drift):
    """Anyone who can create a cloud resource chooses its name."""
    drift.findings[0] = finding(resource='<script>alert("x")</script>', title="<img src=x onerror=alert(1)>")
    record_check(settings, drift)
    incident, _ = Incidents(settings).update(drift)
    record_alerts(settings, incident)
    page = build(settings).read_text("utf-8")
    assert "<script" not in page and "<img" not in page
    assert "&lt;script&gt;" in page
    assert "default-src 'none'" in page  # second protection: the browser refuses any script


def test_a_failed_check_is_not_shown_as_clean(settings):
    record_check(settings, Check(CLEAN, at="2026-01-01T00:05:00.000Z", seconds=9.0))
    record_failure(settings, "terraform plan failed")
    now = build(settings).read_text("utf-8").split('<div class="now">')[1].split("</div>")[0]
    assert "Check failed" in now and "Clean" not in now


def test_numbers(settings, drift):
    record_check(settings, drift)
    record_check(settings, Check(CLEAN, at="2026-01-01T00:05:00.000Z", seconds=9.0))
    record_alerts(settings, Incidents(settings).update(drift)[0])
    page = build(settings).read_text("utf-8")
    assert "<b>2</b><span>checks done" in page and "<b>1</b><span>alerts" in page and "<b>1</b><span>open incidents" in page
