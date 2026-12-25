"""The alert: right answer, wrong secret, no server, strange answer. Also the event format."""
import json
from dataclasses import replace

import pytest
import soar_stand_in
from conftest import ROOT

from driftguard.events import read_events, record_alerts, record_check
from driftguard.incidents import Incidents
from driftguard.settings import DriftGuardError
from driftguard.soar import send_alert


@pytest.fixture
def server():
    running = soar_stand_in.start(0, "test-secret")
    yield running
    running.shutdown()


@pytest.fixture
def ready(settings, server):
    return replace(settings, webhook_url=f"http://127.0.0.1:{server.server_port}/webhook/driftguard-alert",
                   webhook_secret="test-secret")


@pytest.fixture
def incident(settings, drift):
    return Incidents(settings).update(drift)[0]


def test_decision(ready, server, incident):
    ticket = send_alert(ready, incident)
    assert (ticket["decision"], ticket["priority"]) == ("approval_required", "P1")
    assert "not n8n" in ticket["engine"]  # the stand-in never pretends to be n8n
    sent = json.dumps(server.alerts)
    assert "INC-0001" in sent and "before" not in sent and "after\"" not in sent


@pytest.mark.parametrize("change, message", [
    ({"webhook_secret": "wrong"}, "refused the secret"),
    ({"webhook_secret": ""}, "secret is not set"),
    ({"webhook_url": ""}, "no webhook address"),
    ({"webhook_url": "http://127.0.0.1:9/webhook"}, "does not answer"),
    ({"webhook_url": "http://siem.example.com/webhook"}, "without HTTPS"),
])
def test_problems_are_said_clearly(ready, incident, change, message):
    with pytest.raises(DriftGuardError, match=message):
        send_alert(replace(ready, **change), incident)


def test_unknown_page(ready, incident):
    with pytest.raises(DriftGuardError, match="HTTP 404"):
        send_alert(replace(ready, webhook_url=ready.webhook_url + "x"), incident)


def test_events_use_ecs_names(settings, drift, incident):
    record_check(settings, drift)
    record_alerts(settings, incident)
    names = {name for event in read_events(settings) for name in event}
    official = set((ROOT / "tests" / "ecs_9.6.0_fields.txt").read_text("utf-8").splitlines()[1:])
    assert {name for name in names if not name.startswith("driftguard.")} <= official
    alert = read_events(settings)[-1]
    assert alert["event.kind"] == "alert" and alert["event.severity"] == 99
    assert alert["threat.technique.id"] == ["T1686.001"]
