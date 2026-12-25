"""The alert: right answer, wrong secret, no server, strange answer. Also the event format."""
import json
from dataclasses import replace

import pytest
import soar_stand_in
from conftest import ROOT

from driftguard import vault
from driftguard.events import events_file, read_events, record_alerts, record_check, write_event
from driftguard.incidents import Incidents
from driftguard.n8n import N8n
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


@pytest.mark.parametrize("answer", [b"<html>hello</html>", b"[]", b'{"decision": "log_only"}', b"null"])
def test_a_strange_answer_is_not_a_decision(ready, incident, monkeypatch, answer):
    monkeypatch.setattr(soar_stand_in.Handler, "answer", lambda self, code, content: (
        self.send_response(200), self.send_header("Content-Length", str(len(answer))), self.end_headers(), self.wfile.write(answer)))
    with pytest.raises(DriftGuardError, match="not a decision"):
        send_alert(ready, incident)


def test_the_secret_can_come_from_vault(settings, monkeypatch):
    class Reply:
        status_code = 200
        def json(self): return {"data": {"data": {"value": "from-vault"}}}

    asked = []
    monkeypatch.setattr(vault.requests.Session, "get", lambda self, url, **more: asked.append((url, more["headers"])) or Reply())
    secure = replace(settings, vault_url="http://127.0.0.1:8201", vault_token="small-token", webhook_secret="from-env")
    assert vault.webhook_secret(secure) == "from-vault"
    assert asked == [("http://127.0.0.1:8201/v1/secret/data/driftguard/webhook", {"X-Vault-Token": "small-token"})]
    Reply.status_code = 403
    with pytest.raises(DriftGuardError, match="Vault refused"):
        vault.webhook_secret(secure)


@pytest.mark.parametrize("url", ["http://vault.company.lan:8200", "http://127.0.0.1@evil.example:8200", "http://evil.example\\@127.0.0.1/", "ftp://127.0.0.1"])
def test_the_vault_token_only_travels_with_https(settings, monkeypatch, url):
    monkeypatch.setattr(vault.requests.Session, "get", lambda *args, **more: pytest.fail("the token was sent"))
    with pytest.raises(DriftGuardError, match="REFUSED"):
        vault.webhook_secret(replace(settings, vault_url=url, vault_token="t"))


@pytest.mark.parametrize("code, content, message", [(302, {}, "Vault refused"), (200, {"data": {"data": {"secret": "x"}}}, 'no field "value"'), (200, [], 'no field "value"')])
def test_strange_answers_of_vault(settings, monkeypatch, code, content, message):
    asked = {}

    class Reply:
        status_code = code
        def json(self): return content
    monkeypatch.setattr(vault.requests.Session, "get", lambda self, url, **more: asked.update(more) or Reply())
    with pytest.raises(DriftGuardError, match=message):
        vault.webhook_secret(replace(settings, vault_url="https://vault.example", vault_token="t"))
    assert asked["allow_redirects"] is False


def test_a_late_alert_says_that_the_incident_is_closed(ready, server, settings, incident):
    Incidents(settings).move(incident, "closed: the change is gone", "x", "y")
    send_alert(ready, incident)
    assert server.alerts[-1]["findings"][0]["title"].startswith("Late message, this incident is already closed.")


def test_one_strange_character_does_not_break_the_event_file(settings):
    """splitlines() also cuts at characters like U+2028. They come with text copied from a web page."""
    write_event(settings, "change-accepted", "one\u2028two\u0085three")
    assert read_events(settings)[0]["message"] == "one\u2028two\u0085three"
    with events_file(settings).open("a", encoding="utf-8") as file:
        file.write('{"half": ')
    with pytest.raises(DriftGuardError, match="Line 2 of events.jsonl is damaged"):
        read_events(settings)


def test_the_api_key_of_n8n_follows_the_same_rule(settings):
    with pytest.raises(DriftGuardError, match="without HTTPS"):
        N8n(replace(settings, n8n_url="http://192.168.56.101:5678", n8n_api_key="k"))
