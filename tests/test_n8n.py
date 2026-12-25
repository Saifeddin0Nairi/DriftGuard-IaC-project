"""The installer of the workflow, against a small fake of the n8n API."""
import json
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from driftguard import n8n
from driftguard.settings import DriftGuardError, read_env_file


class FakeApi(BaseHTTPRequestHandler):
    def reply(self, code, content):
        data = json.dumps(content).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0].removeprefix("/api/v1")
        self.server.calls.append((self.command, path, json.loads(body) if body else None))
        if self.headers.get("X-N8N-API-KEY") != "key":
            return self.reply(401, {"message": "unauthorized"})
        kind = path.split("/")[1]
        if self.command == "GET":
            return self.reply(200, {"data": self.server.items[kind], "nextCursor": None})
        return self.reply(200, {"id": "new-id"})

    do_GET = do_POST = do_PUT = do_PATCH = handle_any

    def log_message(self, *args):
        pass


@pytest.fixture
def api(settings, tmp_path, monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeApi)
    server.calls, server.items = [], {"workflows": [{"id": "1", "name": "My own workflow"}],
                                      "credentials": [{"id": "2", "name": "My own password"}]}
    Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    server.settings = replace(settings, n8n_url=f"http://127.0.0.1:{server.server_port}", n8n_api_key="key", root=tmp_path)
    yield server
    server.shutdown()


def changes(api):
    return [(method, path) for method, path, _ in api.calls if method != "GET"]


def test_first_install_creates_and_saves_a_secret(api, tmp_path):
    n8n.install(api.settings)
    assert changes(api) == [("POST", "/credentials"), ("POST", "/workflows"), ("POST", "/workflows/new-id/publish")]
    secret = read_env_file(tmp_path / ".env")["DRIFTGUARD_WEBHOOK_SECRET"]
    assert len(secret) == 48
    sent = [body for _, path, body in api.calls if path == "/credentials" and body][0]
    assert sent["data"] == {"name": "X-DriftGuard-Token", "value": secret}


def test_second_install_updates_only_its_own_items(api):
    api.items["workflows"].append({"id": "77", "name": "DriftGuard - Drift alert"})
    api.items["credentials"].append({"id": "88", "name": "DriftGuard webhook secret"})
    n8n.install(replace(api.settings, webhook_secret="s"))
    assert changes(api) == [("PATCH", "/credentials/88"), ("PUT", "/workflows/77"), ("POST", "/workflows/77/publish")]


def test_other_items_are_never_changed(api):
    with pytest.raises(DriftGuardError, match="REFUSED"):
        n8n.N8n(api.settings).save("/workflows", {"name": "My own workflow"}, "PUT")
    assert changes(api) == []


def test_wrong_or_missing_key(api):
    with pytest.raises(DriftGuardError, match="HTTP 401"):
        n8n.install(replace(api.settings, n8n_api_key="wrong"))
    with pytest.raises(DriftGuardError, match="not set"):
        n8n.install(replace(api.settings, n8n_api_key=""))


@pytest.mark.parametrize("code, message", [(302, "HTTP 302"), (200, "not JSON")])
def test_the_key_never_follows_a_redirect(api, monkeypatch, code, message):
    """requests keeps the header X-N8N-API-KEY when it follows a redirect to another computer."""
    def handle(self):
        api.calls.append(("GET", self.path, None))
        self.send_response(code)
        self.send_header("Location", api.settings.n8n_url + "/elsewhere")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"xx")
    monkeypatch.setattr(FakeApi, "do_GET", handle)
    with pytest.raises(DriftGuardError, match=message):
        n8n.N8n(api.settings).find("/workflows", "x")
    assert len(api.calls) == 1


def test_the_workflow_file_contains_no_credential_and_needs_a_secret():
    content = json.loads(n8n.WORKFLOW_FILE.read_text("utf-8"))
    assert content["name"].startswith("DriftGuard")
    assert "credentials" not in json.dumps(content)
    webhook = [node for node in content["nodes"] if node["type"] == "n8n-nodes-base.webhook"]
    assert [node["parameters"]["authentication"] for node in webhook] == ["headerAuth"]


def test_the_stand_in_has_the_same_table_as_the_workflow():
    import soar_stand_in
    content = json.loads(n8n.WORKFLOW_FILE.read_text("utf-8"))
    tables = [{item["name"]: item["value"] for item in node["parameters"]["assignments"]["assignments"]}
              for node in content["nodes"] if node["type"] == "n8n-nodes-base.set"]
    wanted = [dict(zip(("decision", "priority", "delay"), row)) for row in soar_stand_in.DECISIONS.values()]
    assert [table for table in tables if "delay" in table] == wanted
