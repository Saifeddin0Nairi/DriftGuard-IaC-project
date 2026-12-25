"""The commands: exit codes, the human confirmation, and output that fits on a screen."""
import argparse
import sys

import pytest

from driftguard import cli
from driftguard.incidents import Incidents
from driftguard.settings import DriftGuardError, ScanError


@pytest.fixture
def run(settings, monkeypatch):
    def start(*words):
        monkeypatch.setattr(sys, "argv", ["driftguard", *words])
        monkeypatch.setattr(cli, "load_settings", lambda: settings)
        return cli.main()
    return start


def typing(monkeypatch, text):
    def answer(prompt):
        if text is None:
            raise EOFError
        return text
    monkeypatch.setattr("builtins.input", answer)


@pytest.mark.parametrize("typed, code, status", [
    ("INC-0001", 0, "approved"), ("inc-0001 ", 0, "approved"), ("yes", 1, "waiting for approval"),
    ("", 1, "waiting for approval"), (None, 1, "waiting for approval")])  # None = no keyboard
def test_an_approval_needs_the_incident_number(run, settings, drift, monkeypatch, typed, code, status):
    Incidents(settings).update(drift)
    typing(monkeypatch, typed)
    assert run("approve", "INC-0001", "--by", "Saif") == code
    assert Incidents(settings).get("INC-0001")["status"] == status


def test_the_name_of_the_approver_is_kept(run, settings, drift):
    Incidents(settings).update(drift)
    assert run("approve", "INC-0001", "--by", "Saif", "--yes") == 0
    assert Incidents(settings).get("INC-0001")["approval"]["by"] == "Saif"


def test_a_repair_without_approval_has_exit_code_1(run, settings, drift, capsys):
    Incidents(settings).update(drift)
    assert run("repair", "INC-0001") == 1
    assert "REFUSED" in capsys.readouterr().err


@pytest.mark.parametrize("error, code", [(DriftGuardError("x"), 1), (ScanError("x"), 2)])
def test_exit_codes_of_errors(run, monkeypatch, error, code):
    def fail(args, settings):
        raise error
    monkeypatch.setattr(cli, "command_scan", fail)
    assert run("scan") == code


@pytest.mark.parametrize("text, wanted", [("30s", 30), ("5m", 300), ("1h", 3600), ("45", 45)])
def test_interval(text, wanted):
    assert cli.seconds(text) == wanted


@pytest.mark.parametrize("text", ["", "0", "0s", "-5m", "soon", "5 m", "1.5h"])
def test_wrong_interval(text):
    with pytest.raises(argparse.ArgumentTypeError):
        cli.seconds(text)


def test_the_output_fits_in_100_columns(drift, settings, capsys):
    drift.findings[0].update(change="now: Allow " + "s3:GetObject, " * 30, reason="Long reason. " * 20)
    incident, new = Incidents(settings).update(drift)
    incident["ticket"] = {"engine": "n8n", "decision": "approval_required", "priority": "P1", "ticket": "N8N-1", "text": "Text. " * 50}
    cli.print_check(drift, incident, new)
    problem = {"check": "CKV_AWS_24", "file": "terraform/network.tf", "line": 11, "reason": "Very long reason. " * 10, "resource": "a.b"}
    cli.print_scan({"target": "lab", "seconds": 1.0, "blocking": [problem], "secrets": [], "reported": [problem] * 40,
                    "passed": [], "files": []})
    assert max(map(len, capsys.readouterr().out.splitlines())) <= 100
