"""The lock: DriftGuard must never work with a real AWS account."""
import os
import re
from dataclasses import replace

import pytest

from driftguard.lock import only_one
from driftguard.settings import (ROOT, DriftGuardError, UnsafeEndpoint, find_program, load_settings, private_channel, read_env_file,
                                 read_rules, require_local)
from driftguard.terraform import Terraform, safe_environment


@pytest.mark.parametrize("url", ["http://127.0.0.1:5000", "http://localhost:4566"])
def test_local_addresses_are_accepted(url):
    assert require_local(url) == url


@pytest.mark.parametrize("url", [
    "", "https://ec2.eu-west-3.amazonaws.com", "http://192.168.56.101:5000", "http://0.0.0.0:5000",
    "http://127.0.0.1:5000@evil.example", "http://127.0.0.1.evil.example:5000", "http://localhost.evil.example:80",
    "http://127.0.0.1:5000/path", "http://127.0.0.1", "ftp://127.0.0.1:21", "http://127.0.0.1:5000\nhttp://evil.example", "http://127.0.0.1:5000\n"])
def test_other_addresses_are_refused(url, settings):
    with pytest.raises(UnsafeEndpoint):
        require_local(url)
    with pytest.raises(UnsafeEndpoint):
        Terraform(replace(settings, endpoint=url))
    with pytest.raises(UnsafeEndpoint):
        replace(settings, endpoint=url).aws


def test_terraform_code_has_the_same_lock():
    code = (ROOT / "lab" / "terraform" / "variables.tf").read_text("utf-8")
    pattern = re.search(r'regex\("([^"]+)"', code)[1].replace("\\\\", "\\")
    assert re.match(pattern, "http://127.0.0.1:5000")
    assert not re.match(pattern, "https://ec2.eu-west-3.amazonaws.com")


def test_real_credentials_and_proxies_never_reach_terraform(settings, monkeypatch):
    for name in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_ENDPOINT_URL", "TF_VAR_aws_endpoint"):
        monkeypatch.setenv(name, "from-the-user")
    env = safe_environment(settings)
    assert "from-the-user" not in env.values()
    assert env["AWS_ACCESS_KEY_ID"] == "testing"
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:9"  # a request that is not local goes nowhere


def test_env_file(tmp_path):
    file = tmp_path / ".env"
    file.write_text("# comment\nN8N_URL=http://127.0.0.1:5678\nEMPTY=\nQUOTED=\"a=b\"\n", encoding="utf-8")
    assert read_env_file(file) == {"N8N_URL": "http://127.0.0.1:5678", "EMPTY": "", "QUOTED": "a=b"}


def test_secrets_are_not_printed(settings):
    assert "very-secret" not in repr(replace(settings, n8n_api_key="very-secret", webhook_secret="very-secret"))


def test_the_plan_folder_is_created_when_it_is_missing(settings, monkeypatch):
    """It was missing after a reset of the lab, because only "init" created it."""
    terraform = Terraform(settings)
    monkeypatch.setattr(terraform, "init", lambda: None)
    monkeypatch.setattr(terraform, "_run", lambda *args, **more: type("Done", (), {"returncode": 2}))
    changed, file = terraform.plan("normal")
    assert changed and file.parent.is_dir()


def test_two_commands_never_work_at_the_same_time(settings):
    with only_one(settings):
        with pytest.raises(DriftGuardError, match="still working"):
            with only_one(settings, patience=0.3):
                pass
    with only_one(settings, patience=0.3):  # free again
        pass


@pytest.mark.parametrize("text", ["reason: a: b", "", "- just a list"])
def test_a_broken_rule_file_is_a_clear_error(tmp_path, text):
    (tmp_path / "gate.yml").write_text(text, encoding="utf-8")
    with pytest.raises(DriftGuardError, match="gate.yml cannot be used"):
        read_rules(tmp_path / "gate.yml")


def test_settings_from_the_environment(monkeypatch):
    for name in ("N8N_URL", "DRIFTGUARD_WEBHOOK_URL", "DRIFTGUARD_AWS_ENDPOINT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("driftguard.settings.read_env_file", lambda path: {"N8N_URL": "http://127.0.0.1:5678/", "N8N_API_KEY": "file"})
    monkeypatch.setenv("N8N_API_KEY", "environment")
    found = load_settings()
    assert found.webhook_url == "http://127.0.0.1:5678/webhook/driftguard-alert"
    assert found.n8n_api_key == "environment"  # the environment wins over the file
    assert found.endpoint == "http://127.0.0.1:5000"


def test_an_empty_variable_switches_a_service_off(monkeypatch):
    monkeypatch.setattr("driftguard.settings.read_env_file", lambda path: {"DRIFTGUARD_VAULT_URL": "http://127.0.0.1:8201"})
    monkeypatch.delenv("DRIFTGUARD_VAULT_URL", raising=False)
    assert load_settings().vault_url == "http://127.0.0.1:8201"
    for name in ("DRIFTGUARD_VAULT_URL", "DRIFTGUARD_DATA", "DRIFTGUARD_AWS_ENDPOINT"):
        monkeypatch.setenv(name, "")
    found = load_settings()
    assert (found.vault_url, found.data, found.endpoint) == ("", ROOT / "data", "http://127.0.0.1:5000")


@pytest.mark.parametrize("url", ["https://n8n.example", "http://127.0.0.1:5678", "http://localhost"])
def test_private_channels(url):
    assert private_channel(url) == url


@pytest.mark.parametrize("url", ["http://n8n.example", "http://127.0.0.1.evil.example", "http://127.0.0.1@evil.example", "https://a\\@b", "", "ftp://127.0.0.1"])
def test_channels_that_are_not_private(url):
    with pytest.raises(DriftGuardError, match="REFUSED"):
        private_channel(url)


def test_a_program_in_the_current_folder_is_never_used(tmp_path, monkeypatch):
    """Windows looks in the current folder first. A gitleaks.exe in the scanned code would run."""
    ending = ".exe" if os.name == "nt" else ""
    for folder in ("here", "installed"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / f"small-tool{ending}").write_text("x")
        (tmp_path / folder / f"small-tool{ending}").chmod(0o755)
    monkeypatch.chdir(tmp_path / "here")
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(tmp_path / "installed")]))
    assert find_program("small-tool", tmp_path) == str(tmp_path / "installed" / f"small-tool{ending}")
    monkeypatch.setenv("PATH", "")
    assert find_program("small-tool", tmp_path) is None


def test_the_provider_has_fake_keys_and_the_lab_has_a_closed_default_group():
    folder = ROOT / "lab" / "terraform"
    assert re.search(r'access_key\s+= "testing"', (folder / "providers.tf").read_text("utf-8"))
    group = (folder / "network.tf").read_text("utf-8").split('resource "aws_default_security_group" "lab" {')[1].split("\n}")[0]
    assert re.search(r"ingress = \[\]", group) and re.search(r"egress  = \[\]", group)  # explicit, or Terraform does not close it again
