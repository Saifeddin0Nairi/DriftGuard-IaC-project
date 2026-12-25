"""Playbooks that Checkov skips without a word. DriftGuard must judge them, or say that it cannot."""
import pytest

from driftguard.ansible_code import findings
from driftguard.settings import ScanError

UNSAFE = """      ansible.builtin.get_url:
        url: http://example.com/agent.sh
        dest: /opt/agent.sh
        validate_certs: false
"""
BOTH = ["DG-ANS-01", "DG-ANS-02"]


def checks(tmp_path, text, name="site.yml"):
    (tmp_path / name).write_text(text, "utf-8")
    return [item["check"] for item in findings(tmp_path)]


@pytest.mark.parametrize("where", ["tasks", "pre_tasks", "post_tasks", "handlers"])
@pytest.mark.parametrize("name", ["    - name: Agent\n", "    -\n"])
def test_every_place_of_a_task(tmp_path, where, name):
    assert checks(tmp_path, f"---\n- hosts: all\n  {where}:\n{name}{UNSAFE}") == BOTH


@pytest.mark.parametrize("value", ["!vault |\n      $ANSIBLE_VAULT;1.1;AES256\n      6231", '!unsafe "{{ x }}"', "!any [1, 2]", "!any {a: 1}"])
def test_an_encrypted_value_does_not_hide_the_play(tmp_path, value):
    assert checks(tmp_path, f"- hosts: all\n  vars:\n    token: {value}\n  tasks:\n    - name: Agent\n{UNSAFE}") == BOTH


@pytest.mark.parametrize("task, wanted", [
    ("get_url: url=http://example.com/a dest=/x validate_certs=no", BOTH),
    ("get_url: url='http://example.com/a b", ["DG-ANS-01"]),
    ("action: get_url url=http://example.com/a", ["DG-ANS-01"]),
    ("local_action: {module: ansible.builtin.get_url, url: 'http://example.com/a'}", ["DG-ANS-01"]),
    ("{get_url: url=https://example.com/a, args: {validate_certs: 'No'}}", ["DG-ANS-02"]),
    ("{block: [{name: x, rescue: [{uri: {url: 'http://example.com'}}]}]}", ["DG-ANS-01"]),
    ("apt: {deb: 'http://example.com/a.deb'}", ["DG-ANS-01"]),
    ("apt: {name: x, allow_unauthenticated: 'yes'}", ["DG-ANS-03"]),
    ("apt: {name: x, force: true}", ["DG-ANS-03"]),
    ("dnf: {name: ['http://example.com/a.rpm', b], disable_gpg_check: true}", ["DG-ANS-01", "DG-ANS-03"]),
    ("yum_repository: {name: x, baseurl: 'https://example.com', gpgcheck: false}", ["DG-ANS-03"]),
    ("get_url: {url: 'https://example.com/a', force: true}", []),
    ("get_url: {url: 'https://example.com/a', validate_certs: true}", []),
    ("copy: {content: 'http://example.com', dest: /x}", []),
    ("apt: [a, b]", []),
])
def test_all_forms_of_a_task(tmp_path, task, wanted):
    assert checks(tmp_path, f"- {task}\n") == wanted


def test_defaults_of_a_module_and_a_second_document(tmp_path):
    assert checks(tmp_path, "---\n- hosts: a\n---\n- hosts: all\n  module_defaults:\n    get_url:\n      validate_certs: false\n") == ["DG-ANS-02"]


def test_a_playbook_that_contains_itself(tmp_path):
    """Before this test: no end, or a crash. The unsafe task in it is found once."""
    text = f"- &play\n  hosts: all\n  again: [*play, *play]\n  tasks:\n    - name: Agent\n{UNSAFE}"
    assert checks(tmp_path, text) == BOTH


def test_the_place_is_shown(tmp_path):
    (tmp_path / "roles").mkdir()
    (tmp_path / "roles" / "main.yaml").write_text(f"- name: Agent\n  tasks:\n    - name: Get it\n{UNSAFE}")
    first = findings(tmp_path)[0]
    assert (first["file"], first["line"], first["resource"]) == ("roles/main.yaml", 3, "get_url: Get it")


def test_an_encrypted_file_is_reported(tmp_path):
    assert checks(tmp_path, "$ANSIBLE_VAULT;1.1;AES256\n6231\n") == ["DG-ANS-00"]


@pytest.mark.parametrize("text", ["- a: [", "a: b: c", "\t- x", "- x\n y: 1"])
def test_wrong_yaml_is_an_error(tmp_path, text):
    with pytest.raises(ScanError, match="cannot read site.yml"):
        checks(tmp_path, text)
