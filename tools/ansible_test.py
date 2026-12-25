"""Test the Ansible playbook in a throwaway Linux container: lint it, run it, run it again.

ansible-lint does not support native Windows, so Docker is needed. The container is deleted
at the end. The second run must change nothing: this is what "idempotent" means.
"""
from __future__ import annotations

import subprocess
import sys

from common import ROOT, use_project_python

IMAGE = "python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f"
STEPS = r"""
set -e
export PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1 ANSIBLE_NOCOLOR=1 NO_COLOR=1 PYTHONWARNINGS=ignore
pip install -q --require-hashes -r /requirements/ansible.lock
mkdir /work && cp /playbook/hardening.yml /work && cd /work
printf '[lab]\nserver1 ansible_connection=local ansible_python_interpreter=/usr/local/bin/python\n' > hosts
ansible-lint --offline --profile production hardening.yml > lint.txt 2>&1 & lint=$!   # at the same time as the run
ansible-playbook -i hosts hardening.yml > first.txt || { cat first.txt; exit 1; }
wait $lint || { cat lint.txt; exit 1; }
echo "1. ansible-lint, profile production"
grep -E 'Passed|Failed' lint.txt
echo; echo "2. First run on a new Debian server"
grep -E '^(TASK|RUNNING|changed|ok|fatal|server1)' first.txt | sed -E 's/ \*+$//'
echo; echo "3. Second run: nothing should change"
ansible-playbook -i hosts hardening.yml > second.txt || { cat second.txt; exit 1; }
grep -E '^server1' second.txt
grep -qE '^server1 .*changed=0 ' second.txt
echo; echo "4. What the SSH server really uses now"
mkdir -p /run/sshd && /usr/sbin/sshd -T | grep -E '^(permitrootlogin|passwordauthentication|x11forwarding|maxauthtries) '
echo; echo "PASSED: the playbook is clean, it works, and the second run changes nothing"
"""


def main() -> int:
    return subprocess.run(["docker", "run", "--rm", "--name", "driftguard-ansible-test",
                           "-v", f"{ROOT / 'lab' / 'ansible'}:/playbook:ro",
                           "-v", f"{ROOT / 'requirements'}:/requirements:ro",  # the exact versions, with their hashes
                           "-v", "driftguard-pip-cache:/root/.cache/pip",  # downloads are kept for the next run
                           IMAGE, "bash", "-c", STEPS]).returncode


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
