"""Run the steps of the GitHub workflows in a local Ubuntu container.

GitHub has not run these workflows yet. This test is the next best thing: it reads the "run"
steps of .github/workflows/*.yml and runs them, in the same order, on the same version of
Ubuntu, in a fresh clone of the last commit. The "uses" steps (checkout, upload) are skipped.

    python tools/workflow_test.py gate.yml drift.yml
"""
from __future__ import annotations

import subprocess
import sys

import common
from common import ROOT

IMAGE = "ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
PREPARE = """set -e
export DEBIAN_FRONTEND=noninteractive
(apt-get -qq update && apt-get -qq install -y git python3 python3-venv ca-certificates) >/dev/null 2>&1
git config --global --add safe.directory '*'
git clone -q /source /tmp/clone && cp -r /tmp/clone/. /work && cd /work
"""


def steps(name: str) -> list[tuple[str, str]]:
    import yaml

    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text("utf-8"))
    return [(step["name"], step["run"]) for job in workflow["jobs"].values() for step in job["steps"] if "run" in step]


def main() -> int:
    lint = subprocess.run(["actionlint", "-verbose"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    good = lint.returncode == 0
    print(f"actionlint on .github/workflows: {'no error' if good else lint.stdout.strip()}\n", flush=True)
    for name in sys.argv[1:] or ["gate.yml", "drift.yml"]:
        script = [PREPARE, f"echo '{name}: the run steps on '$(. /etc/os-release; echo $PRETTY_NAME)', commit '$(git rev-parse --short HEAD)"]
        for number, (title, command) in enumerate(steps(name), 1):
            script.append(f"start=$(date +%s)\nif bash -e -o pipefail <<'STEP' >/tmp/step.log 2>&1\n{command}\nSTEP\n"
                          f"then echo \"{number}. {title:<36}OK      $(( $(date +%s) - start )) s\"\n"
                          f"else echo \"{number}. {title:<36}FAILED\"; tail -30 /tmp/step.log; exit 1; fi")
        done = subprocess.run(
            ["docker", "run", "--rm", "-i", "--name", f"driftguard-workflow-{name.split('.')[0]}", "-e", "PYTHONUTF8=1",
             "-v", f"{ROOT}:/source:ro", "-v", f"driftguard-linux-{name.split('.')[0]}:/work/.tools", "-w", "/work", IMAGE, "bash"],
            input="\n".join(script).encode(), capture_output=True)  # bytes: Windows must not change the line ends
        print(done.stdout.decode("utf-8", "replace").strip(), flush=True)
        if done.returncode != 0:
            print(done.stderr.decode("utf-8", "replace").strip()[-600:])
            good = False
        print(f"{name}: {'PASSED' if done.returncode == 0 else 'FAILED'}\n", flush=True)
    return 0 if good else 1


if __name__ == "__main__":
    common.use_project_python()
    sys.exit(main())
