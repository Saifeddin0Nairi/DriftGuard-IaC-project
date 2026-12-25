"""Prove that the gate finds a leaked key, without ever storing one in the repository.

It copies the safe lab in a temporary folder, writes a random AWS-style key in the copy,
scans the copy, and deletes everything. The key is random: it opens nothing.
"""
from __future__ import annotations

import secrets
import shutil
import string
import subprocess
import sys
import tempfile
from pathlib import Path

from common import ROOT, use_project_python


def main() -> int:
    key_id = "AKIA" + "".join(secrets.choice(string.ascii_uppercase + "234567") for _ in range(16))
    key = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(40))
    parent = ROOT / "data" / "tmp"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent, prefix="leak-") as folder:
        copy = Path(folder) / "lab"
        shutil.copytree(ROOT / "lab", copy, ignore=shutil.ignore_patterns(".terraform*"))
        with (copy / "terraform" / "providers.tf").open("a", encoding="utf-8") as code:
            code.write(f'\nlocals {{\n  aws_access_key_id     = "{key_id}"\n  aws_secret_access_key = "{key}"\n}}\n')
        print("A random key was written in a temporary copy of the safe lab.\n", flush=True)
        code = subprocess.run(["driftguard", "scan", str(copy)]).returncode
    for report in (ROOT / "data" / "reports").glob("scan-data-tmp-leak-*"):
        report.unlink()
    print(f"The temporary copy is deleted: {not Path(folder).exists()}")
    return code


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
