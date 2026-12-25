"""Start again from zero: stop the emulator, delete the Terraform state, the incidents and the events.

Only the folder data/ of this project and the Moto container of this project are touched.
"""
from __future__ import annotations

import shutil
import sys

from common import use_project_python


def main() -> int:
    from driftguard import lab
    from driftguard.settings import load_settings

    settings = load_settings()
    print(lab.down(settings))
    for name in ("terraform.tfstate", "terraform.tfstate.backup", "events.jsonl", "incidents", "plans", "deployment-unfinished", "emulator-id"):
        path = settings.data / name
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
    print("The state, the incidents and the events of the lab are deleted.")
    return 0


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
