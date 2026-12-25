"""Show why DriftGuard stores a baseline after a deployment (before and after)."""
from __future__ import annotations

import sys
from dataclasses import replace

from common import ROOT, empty_cloud, use_project_python


def main() -> int:
    from driftguard.detector import changes_in
    from driftguard.settings import load_settings
    from driftguard.terraform import Terraform

    cloud, endpoint = empty_cloud()
    folder = ROOT / "data" / "baseline-demo"
    for old in folder.glob("terraform.tfstate*") if folder.exists() else []:
        old.unlink()
    terraform = Terraform(replace(load_settings(), data=folder, endpoint=endpoint))
    terraform.apply(terraform.plan("deploy")[1])
    print("The lab was deployed on an empty emulator. Nobody changed anything by hand.\n")
    before, file = terraform.plan("baseline", "-refresh-only")
    print(f"BEFORE the baseline: terraform plan -refresh-only gives exit code {2 if before else 0}")
    for change in changes_in(terraform.show(file)["resource_drift"]) if before else []:
        print(f"    false drift: {change.address} ({change.attribute})")
    terraform.apply(file)
    after, _ = terraform.plan("baseline", "-refresh-only")
    print(f"\nAFTER the baseline:  terraform plan -refresh-only gives exit code {2 if after else 0}")
    cloud.stop()
    good = before and not after
    print("PASSED: the baseline removes the false alerts" if good else "FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
