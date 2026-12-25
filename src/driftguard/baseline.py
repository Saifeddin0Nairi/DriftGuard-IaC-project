"""The baseline: the state that DriftGuard calls normal. A manual change must never slip into it."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from .detector import changes_in, only_filled, owner_of, same
from .rules import Change, Rules
from .settings import Settings
from .terraform import Terraform


def back_to_old(restore: list[dict]) -> Callable[[Change], bool]:
    """A difference is normal when it brings back the value from before the incident."""
    old = {(item["address"], item["attribute"]): item["before"] for item in restore}
    return lambda change: (change.address, change.attribute) in old and same(
        change.after, old[change.address, change.attribute])


def filled_by_aws(settings: Settings, terraform: Terraform) -> Callable[[Change], bool]:
    """What is normal just after something was created.

    AWS fills in an empty place, or the bucket shows what another resource of the code says about
    it (an echo). An echo without its source, or with a critical value, was made by somebody.
    """
    rules = Rules(settings.root / "rules" / "severity.yml")
    in_code = {(item["type"], owner_of(item["type"], item["values"])) for item in terraform.resources().values()}

    def expected(change: Change) -> bool:
        name = f"{change.type}.{change.attribute}"
        if change.kind != "changed" or rules.judge(change)["severity"] == "critical":
            return False
        echo = any((source, change.owner) in in_code for source in rules.echoes.get(name, []))
        return echo or (name in rules.filled_by_aws and only_filled(change.before, change.after))
    return expected


def store_baseline(terraform: Terraform, expected: Callable[[Change], bool],
                   planned: tuple[bool, Path] | None = None) -> list[Change]:
    """AWS fills in some values after a deployment. Save them, or they look like drift.

    "expected" decides which differences are normal. If there is any other difference, nothing
    is saved: saving it would hide a manual change. The plan that was checked is the plan that
    is applied.
    """
    changed, file = planned or terraform.plan("baseline", "-refresh-only")
    if not changed:
        return []
    strange = [change for change in changes_in(terraform.show(file).get("resource_drift", [])) if not expected(change)]
    if not strange:
        terraform.apply(file)
    return strange
