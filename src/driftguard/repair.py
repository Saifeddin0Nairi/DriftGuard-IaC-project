"""Deploy the code, and put it back after an approved incident.

Nothing here runs without a check first:
  deploy   the gate must pass for the code and for the final plan, and there must be no manual
           change to hide or overwrite
  repair   a human must have approved exactly the changes that exist now
  accept   a human keeps exactly the changes that exist now, and gives a reason
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .detector import CLEAN, DRIFT, EMPTY, LAB_DOWN, changes_in, check, fingerprint, only_filled, same
from .events import now, write_event
from .inventory import emulator_answers, real_resources, remember_emulator
from .incidents import ACCEPTED, APPROVED, NEEDS_HANDS, REPAIRED, WAITING, Incidents
from .rules import Change, Rules
from .scan import scan_plan
from .settings import DriftGuardError, Settings
from .terraform import Terraform


def back_to_old(restore: list[dict]):
    """A difference is normal when it brings back the value from before the incident."""
    old = {(item["address"], item["attribute"]): item["before"] for item in restore}
    return lambda change: (change.address, change.attribute) in old and same(
        change.after, old[change.address, change.attribute])


def store_baseline(terraform: Terraform, expected, planned: tuple[bool, Path] | None = None) -> list[Change]:
    """AWS fills in some values after a deployment. Save them, or they look like drift.

    "expected" decides which differences are normal. If there is any other difference, nothing
    is saved: saving it would hide a manual change. The plan that was checked is the plan that
    is applied.
    """
    changed, file = planned or terraform.plan("baseline", "-refresh-only")
    if not changed:
        return []
    strange = [change for change in changes_in(terraform.show(file)["resource_drift"]) if not expected(change)]
    if not strange:
        terraform.apply(file)
    return strange


def filled_by_aws(settings: Settings):
    """After a deployment, only the differences listed in severity.yml are normal."""
    rules = Rules(settings.root / "rules" / "severity.yml")

    def expected(change: Change) -> bool:
        name = f"{change.type}.{change.attribute}"
        return change.kind == "changed" and name in rules.filled_by_aws and (
            name in rules.echoes or only_filled(change.before, change.after))
    return expected


def deploy(settings: Settings) -> list[str]:
    """Deploy the code of lab/terraform. Returns what was deployed. The gate runs before (see cli.py)."""
    incidents, terraform = Incidents(settings), Terraform(settings)
    unfinished = settings.data / "deployment-unfinished"
    if unfinished.exists() and emulator_answers(settings):
        # The last deployment was interrupted before its baseline. Without this line, the values
        # filled in by AWS would look like manual changes, and every new deployment would be refused.
        store_baseline(terraform, filled_by_aws(settings))
    before = check(settings, incidents.unresolved())
    if before.status == LAB_DOWN and not before.restarted:
        raise DriftGuardError(before.detail)
    if before.status == DRIFT:
        raise DriftGuardError(
            "REFUSED: somebody changed the lab by hand. A deployment would overwrite that change without "
            "any approval.\nRun first: driftguard detect. Then approve the repair, or accept the change.")
    if before.status == CLEAN:
        unfinished.unlink(missing_ok=True)
        return []
    plan = terraform.plans / "normal.tfplan"  # the check has just made this plan
    if before.restarted:  # make a new one for an empty cloud
        terraform.plan("normal")
    if hidden := scan_plan(settings, terraform.show(plan)):
        raise DriftGuardError("REFUSED: the final plan contains unsafe values that the code scan did not see.\n" + "\n".join(
            f"    {item['check']}  {item['resource']}: {item['reason']}" for item in hidden))
    unfinished.write_text("see deploy() in repair.py")
    terraform.apply(plan)  # exactly what was scanned
    with ThreadPoolExecutor() as pool:
        rest = pool.submit(terraform.plan, "after")
        baseline = pool.submit(terraform.plan, "baseline", "-refresh-only")
    if rest.result()[0]:
        raise DriftGuardError("The deployment is not complete: Terraform still wants to change something")
    strange = store_baseline(terraform, filled_by_aws(settings), baseline.result())
    if strange:
        raise DriftGuardError(f"{strange[0].address} changed during the deployment. Run: driftguard detect")
    unfinished.unlink()
    remember_emulator(settings, real_resources(settings))
    deployed = before.pending or sorted(terraform.resources())
    write_event(settings, "lab-deployed", f"{len(deployed)} resource(s) deployed", types=("creation",))
    return deployed


def repair(settings: Settings, identity: str) -> dict:
    """Restore the code version of an approved incident. Returns the updated incident."""
    incidents = Incidents(settings)
    incident = incidents.get(identity)
    if incident["status"] != APPROVED or incident["approval"].get("fingerprint") != fingerprint(incident["findings"]):
        incidents.note(incident, "repair-refused", f"no valid approval, status is \"{incident['status']}\"", outcome="failure")
        raise DriftGuardError(f"REFUSED: {incident['id']} is not approved. Nothing was changed.\n"
                              f"A human must run first: driftguard approve {incident['id']}")
    terraform = Terraform(settings)
    targets = sorted({item["address"] for item in incident["restore"]})
    with ThreadPoolExecutor() as pool:  # look again at the lab, and prepare the plan at the same time
        checking = pool.submit(check, settings, incidents.unresolved())
        planning = pool.submit(terraform.plan, "repair", *[f"-target={address}" for address in targets]) if targets else None
    current = checking.result()
    if current.status != DRIFT:
        incidents.update(current)
        raise DriftGuardError(f"There is nothing to repair now: {current.status}. {current.detail}")
    if current.fingerprint != incident["approval"]["fingerprint"]:
        incidents.note(incident, "repair-refused", "the real changes are not the approved ones", outcome="failure")
        raise DriftGuardError("REFUSED: the lab changed again after the approval. Nothing was changed.\n"
                              "Run driftguard detect and approve the new incident.")

    old = {(item["address"], item["attribute"]): item["before"] for item in incident["restore"]}
    if any(finding["repairable"] for finding in incident["findings"]):
        _, file = planning.result()
        refuse_surprises(changes_in(terraform.show(file).get("resource_changes", [])), old)
        terraform.apply(file)
        store_baseline(terraform, back_to_old(incident["restore"]))

    left = check(settings, incident["restore"]).findings
    if left:  # Terraform cannot undo everything: say it, and keep the incident open
        incident["findings"], incident["fingerprint"] = left, fingerprint(left)
        names = ", ".join(f"{finding['resource']} ({finding['attribute']})" for finding in left)
        incidents.move(incident, NEEDS_HANDS, "repair-incomplete", f"Terraform cannot restore: {names}", outcome="failure")
    else:
        incidents.move(incident, REPAIRED, "incident-repaired", "Terraform restored the version of the code")
    return incident


def accept(settings: Settings, identity: str, by: str, reason: str) -> dict:
    """A human decides to keep a manual change. It becomes the new normal state, and the code must follow."""
    incidents = Incidents(settings)
    incident = incidents.get(identity)
    if incident["status"] not in (WAITING, NEEDS_HANDS):
        raise DriftGuardError(f"{incident['id']} cannot be accepted: its status is \"{incident['status']}\"")
    unknown = [finding["resource"] for finding in incident["findings"] if finding["kind"] == "unmanaged"]
    if unknown:
        raise DriftGuardError(f"REFUSED: {unknown[0]} is not in the code. Import it with \"terraform import\", or delete it.")
    terraform = Terraform(settings)
    current = check(settings, incidents.unresolved())
    if current.fingerprint != incident["fingerprint"]:
        raise DriftGuardError("REFUSED: the lab is not the one of this incident any more. Run: driftguard detect")
    seen = {(item["address"], item["attribute"]) for item in incident["restore"]}
    if store_baseline(terraform, lambda change: (change.address, change.attribute) in seen):
        raise DriftGuardError("REFUSED: something else changed at the same time. Run: driftguard detect")
    incident["approval"] = {"by": by, "at": now(), "decision": "accepted", "reason": reason}
    incidents.move(incident, ACCEPTED, "change-accepted", f"kept by {by}: {reason}", by)
    return incident


def refuse_surprises(plan: list[Change], old: dict) -> None:
    """The repair may only bring back the old values. Anything else needs a normal deployment."""
    for change in plan:
        key = (change.address, change.attribute)
        if change.kind == "deleted":
            raise DriftGuardError(f"REFUSED: the repair would delete {change.address}")
        if key not in old:
            raise DriftGuardError(f"REFUSED: the repair would also change {change.address} ({change.attribute}), "
                                  "which nobody approved")
        if change.kind == "created":
            wrong = [name for name, value in change.after.items()
                     if value not in EMPTY and name in old[key] and not same(value, old[key][name])]
        else:
            wrong = [] if same(change.after, old[key]) else [change.attribute]
        if wrong:
            raise DriftGuardError(f"REFUSED: the code of {change.address} changed since the last deployment "
                                  f"({', '.join(wrong)}). Deploy it separately.")
