"""Put the code version back, or keep a manual change. Only a human can decide it.

  repair   a human must have approved exactly the changes that exist now
  accept   a human keeps exactly the changes that exist now, and gives a reason
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from .baseline import back_to_old, filled_by_aws, store_baseline
from .deploy import apply_checked
from .detector import CLEAN, DRIFT, EMPTY, LAB_DOWN, changes_in, check, fingerprint, only_filled, same
from .events import now
from .incidents import ACCEPTED, APPROVED, NEEDS_HANDS, REPAIRED, WAITING, Incidents
from .respond import follow_up
from .rules import Change
from .settings import DriftGuardError, Settings
from .terraform import Terraform


def repair(settings: Settings, identity: str) -> dict:
    """Restore the code version of an approved incident. Returns the updated incident."""
    incidents = Incidents(settings)
    incident = incidents.get(identity)
    try:
        return _repair(settings, incidents, incident)
    except DriftGuardError as error:
        action = "repair-refused" if "REFUSED" in str(error) else "repair-failed"
        incidents.note(incidents.get(identity), action, str(error).splitlines()[0], outcome="failure")
        raise


def _repair(settings: Settings, incidents: Incidents, incident: dict) -> dict:
    if incident["status"] != APPROVED or incident["approval"].get("fingerprint") != fingerprint(incident["findings"]):
        raise DriftGuardError(f"REFUSED: {incident['id']} is not approved, its status is \"{incident['status']}\". Nothing was changed.\n"
                              f"A human must run first: driftguard approve {incident['id']}")
    terraform = Terraform(settings)
    targets = [f"-target={address}" for address in sorted({item["address"] for item in incident["restore"]})]
    with ThreadPoolExecutor() as pool:  # look again at the lab, and prepare the plan at the same time
        checking = pool.submit(check, settings, incidents.unresolved())
        planning = pool.submit(terraform.plan, "repair", *targets) if targets else None
    current = checking.result()
    if current.status != DRIFT or current.fingerprint != incident["approval"]["fingerprint"]:
        newer, _ = follow_up(settings, current)  # the check is a normal one: it closes this incident, or opens a new one
        if newer:
            raise DriftGuardError("REFUSED: the lab changed again after the approval. Nothing was changed.\n"
                                  f"Read the new incident: driftguard incidents {newer['id']}")
        raise DriftGuardError(f"There is nothing to repair now: {current.status}. {current.detail}".strip())

    old = {(item["address"], item["attribute"]): item["before"] for item in incident["restore"]}
    if any(finding["repairable"] for finding in incident["findings"]):
        planning.result()
        apply_checked(settings, terraform, "repair",
                      lambda plan: refuse_surprises(changes_in(plan.get("resource_changes", [])), old), *targets)
        back, made_again = back_to_old(incident["restore"]), any(attribute == "*" for _, attribute in old)
        filled = filled_by_aws(settings, terraform)
        store_baseline(terraform, lambda change: back(change) or (made_again and filled(change)))
    return close(settings, incidents, incident)


def close(settings: Settings, incidents: Incidents, incident: dict) -> dict:
    """Look at the lab one last time. Without an answer, the incident stays open."""
    last = check(settings, incident["restore"])
    if last.status == LAB_DOWN:
        raise DriftGuardError("NOT VERIFIED: the repair was applied, but the lab does not answer any more.\n"
                              "The incident stays open. When the lab answers, run: driftguard detect")
    by_hand = {(finding["resource"], finding["attribute"]): finding["after"] for finding in incident["findings"] if not finding["repairable"]}
    left = [finding for finding in last.findings if (finding["resource"], finding["attribute"]) in by_hand
            and same(finding["after"], by_hand[finding["resource"], finding["attribute"]])]
    if left:  # Terraform cannot undo everything: say it, and keep the incident open
        incident["findings"], incident["fingerprint"] = left, fingerprint(left)
        names = ", ".join(f"{finding['resource']} ({finding['attribute']})" for finding in left)
        incidents.move(incident, NEEDS_HANDS, "repair-incomplete", f"Terraform cannot restore: {names}", outcome="failure")
    else:
        incidents.move(incident, REPAIRED, "incident-repaired", "Terraform restored the version of the code"
                       + ("" if last.status == CLEAN else ", but the lab is not clean"))
    if len(last.findings) > len(left):  # somebody was faster: this needs its own alert and its own approval
        newer, _ = follow_up(settings, last)
        incident = incidents.get(incident["id"])
        incidents.note(incident, "new-change-found", f"another change was made during the repair: {newer['id']}", outcome="failure")
    return incident


def accept(settings: Settings, identity: str, by: str, reason: str) -> dict:
    """A human decides to keep a manual change. It becomes the new normal state, and the code must follow."""
    incidents = Incidents(settings)
    incident = incidents.get(identity)
    if incident["status"] not in (WAITING, NEEDS_HANDS):
        raise DriftGuardError(f"{incident['id']} cannot be accepted: its status is \"{incident['status']}\"")
    unknown = [finding["resource"] for finding in incident["findings"] if finding["kind"] == "unmanaged"]
    if unknown:
        raise DriftGuardError(f"REFUSED: {unknown[0]} is not in the code.\nImport it with \"terraform import\", or delete it.")
    terraform = Terraform(settings)
    current = check(settings, incidents.unresolved())
    if current.fingerprint != incident["fingerprint"]:
        raise DriftGuardError("REFUSED: the lab is not the one of this incident any more. Run: driftguard detect")
    seen = {(item["address"], item["attribute"]): item.get("after") for item in current.restore}
    if store_baseline(terraform, lambda change: (change.address, change.attribute) in seen and same(
            change.after, seen[change.address, change.attribute])):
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
            raise DriftGuardError(f"REFUSED: the repair would also change {change.address} ({change.attribute}),\nwhich nobody approved")
        if change.kind == "created":  # the old version also has values that AWS filled in
            wrong = [name for name, value in change.after.items()
                     if value not in EMPTY and name in old[key] and not only_filled(value, old[key][name])]
        else:
            wrong = [] if same(change.after, old[key]) else [change.attribute]
        if wrong:
            raise DriftGuardError(f"REFUSED: the code of {change.address} changed since the last deployment\n"
                                  f"({', '.join(wrong)}). Deploy it separately.")
