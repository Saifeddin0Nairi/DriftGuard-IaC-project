"""Deploy the code. Nothing is written before its value was checked.

The gate scans the code first (see cli.py). Then the final plan is scanned, because Terraform has
calculated every value there. Every value but one kind: "known after apply". A resource with such
a value waits. The others are deployed first, and then Terraform knows the value.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .baseline import filled_by_aws, store_baseline
from .detector import CLEAN, DRIFT, LAB_DOWN, changes_in, same
from .events import write_event
from .incidents import ACCEPTED, UNDONE, Incidents
from .inventory import emulator_answers, real_resources, remember_emulator
from .respond import run_check
from .rules import Rules
from .scan import late_values, scan_plan
from .settings import DriftGuardError, Settings
from .terraform import Terraform

INDEX = re.compile(r'\[(?:\d+|"(?:[^"\\]|\\.)*")\]')  # aws_vpc.lab[0], module.net["a"]


class Refused(DriftGuardError):
    """The plan is not allowed. What was deployed before stays, and it was checked."""


def deploy(settings: Settings, undo_accepted: bool = False, say: Callable[[str], None] = lambda text: None) -> list[str]:
    """Deploy the code of lab/terraform. Returns what was deployed. "say" gets one line for each extra step."""
    try:
        deployed = _deploy(settings, undo_accepted, say)
    except DriftGuardError as error:
        write_event(settings, "deploy-refused" if "REFUSED" in str(error) else "deploy-failed", str(error).splitlines()[0], outcome="failure")
        raise
    if deployed:
        write_event(settings, "lab-deployed", f"{len(deployed)} resource(s) deployed", types=("creation",))
    return deployed


def _deploy(settings: Settings, undo_accepted: bool, say: Callable[[str], None]) -> list[str]:
    terraform, unfinished = Terraform(settings), settings.data / "deployment-unfinished"
    if unfinished.exists() and emulator_answers(settings):
        # The last deployment was interrupted before its baseline. Without this line, the values
        # filled in by AWS would look like manual changes, and every new deployment would be refused.
        store_baseline(terraform, filled_by_aws(settings, terraform))
    before, incident, _ = run_check(settings)
    if before.status == LAB_DOWN and not before.restarted:
        raise DriftGuardError(before.detail)
    if before.status == DRIFT:
        raise Refused("REFUSED: somebody changed the lab by hand. A deployment would overwrite that change\nwithout any "
                      f"approval. Approve the repair of {incident['id']}, or accept the change.")
    if before.status == CLEAN:
        unfinished.unlink(missing_ok=True)
        remember_emulator(settings, real_resources(settings))
        return []
    if before.restarted:  # the check made its plan for a cloud that does not exist any more
        terraform.plan("normal")
    undone = accepted_changes(settings, terraform.show(terraform.plans / "normal.tfplan"))
    if undone and not undo_accepted:
        raise Refused("REFUSED: this deployment would undo a change that a human accepted:\n" + "\n".join(
            f"    {change['id']}, kept by {change['approval']['by']}: {change['approval']['reason']}" for change in undone)
            + "\nWrite the change in the code, or run: driftguard deploy --undo-accepted")
    unfinished.write_text("see deploy.py")
    try:
        apply_checked(settings, terraform, "normal", lambda plan: refuse_unsafe(settings, plan), say=say)
    except Refused:  # finish the baseline of what was deployed before the bad value was known
        if not terraform.applied or not store_baseline(terraform, filled_by_aws(settings, terraform)):
            unfinished.unlink()
        raise
    with ThreadPoolExecutor() as pool:
        rest = pool.submit(terraform.plan, "after")
        baseline = pool.submit(terraform.plan, "baseline", "-refresh-only")
    if rest.result()[0]:
        raise DriftGuardError("The deployment is not complete: Terraform still wants to change something")
    strange = store_baseline(terraform, filled_by_aws(settings, terraform), baseline.result())
    if strange:
        raise DriftGuardError(f"{strange[0].address} ({strange[0].attribute}) changed during the deployment.\nRun: driftguard detect")
    unfinished.unlink()
    remember_emulator(settings, real_resources(settings))
    book = Incidents(settings)
    for incident in undone:
        book.move(book.get(incident["id"]), UNDONE, "accepted-change-undone", "undone by driftguard deploy --undo-accepted")
    book.close_after_deployment()
    return before.pending or sorted(terraform.resources())


def refuse_unsafe(settings: Settings, plan: dict) -> None:
    if problems := scan_plan(settings, plan):
        raise Refused("REFUSED: the final plan contains unsafe values that the code scan did not see.\n" + "\n".join(
            f"    {item['check']}  {item['resource']}: {item['reason']}" for item in problems))


def accepted_changes(settings: Settings, plan: dict) -> list[dict]:
    """Accepted incidents whose change would disappear, because the code does not contain it yet."""
    planned = {(change.address, change.attribute): change for change in changes_in(plan.get("resource_changes", []))}

    def undone(item: dict) -> bool:
        change = planned.get((item["address"], item["attribute"]))
        return change is not None and (change.kind == "created" or same(change.after, item["before"]))
    return [incident for incident in Incidents(settings).all()
            if incident["status"] == ACCEPTED and any(map(undone, incident["restore"]))]


# ---------------------------------------------------------------- one plan, checked, in as many steps as needed

def apply_checked(settings: Settings, terraform: Terraform, name: str, verify: Callable[[dict], None], *options: str,
                  say: Callable[[str], None] = lambda text: None) -> None:
    """Apply the plan "name". A resource with a value that nobody can check yet waits for the next step."""
    rules, file = Rules(settings.root / "rules" / "severity.yml"), terraform.plans / f"{name}.tfplan"
    for _ in range(10):
        plan = terraform.show(file)
        late = late_values(plan, rules)
        if not late:
            verify(plan)
            terraform.apply(file)
            return
        with ThreadPoolExecutor() as pool:  # both only read
            checking, step = pool.submit(verify, plan), pool.submit(first_step, terraform, plan, late)
            checking.result()
        if not step.result():
            raise Refused("REFUSED: DriftGuard cannot check these values before they exist:\n" + "\n".join(
                f"    {address}: {', '.join(names)}" for address, names in late.items()))
        say(f"Terraform does not know every value yet. These resources wait for the next step: {', '.join(late)}")
        terraform.apply(step.result())
        terraform.plan(name, *options)
    raise Refused("REFUSED: some values are still unknown after 10 steps")


def first_step(terraform: Terraform, plan: dict, late: dict) -> Path | None:
    """A smaller plan with everything that does not wait. It may only contain what was checked in the big one."""
    needs, waiting = terraform.needs(), {INDEX.sub("", address) for address in late}
    while more := {one for one, others in needs.items() if others & waiting} - waiting:
        waiting |= more
    planned = {entry["address"]: entry["change"] for entry in plan["resource_changes"]
               if entry.get("mode") != "data" and {"create", "update"} & set(entry["change"]["actions"])}
    ready = [address for address, change in planned.items() if INDEX.sub("", address) not in waiting and "delete" not in change["actions"]]
    if not ready:
        return None
    _, file = terraform.plan("step", *[f"-target={address}" for address in ready])
    for entry in terraform.show(file)["resource_changes"]:
        known = planned.get(entry["address"])
        if entry.get("mode") != "data" and entry["change"]["actions"] != ["no-op"] and (
                known is None or not same(entry["change"]["after"], known["after"])):
            raise Refused(f"REFUSED: {entry['address']} is not the one that was checked. Did the code change?")
    return file
