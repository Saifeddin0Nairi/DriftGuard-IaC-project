"""Compare the real infrastructure with the code. There are four possible answers."""
from __future__ import annotations

import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .events import now
from .inventory import emulator_answers, nothing_left, real_resources, same_emulator, unmanaged
from .rules import Change, Rules, highest
from .settings import Settings
from .terraform import Terraform

CLEAN, DRIFT, NOT_DEPLOYED, LAB_DOWN = "clean", "drift", "code not deployed", "lab not running"
EXIT_CODES = {CLEAN: 0, DRIFT: 2, NOT_DEPLOYED: 3, LAB_DOWN: 4}
EMPTY = (None, "", [], {})


@dataclass
class Check:
    status: str
    detail: str = ""
    restarted: bool = False                             # the emulator answers, but it lost everything
    findings: list[dict] = field(default_factory=list)
    pending: list[str] = field(default_factory=list)    # code that is not deployed yet
    restore: list[dict] = field(default_factory=list)   # every changed value, as it was before
    seconds: float = 0.0
    at: str = ""

    @property
    def severity(self) -> str:
        return highest(self.findings)

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.findings)


def fingerprint(findings: list[dict]) -> str:
    """Same changes, same fingerprint. An approval is valid for one fingerprint only."""
    facts = sorted(json.dumps([f["resource"], f["attribute"], f["kind"], f["after"], f.get("content")], sort_keys=True) for f in findings)
    return hashlib.sha256("\n".join(facts).encode()).hexdigest()


def normal(value):
    """One way to write each value: no difference between null and empty, or between two JSON layouts."""
    if isinstance(value, str) and value[:1] in ("{", "["):
        try:
            return normal(json.loads(value))
        except ValueError:
            return value
    if isinstance(value, dict):
        value = {key: normal(item) for key, item in value.items()}
        value = {key: item for key, item in value.items() if item is not None}
    if isinstance(value, list):
        value = [normal(item) for item in value]
    return None if value in EMPTY else value


def same(one, two) -> bool:
    return normal(one) == normal(two)


def only_filled(before, after) -> bool:
    """True when every value that existed is unchanged, and only empty places were filled."""
    before, after = normal(before), normal(after)
    if before is None or before == after:
        return True
    if isinstance(before, dict) and isinstance(after, dict):
        return all(only_filled(before.get(key), after.get(key)) for key in {*before, *after})
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        return all(map(only_filled, before, after))
    return False


OWN_NAME = {"aws_iam_role": "name", "aws_iam_user": "name", "aws_security_group": "id"}


def owner_of(kind: str, values: dict) -> str:
    """The bucket, role or group that a resource describes. aws_s3_bucket_policy belongs to its bucket."""
    names = (OWN_NAME.get(kind), "bucket", "role", "role_name", "security_group_id")
    return next((str(values[name]) for name in names if name and values.get(name)), "")


def has_true(value) -> bool:
    """Terraform marks sensitive or unknown parts with "true", at any depth."""
    if isinstance(value, (dict, list)):
        return any(map(has_true, value.values() if isinstance(value, dict) else value))
    return value is True


def changes_in(entries: list[dict]) -> list[Change]:
    """Read resource_drift, or resource_changes, of "terraform show -json"."""
    changes = []
    for entry in entries:
        change, actions = entry["change"], entry["change"]["actions"]
        if entry.get("mode") == "data" or actions == ["no-op"]:
            continue
        address, kind, before, after = entry["address"], entry["type"], change["before"] or {}, change["after"] or {}
        owner = owner_of(kind, {**after, **before})
        secret = {key for part in ("before_sensitive", "after_sensitive") if isinstance(change.get(part), dict)
                  for key, value in change[part].items() if has_true(value)}
        if "delete" in actions:
            changes.append(Change(address, kind, "*", "deleted", before, None, owner))
        elif actions == ["create"]:
            changes.append(Change(address, kind, "*", "created", None, after, owner))
        elif actions == ["forget"]:  # a "removed" block: Terraform lets it go, but it still exists
            changes.append(Change(address, kind, "*", "forgotten", before, None, owner))
        else:
            changes += [Change(address, kind, key, "changed", before.get(key), after.get(key), owner, key in secret)
                        for key in sorted({*before, *after}) if not same(before.get(key), after.get(key))]
    return changes


def find_drift(terraform: Terraform) -> list[Change]:
    """Refresh-only plan: what changed outside Terraform."""
    changed, file = terraform.plan("refresh", "-refresh-only")
    return changes_in(terraform.show(file).get("resource_drift", [])) if changed else []


def find_work(terraform: Terraform) -> list[Change]:
    """Normal plan: what Terraform would do now. Without drift, this is code not deployed yet."""
    changed, file = terraform.plan("normal")
    return changes_in(terraform.show(file).get("resource_changes", [])) if changed else []


def with_unresolved(drift: list[Change], state: dict[str, dict], unresolved: list[dict], work: list[Change] = ()) -> list[Change]:
    """Add the changes that a repair could not undo, and drop them once they are really undone.

    During a repair Terraform saves the current values in its state. If it has no code for a
    setting, it then believes that the bad value is normal. DriftGuard compares with the value
    from before the incident, so the change cannot disappear like this. The same for a deleted
    resource: after a repair that failed, Terraform does not remember it any more.
    """
    old = {(item["address"], item["attribute"]): item for item in unresolved if item["attribute"] != "*"}
    result = [change for change in drift if (change.address, change.attribute) not in old]
    values = {(change.address, change.attribute): change.after for change in drift}
    for key, item in old.items():
        if item["address"] in state:
            current = values.get(key, state[item["address"]]["values"].get(item["attribute"]))
            if not same(current, item["before"]):
                result.append(Change(item["address"], item["type"], item["attribute"], "changed", item["before"], current,
                                     owner_of(item["type"], state[item["address"]]["values"])))
    missing = {change.address for change in work if change.kind == "created"} - {change.address for change in drift}
    return result + [Change(item["address"], item["type"], "*", "deleted", item["before"], None, owner_of(item["type"], item["before"]))
                     for item in unresolved if item["attribute"] == "*" and item["address"] in missing]


def check(settings: Settings, unresolved: list[dict] = ()) -> Check:
    """One complete check of the lab."""
    started, at = time.perf_counter(), now()

    def answer(status: str, detail: str = "", **more) -> Check:
        return Check(status, detail, seconds=round(time.perf_counter() - started, 1), at=at, **more)

    terraform = Terraform(settings)
    if not emulator_answers(settings):
        return answer(LAB_DOWN, f"Nothing answers on {settings.endpoint}. Start it with: driftguard lab up")
    state = terraform.resources()
    real = real_resources(settings, state)
    if nothing_left(state, real) and not same_emulator(settings, real):
        return answer(LAB_DOWN, "The emulator restarted and is empty. Deploy again with: driftguard deploy", restarted=True)

    terraform.init()
    with ThreadPoolExecutor() as pool:  # both plans only read, so they can run at the same time
        drift_job, work_job = pool.submit(find_drift, terraform), pool.submit(find_work, terraform)
        drift, work = drift_job.result(), work_job.result()
    drift = with_unresolved(drift, state, list(unresolved), work)
    manual = drift + unmanaged(state, real)

    rules = Rules(settings.root / "rules" / "severity.yml")
    findings = rules.findings(manual)
    for finding in findings:
        finding["repairable"] = _repairable(finding, work, rules)
    pending = sorted({change.address for change in work} - {change.address for change in drift})
    restore = [{"address": change.address, "type": change.type, "attribute": change.attribute, "before": change.before,
                "after": change.after} for change in drift]
    if findings:
        interrupted = (settings.data / "deployment-unfinished").exists()
        return answer(DRIFT, "The last deployment was interrupted, so some changes can be false alerts. "
                      "Finish it with: driftguard deploy" if interrupted else "",
                      findings=findings, pending=pending, restore=restore)
    if pending:
        return answer(NOT_DEPLOYED, "The code and the lab are different. The code is new, or an accepted change is not "
                      "written in the code yet.", pending=pending)
    return answer(CLEAN)


def _repairable(finding: dict, work: list[Change], rules: Rules) -> bool:
    """Can Terraform put this back? Not when the code says nothing about the setting."""
    sources = rules.echoes.get(f"{finding['resource'].split('.')[0]}.{finding['attribute']}", [])
    return any(change.type in sources or (change.address, change.attribute) == (finding["resource"], finding["attribute"])
               for change in work)
