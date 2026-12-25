"""One file per incident: what changed, who approved, what was done."""
from __future__ import annotations

import json
import time
from pathlib import Path

from .detector import CLEAN, DRIFT, LAB_DOWN, Check, fingerprint
from .events import now, write_event
from .settings import DriftGuardError, Settings

WAITING, APPROVED, NEEDS_HANDS = "waiting for approval", "approved", "needs manual work"
REPAIRED, ACCEPTED = "repaired", "accepted: the code must follow"
IN_CODE, UNDONE = "accepted: the code has it now", "accepted, then undone by a deployment"
GONE, REPLACED = "closed: the change is gone", "closed: replaced by a newer incident"
OPEN = (WAITING, APPROVED, NEEDS_HANDS)


class Incidents:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.folder = settings.data / "incidents"

    def all(self) -> list[dict]:
        return [self.read(file) for file in sorted(self.folder.glob("INC-*.json"))]

    @staticmethod
    def read(file: Path) -> dict:
        try:
            return json.loads(file.read_text("utf-8"))
        except ValueError as error:
            raise DriftGuardError(f"{file.name} is damaged. Keep the file, and move it to another folder.") from error

    def open(self) -> list[dict]:
        return [incident for incident in self.all() if incident["status"] in OPEN]

    def get(self, identity: str) -> dict:
        file = self.folder / f"{identity.upper()}.json"
        if not identity.upper().startswith("INC-") or not file.is_file() or file.parent != self.folder:
            raise DriftGuardError(f"There is no incident {identity}. See: driftguard incidents")
        return self.read(file)

    def save(self, incident: dict) -> None:
        """Write a new file, then give it the name. A crash in the middle cannot leave half an incident."""
        self.folder.mkdir(parents=True, exist_ok=True)
        file = self.folder / f"{incident['id']}.json"
        draft = file.with_suffix(".tmp")
        draft.write_text(json.dumps(incident, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        for attempt in range(20):
            try:
                draft.replace(file)
                return
            except PermissionError:  # Windows: another program is reading the file at this moment
                if attempt == 19:
                    raise
                time.sleep(0.05)

    def move(self, incident: dict, status: str, action: str, note: str, by: str = "driftguard", outcome: str = "success") -> None:
        """Change the status, and keep a trace in the incident and in the events."""
        incident["status"] = status
        self.note(incident, action, note, by, outcome)

    def note(self, incident: dict, action: str, note: str, by: str = "driftguard", outcome: str = "success") -> None:
        incident["history"].append({"at": now(), "by": by, "action": action, "note": note})
        self.save(incident)
        write_event(self.settings, action, f"{incident['id']}: {note}", outcome=outcome, user__name=by,
                    driftguard__incident=incident["id"], driftguard__status=incident["status"])

    def unresolved(self) -> list[dict]:
        """Values from before the open incidents. The detector looks at them again each time.

        All open incidents count, not only those that need manual work: when a new change replaces
        an incident, the values that a repair could not restore must not be forgotten.
        """
        return [item for incident in self.open() for item in incident["restore"]]

    def update(self, check: Check) -> tuple[dict | None, bool]:
        """Open, keep or close incidents after a check. Returns (incident, it is new)."""
        if check.status == LAB_DOWN:
            return None, False
        if check.status != DRIFT:
            for incident in self.open():
                self.move(incident, GONE, "incident-closed", "the manual change does not exist any more")
            for incident in self.all() if check.status == CLEAN else []:
                if incident["status"] == ACCEPTED:
                    self.move(incident, IN_CODE, "incident-closed", "the code and the real infrastructure are the same again")
            return None, False
        same = [incident for incident in self.open() if incident["fingerprint"] == check.fingerprint]
        if same:  # same change as before: no second alert
            incident, new = same[-1], False
            if incident["findings"] != check.findings:  # for example, the code can repair it now
                incident["findings"] = check.findings
                self.save(incident)
        else:
            numbers = [int(incident["id"][4:]) for incident in self.all()]
            incident, new = {
                "id": f"INC-{max(numbers, default=0) + 1:04d}", "status": WAITING, "severity": check.severity,
                "detected_at": check.at, "fingerprint": check.fingerprint, "findings": check.findings,
                "restore": check.restore, "ticket": {}, "approval": {}, "history": []}, True
            self.note(incident, "incident-opened", f"{len(check.findings)} manual change(s), severity {check.severity}")
        for older in self.open():  # after the new one is saved: nothing is forgotten if the program stops here
            if older["id"] != incident["id"]:
                self.move(older, REPLACED, "incident-closed", f"replaced by {incident['id']}: the changes are not the same any more")
        return incident, new

    def close_after_deployment(self) -> None:
        """After a complete deployment the lab is the code, so an old value must not come back in the next check."""
        for incident in self.open():
            self.move(incident, GONE, "incident-closed", "the lab was deployed again from the code")

    def approve(self, identity: str, by: str) -> dict:
        """A human accepts the repair of exactly these changes."""
        incident = self.get(identity)
        if incident["status"] != WAITING and not (
                incident["status"] == NEEDS_HANDS and any(finding["repairable"] for finding in incident["findings"])):
            raise DriftGuardError(f"{incident['id']} cannot be approved: its status is \"{incident['status']}\"")
        incident["approval"] = {"by": by, "at": now(), "fingerprint": fingerprint(incident["findings"])}
        self.move(incident, APPROVED, "repair-approved", f"approved by {by}", by)
        return incident
