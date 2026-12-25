"""One file per incident: what changed, who approved, what was done."""
from __future__ import annotations

import json

from .detector import DRIFT, LAB_DOWN, Check, fingerprint
from .events import now, write_event
from .settings import DriftGuardError, Settings

WAITING, APPROVED, NEEDS_HANDS = "waiting for approval", "approved", "needs manual work"
REPAIRED, ACCEPTED = "repaired", "accepted: the code must follow"
GONE, REPLACED = "closed: the change is gone", "closed: replaced by a newer incident"
OPEN = (WAITING, APPROVED, NEEDS_HANDS)


class Incidents:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.folder = settings.data / "incidents"

    def all(self) -> list[dict]:
        return [json.loads(file.read_text("utf-8")) for file in sorted(self.folder.glob("INC-*.json"))]

    def open(self) -> list[dict]:
        return [incident for incident in self.all() if incident["status"] in OPEN]

    def get(self, identity: str) -> dict:
        file = self.folder / f"{identity.upper()}.json"
        if not identity.upper().startswith("INC-") or not file.is_file() or file.parent != self.folder:
            raise DriftGuardError(f"There is no incident {identity}. See: driftguard incidents")
        return json.loads(file.read_text("utf-8"))

    def save(self, incident: dict) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        file = self.folder / f"{incident['id']}.json"
        file.write_text(json.dumps(incident, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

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
                self.move(incident, GONE, "incident-closed", "the real infrastructure matches the code again")
            return None, False
        for incident in self.open():
            if incident["fingerprint"] == check.fingerprint:
                return incident, False  # same change as before: no second alert
        numbers = [int(incident["id"][4:]) for incident in self.all()]
        incident = {
            "id": f"INC-{max(numbers, default=0) + 1:04d}", "status": WAITING, "severity": check.severity,
            "detected_at": check.at, "fingerprint": check.fingerprint, "findings": check.findings,
            "restore": check.restore, "ticket": {}, "approval": {}, "history": []}
        for older in self.open():
            self.move(older, REPLACED, "incident-closed", f"replaced by {incident['id']}: the changes are not the same any more")
        self.note(incident, "incident-opened", f"{len(check.findings)} manual change(s), severity {check.severity}")
        return incident, True

    def approve(self, identity: str, by: str) -> dict:
        """A human accepts the repair of exactly these changes."""
        incident = self.get(identity)
        if incident["status"] != WAITING:
            raise DriftGuardError(f"{incident['id']} cannot be approved: its status is \"{incident['status']}\"")
        incident["approval"] = {"by": by, "at": now(), "fingerprint": fingerprint(incident["findings"])}
        self.move(incident, APPROVED, "repair-approved", f"approved by {by}", by)
        return incident
