"""What follows a check: events, an incident, and an alert to the SOC."""
from __future__ import annotations

from . import detector, soar, terraform
from .baseline import back_to_old, store_baseline
from .detector import CLEAN, NOT_DEPLOYED, Check
from .events import record_alerts, record_check, record_failure
from .incidents import OPEN, REPLACED, Incidents
from .settings import DriftGuardError, Settings


def run_check(settings: Settings, alert: bool = True) -> tuple[Check, dict | None, bool]:
    """One complete check, with everything that follows. Returns (result, incident, the incident is new)."""
    unresolved = Incidents(settings).unresolved()
    try:
        result = detector.check(settings, unresolved)
        if unresolved and result.status in (CLEAN, NOT_DEPLOYED):  # somebody finished the repair by hand
            store_baseline(terraform.Terraform(settings), back_to_old(unresolved))
    except Exception as error:  # no answer is an event too: silence must not look like safety
        record_failure(settings, (str(error).splitlines() or [type(error).__name__])[0])
        raise
    return (result, *follow_up(settings, result, alert))


def follow_up(settings: Settings, result: Check, alert: bool = True) -> tuple[dict | None, bool]:
    """Write the events, open or close incidents, and send every alert that was not delivered yet."""
    record_check(settings, result)
    book = Incidents(settings)
    incident, new = book.update(result)
    if new:
        record_alerts(settings, incident)
    if alert:
        send_alerts(settings, book)
    return (book.get(incident["id"]) if incident else None), new


def send_alerts(settings: Settings, book: Incidents) -> None:
    """Also for incidents that were closed while n8n did not answer: the SOC must hear about them."""
    waiting = [incident for incident in book.all() if not incident["ticket"].get("decision") and incident["status"] != REPLACED
               and (incident["status"] in OPEN or incident["ticket"].get("error"))]
    for incident in reversed(waiting):  # the newest first
        try:
            incident["ticket"] = soar.send_alert(settings, incident)
            book.note(incident, "alert-sent", f"{incident['ticket']['engine']} decided: {incident['ticket']['decision']}")
        except DriftGuardError as error:
            if incident["ticket"].get("error") != str(error):  # say it once, not at every check
                incident["ticket"] = {"error": str(error)}
                book.note(incident, "alert-failed", str(error), outcome="failure")
            break  # the other alerts would fail for the same reason
