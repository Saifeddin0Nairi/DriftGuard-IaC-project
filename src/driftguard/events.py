"""Every check, alert and decision goes in data/events.jsonl, with the field names of ECS.

ECS is the Elastic Common Schema, so a SOC can load the file in Elasticsearch without any
translation. Fields that ECS does not have are under "driftguard.".
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .settings import Settings

ECS_VERSION = "9.6.0"
RISK = {"low": 21, "medium": 47, "high": 73, "critical": 99}  # default risk scores of Elastic Security


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def events_file(settings: Settings) -> Path:
    return settings.data / "events.jsonl"


def write_event(settings: Settings, action: str, message: str, kind: str = "event", types: tuple = ("info",),
                outcome: str = "success", at: str | None = None, **fields) -> dict:
    """Add one line to the file. In the extra fields, "__" stands for "." (rule__id = rule.id)."""
    event = {
        "@timestamp": at or now(),
        "ecs.version": ECS_VERSION,
        "event.id": uuid.uuid4().hex,
        "event.kind": kind,
        "event.category": ["configuration"],
        "event.type": list(types),
        "event.action": action,
        "event.outcome": outcome,
        "event.module": "driftguard",
        "event.dataset": "driftguard.events",
        "message": message,
        "observer.product": "DriftGuard",
        "observer.version": __version__,
        "cloud.provider": "aws",
        "cloud.region": settings.region,
        **{name.replace("__", "."): value for name, value in fields.items() if value not in (None, "")},
    }
    path = events_file(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as file:
        file.write(json.dumps(event, ensure_ascii=False) + "\n")
    return event


def read_events(settings: Settings) -> list[dict]:
    path = events_file(settings)
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line] if path.exists() else []


def record_check(settings: Settings, check) -> None:
    """The result of one check, also when it is clean: silence must not look like safety."""
    write_event(settings, "drift-check", f"Check finished: {check.status}", kind="state", at=check.at,
                event__duration=int(check.seconds * 1e9), driftguard__status=check.status,
                driftguard__findings=len(check.findings))


def record_alerts(settings: Settings, incident: dict) -> None:
    """One alert per finding of a new incident."""
    for finding in incident["findings"]:
        write_event(
            settings, "drift-detected", f"{finding['title']}: {finding['resource']} ({finding['change']})",
            kind="alert", types=("change",), event__severity=RISK[finding["severity"]],
            event__reason=finding["reason"], log__level=finding["severity"],
            rule__id=finding["rule"], rule__name=finding["title"], rule__ruleset="severity.yml",
            threat__framework="MITRE ATT&CK" if finding["technique"] else None,
            threat__technique__id=[finding["technique"]] if finding["technique"] else None,
            driftguard__incident=incident["id"], driftguard__resource=finding["resource"],
            driftguard__attribute=finding["attribute"], driftguard__change=finding["change"])
