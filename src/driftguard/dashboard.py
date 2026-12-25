"""A local web page made from data/events.jsonl and the incident files. No server, no internet.

The names of cloud resources come from outside. Somebody could call a security group
"<script>...", so every text is escaped before it goes in the page.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path

from .detector import CLEAN, DRIFT, LAB_DOWN, NOT_DEPLOYED
from .events import CHECK_FAILED, read_events
from .incidents import OPEN, Incidents
from .settings import Settings

STATUS = {  # colour, icon and words always go together: colour alone is not readable for everybody
    CLEAN: ("good", "✓", "Clean"), DRIFT: ("critical", "!", "Drift"),
    NOT_DEPLOYED: ("warning", "↑", "Code not deployed"), LAB_DOWN: ("off", "×", "Lab not running"),
    CHECK_FAILED: ("serious", "?", "Check failed")}
SEVERITY = {"critical": ("critical", "!"), "high": ("serious", "▲"), "medium": ("warning", "■"), "low": ("off", "●")}

STYLE = """
:root { --page:#f7f5fc; --surface:#ffffff; --line:#e4def4; --ink:#1f1a33; --soft:#625b78; --series:#6a4ce2;
  --good:#0aac23; --warning:#fbb315; --serious:#f18a59; --critical:#dc3c3d; --off:#8d87a0; --head:#3b2470 }
@media (prefers-color-scheme: dark) { :root { --page:#15121d; --surface:#1e1a29; --line:#3a3450; --ink:#efedf6; --soft:#aaa3bf;
  --series:#9887ef; --head:#2a1a52 } }
* { box-sizing:border-box } body { margin:0; background:var(--page); color:var(--ink); font:15px/1.5 "Segoe UI",system-ui,"DejaVu Sans",sans-serif }
header { background:var(--head); color:#fff; padding:20px 32px; display:flex; justify-content:space-between; align-items:center; gap:24px; flex-wrap:wrap }
h1 { font-size:24px; margin:0 } header p { margin:2px 0 0; color:#cfc6ea } h2 { font-size:17px; margin:0 0 2px } .note { color:var(--soft); margin:0 0 14px; font-size:13px }
main { max-width:1180px; margin:0 auto; padding:24px 32px 40px; display:grid; gap:20px }
.card { background:var(--surface); border:1px solid var(--line); border-radius:10px; padding:18px 20px; min-width:0 }
.tiles { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:20px } .tile b { display:block; font-size:34px; font-weight:600; line-height:1.2 } .tile span { color:var(--soft) }
.badge { display:inline-flex; align-items:center; gap:7px; white-space:nowrap } .badge i { font-style:normal; font-weight:700; font-size:12px; width:19px; height:19px; border-radius:50%; display:inline-grid; place-items:center; color:#111 }
.good { background:var(--good) } .warning { background:var(--warning) } .serious { background:var(--serious) } .critical { background:var(--critical) } .off { background:var(--off) }
.badge i.critical { color:#fff }
.now { background:rgba(255,255,255,.12); border-radius:8px; padding:9px 16px; font-size:17px; font-weight:600 }
.strip { display:flex; flex-wrap:wrap; gap:3px } .strip span { width:14px; height:34px; border-radius:3px } .legend { display:flex; gap:20px; flex-wrap:wrap; margin-top:12px; color:var(--soft); font-size:13px }
.bars { display:grid; grid-template-columns:minmax(200px,max-content) 1fr; gap:9px 16px; align-items:center } .bar { display:flex; align-items:center; gap:8px }
.bar div { height:18px; background:var(--series); border-radius:0 4px 4px 0; min-width:4px }
.scroll { overflow-x:auto } table { border-collapse:collapse; width:100%; font-size:14px } th { text-align:left; color:var(--soft); font-weight:600; padding:7px 14px 7px 0; border-bottom:1px solid var(--line); white-space:nowrap }
td { padding:9px 14px 9px 0; border-bottom:1px solid var(--line); vertical-align:top } td.id { white-space:nowrap } td.time { white-space:nowrap; font-variant-numeric:tabular-nums } tr:last-child td { border-bottom:0 }
footer { color:var(--soft); font-size:13px; text-align:center; padding:0 0 26px }
"""


def clock(stamp: str) -> str:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone().strftime("%d %b %H:%M:%S")


def badge(colour: str, icon: str, text: str) -> str:
    return f'<span class="badge"><i class="{colour}">{icon}</i>{escape(text)}</span>'


def strip(checks: list[dict]) -> str:
    """One block per check, oldest first. The colours are explained under the strip."""
    blocks = []
    for check in checks[-240:]:
        colour, _, words = STATUS[check["driftguard.status"]]
        text = f"{clock(check['@timestamp'])}: {words}, {check['event.duration'] / 1e9:.1f} s"
        blocks.append(f'<span class="{colour}" title="{escape(text)}" tabindex="0" role="img" aria-label="{escape(text)}"></span>')
    seen = Counter(check["driftguard.status"] for check in checks)
    legend = "".join(badge(colour, icon, f"{words} ({seen[status]})") for status, (colour, icon, words) in STATUS.items() if seen[status])
    return f'<div class="strip">{"".join(blocks)}</div><div class="legend">{legend}</div>'


def bars(alerts: list[dict]) -> str:
    """Alerts by rule, the most frequent first."""
    count = Counter(alert["rule.name"] for alert in alerts)
    top = max(5, *count.values()) if count else 5  # one alert must not look like a full bar
    rows = "".join(f'<div>{escape(name)}</div><div class="bar"><div style="width:{88 * number / top:.1f}%"></div><b>{number}</b></div>'
                   for name, number in count.most_common(8))
    return f'<div class="bars">{rows}</div>' if rows else "<p>No alert yet.</p>"


def incident_rows(incidents: list[dict]) -> str:
    rows = []
    for incident in reversed(incidents[-25:]):
        colour, icon = SEVERITY[incident["severity"]]
        changes = "<br>".join(escape(f"{finding['resource']}: {finding['change']}") for finding in incident["findings"][:4])
        more = len(incident["findings"]) - 4
        ticket = incident["ticket"].get("ticket", "not delivered")
        rows.append(
            f'<tr><td class="id"><b>{escape(incident["id"])}</b></td><td>{badge(colour, icon, incident["severity"].capitalize())}</td>'
            f'<td>{changes}{f"<br>and {more} more" if more > 0 else ""}</td><td>{escape(incident["status"].capitalize())}</td>'
            f'<td class="id">{escape(ticket)}</td><td class="id">{escape(incident["approval"].get("by", "-"))}</td>'
            f'<td class="time">{clock(incident["detected_at"])}</td></tr>')
    return "".join(rows) or '<tr><td colspan="7">No incident yet.</td></tr>'


def build(settings: Settings) -> Path:
    events, incidents = read_events(settings), Incidents(settings).all()
    checks = [event for event in events if event["event.action"] == "drift-check"]
    alerts = [event for event in events if event["event.kind"] == "alert"]
    refused = [event for event in events if event["event.action"] == "repair-refused"]
    state = badge(*STATUS[checks[-1]["driftguard.status"]]) if checks else "No check yet"
    last = f"Last check: {clock(checks[-1]['@timestamp'])}" if checks else "Run: driftguard detect"
    tiles = [(len(checks), "checks done"), (len(alerts), "alerts"),
             (sum(incident["status"] in OPEN for incident in incidents), "open incidents"),
             (len(refused), "repairs refused without a valid approval")]
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>DriftGuard dashboard</title><style>{STYLE}</style></head><body>
<header><div><h1>DriftGuard</h1><p>Scan before deploy, watch after deploy</p></div><div><div class="now">{state}</div><p>{escape(last)}</p></div></header>
<main>
<section class="tiles">{"".join(f'<div class="card tile"><b>{number}</b><span>{words}</span></div>' for number, words in tiles)}</section>
<section class="card"><h2>Every check, oldest first</h2><p class="note">One block is one check. A clean check is shown too: silence must not look like safety.</p>{strip(checks)}</section>
<section class="card"><h2>Alerts by rule</h2><p class="note">Number of alerts for each severity rule</p>{bars(alerts)}</section>
<section class="card"><h2>Incidents</h2><p class="note">The newest first</p><div class="scroll"><table><thead><tr><th>Incident</th><th>Severity</th><th>What changed</th><th>Status</th><th>Ticket</th><th>Approved by</th><th>Detected</th></tr></thead><tbody>{incident_rows(incidents)}</tbody></table></div></section>
</main><footer>Made from data/events.jsonl and data/incidents by "driftguard dashboard". Lab data.</footer></body></html>"""
    path = settings.data / "dashboard.html"
    path.write_text(page, encoding="utf-8")
    return path
