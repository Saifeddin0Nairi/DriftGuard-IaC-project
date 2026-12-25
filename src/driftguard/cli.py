"""The command line. Run "driftguard --help" for the list of commands."""
from __future__ import annotations

import argparse
import getpass
import sys
import textwrap
import time
from pathlib import Path

from . import __version__
from .events import write_event
from .lock import only_one
from .respond import run_check
from .settings import DriftGuardError, load_settings, require_local

OK, FAILED = 0, 1
WIDTH = 100  # columns


def wrapped(text: str, indent: str = "", more: str | None = None) -> str:
    """Every line of the text, cut at the width of the screen."""
    return "\n".join(textwrap.fill(line, WIDTH, initial_indent=indent, subsequent_indent=indent + "    " if more is None else more)
                     for line in str(text).splitlines())


def end_of(text: str, width: int) -> str:
    """The end of a long path is the useful part."""
    return text if len(text) <= width else "..." + text[3 - width:]


def print_scan(result: dict) -> None:
    problems = result["blocking"] + result["secrets"]
    print(f"Scan of {end_of(result['target'], 55)} with Checkov and Gitleaks, {result['seconds']} s\n")
    if problems:
        rows = [(item["check"], f"{item['file']}:{item['line']}", item["reason"]) for item in problems]
        first = max(len(row[0]) for row in rows) + 2
        second = min(max(len(row[1]) for row in rows), WIDTH - first - 32) + 2
        rows = [(check, end_of(where, second - 2), reason) for check, where, reason in rows]
        print(f"{'CHECK':<{first}}{'WHERE':<{second}}WHY IT IS BLOCKED")
        for check, where, reason in rows:
            print(textwrap.fill(reason, WIDTH, initial_indent=f"{check:<{first}}{where:<{second}}",
                                subsequent_indent=" " * (first + second)))
        print()
    late = sorted({f"{item['resource']} ({item['file']}:{item['line']})" for item in result["reported"] if item["check"] == "DG-PLAN-01"})
    if late:
        print("Not visible in the code. \"driftguard deploy\" checks these values in the final plan:")
        for where in late:
            print(wrapped(where, "    "))
        print()
    if result["reported"]:
        names = sorted({item["check"] for item in result["reported"]})
        print(f"Reported, but not blocking: {len(result['reported'])} result(s) of {len(names)} check(s)")
        for start in range(0, len(names), 6):
            print("    " + ", ".join(names[start:start + 6]))
    print("Reports in data/reports:")
    for file in result["files"]:
        print(f"    {file.name}")
    print()
    if problems:
        print(f"BLOCKED: {len(result['blocking'])} unsafe setting(s) and {len(result['secrets'])} secret(s) "
              "must be fixed before deployment")
    else:
        print(f"PASSED: {len(result['passed'])} checks passed, no blocking problem, no secret")


def gate(settings, folder: Path) -> dict:
    """Scan the code, and write the answer in the events: a pipeline that was blocked is news for the SOC too."""
    from .scan import scan
    result = scan(settings, folder)
    good = result["result"] == "passed"
    write_event(settings, "code-scanned", f"{result['target']}: {result['result']}, {len(result['blocking'])} unsafe setting(s), "
                f"{len(result['secrets'])} secret(s)", outcome="success" if good else "failure")
    return result


def command_scan(args, settings) -> int:
    result = gate(settings, Path(args.path) if args.path else settings.root / "lab")
    print_scan(result)
    return OK if result["result"] == "passed" else FAILED


# ---------------------------------------------------------------- deploy and detect

def command_deploy(args, settings) -> int:
    from .deploy import deploy
    require_local(settings.endpoint)  # before anything else
    result = gate(settings, settings.root / "lab")
    if result["result"] != "passed":
        print_scan(result)
        print("Nothing was deployed.")
        return FAILED
    print(f"Gate: PASSED ({len(result['passed'])} checks, {result['seconds']} s)")
    with only_one(settings):
        deployed = deploy(settings, args.undo_accepted, say=lambda text: print(wrapped(text), flush=True))
    if not deployed:
        print("CLEAN: nothing to deploy, the lab already matches the code")
    else:
        for address in deployed:
            print(f"    deployed  {address}")
        print(f"DEPLOYED: {len(deployed)} resource(s) on {settings.endpoint}, and the baseline is stored. OK")
    return OK


def print_check(result, incident, new: bool) -> None:
    print(f"RESULT: {result.status.upper()}    ({result.seconds} s)")
    if result.detail:
        print(wrapped(result.detail, "    ", "    "))
    for address in result.pending:
        print(f"    not deployed  {address}")
    for finding in result.findings:
        print("\n" + wrapped(finding["resource"], f"{finding['severity'].upper():<10}", " " * 10))
        for name, text in (("rule", f"{finding['rule']}  {finding['title']}"), ("change", finding["change"]),
                           ("why", finding["reason"]),
                           ("repair", "Terraform can restore the code version" if finding["repairable"]
                            else "by hand: Terraform has no code for this")):
            print(textwrap.fill(text, 96, initial_indent=f"  {name:<8}", subsequent_indent=" " * 10))
    if incident:
        ticket = incident["ticket"]
        print(f"\n{'New incident' if new else 'Same incident as before:'} {incident['id']}, status: {incident['status']}")
        if ticket.get("decision"):
            print(f"  {ticket['engine']} answered: {ticket['decision']}, priority {ticket['priority']}, ticket {ticket['ticket']}")
            print(textwrap.fill(ticket["text"], 96, initial_indent="  ", subsequent_indent="  "))
        elif ticket.get("error"):
            print(wrapped(f"ALERT NOT DELIVERED: {' '.join(ticket['error'].split())}. The next check tries again.", "  "))
        if incident["status"] == "waiting for approval":
            print(f"  Next step for a human: driftguard approve {incident['id']}")


def command_detect(args, settings) -> int:
    from .detector import EXIT_CODES
    with only_one(settings):
        result, incident, new = run_check(settings, alert=not args.no_alert)
    print_check(result, incident, new)
    return EXIT_CODES[result.status]


def seconds(text: str) -> int:
    """5m, 30s, 1h or a number of seconds."""
    unit = {"s": 1, "m": 60, "h": 3600}.get(text[-1:], 0)
    number = text[:-1] if unit else text
    if not number.isdigit() or int(number) * (unit or 1) < 1:
        raise argparse.ArgumentTypeError("write for example 30s, 5m or 1h")
    return int(number) * (unit or 1)


def command_watch(args, settings) -> int:
    from collections import Counter
    totals, alerts = Counter(), 0
    print(f"Checking every {args.every} s. Press Ctrl+C to stop.", flush=True)
    while True:
        started = time.monotonic()
        try:
            with only_one(settings):
                result, incident, new = run_check(settings)
            totals[result.status] += 1
            alerts += new
            number = sum(totals.values())
            print(f"{time.strftime('%H:%M:%S')}  check {number:<4}{result.status.upper()}  ({result.seconds} s)", flush=True)
            if new:
                print_check(result, incident, new)
                print(flush=True)
        except Exception as error:  # whatever happens, one failed check must not stop the watch
            totals["error"] += 1
            print(wrapped(" ".join(str(error).split()) or type(error).__name__, f"{time.strftime('%H:%M:%S')}  ERROR  ", " " * 17), flush=True)
        if args.count and sum(totals.values()) >= args.count:
            break
        time.sleep(max(0, args.every - (time.monotonic() - started)))
    print("\n" + ", ".join(f"{count} x {status}" for status, count in totals.items()) + f", {alerts} new alert(s)")
    return OK if set(totals) == {"clean"} else 2


# ---------------------------------------------------------------- incidents, approval, repair

def command_incidents(args, settings) -> int:
    from .incidents import Incidents
    book = Incidents(settings)
    if args.id:
        incident = book.get(args.id)
        print(f"{incident['id']}  {incident['severity'].upper()}  {incident['status']}")
        for finding in incident["findings"]:
            print(textwrap.fill(f"{finding['resource']}: {finding['change']}", 96, initial_indent="  ", subsequent_indent="    "))
        for step in incident["history"]:
            print(textwrap.fill(f"{step['at'][:19]}  {step['by']:<12}  {step['note']}", 98, initial_indent="  ",
                                subsequent_indent=" " * 35))
        return OK
    rows = book.all()
    for incident in rows:
        first = incident["findings"][0]
        print(f"{incident['id']}  {incident['severity']:<9}{incident['status']:<24.24}{first['resource'][:38]}")
    print(f"{len(rows)} incident(s), {len(book.open())} open")
    return OK


def ask_human(args, incident: dict, what: str) -> None:
    """Typing the number takes a second, and nobody does it by accident."""
    if args.yes:
        return
    try:
        typed = input(f"Type {incident['id']} to {what}: ")
    except EOFError:  # no keyboard: a script or a scheduled task
        typed = ""
    if typed.strip().upper() != incident["id"]:
        raise DriftGuardError("\nNothing was done: a human must type the incident number")


def command_accept(args, settings) -> int:
    from .incidents import Incidents
    from .repair import accept
    incident = Incidents(settings).get(args.id)
    for finding in incident["findings"]:
        print(textwrap.fill(f"{finding['severity'].upper()} {finding['resource']}: {finding['change']}", 96,
                            initial_indent="  keep  ", subsequent_indent=" " * 8))
    ask_human(args, incident, "keep this manual change")
    with only_one(settings):
        accept(settings, args.id, args.by or getpass.getuser(), args.reason)
    print(f"ACCEPTED by {args.by or getpass.getuser()}. Now write the change in the code.\n"
          "Until then, \"detect\" answers \"code not deployed\", and \"deploy\" refuses to undo the change.")
    return OK


def command_approve(args, settings) -> int:
    from .incidents import Incidents
    book = Incidents(settings)
    incident = book.get(args.id)
    print(f"{incident['id']}, {incident['severity'].upper()}, detected at {incident['detected_at']}")
    for finding in incident["findings"]:
        print(textwrap.fill(f"{finding['resource']}: {finding['change']}", 96, initial_indent="  undo  ", subsequent_indent=" " * 8))
        if not finding["repairable"]:
            print("        (Terraform cannot undo this one: a human must do it)")
    ask_human(args, incident, "approve the repair")
    with only_one(settings):
        book.approve(args.id, args.by or getpass.getuser())
    print(f"APPROVED by {args.by or getpass.getuser()}. Next step: driftguard repair {incident['id']}")
    return OK


def command_repair(args, settings) -> int:
    from .incidents import NEEDS_HANDS, REPAIRED, Incidents
    from .repair import repair
    steps = len(Incidents(settings).get(args.id)["history"])
    with only_one(settings):
        incident = repair(settings, args.id)
    for step in incident["history"][steps:]:
        print(wrapped(f"{incident['id']}: {step['note']}"))
    last = incident["history"][-1]
    if last["action"] == "new-change-found":
        print("NOT FINISHED: read the new incident. It needs its own approval.")
    elif incident["status"] == NEEDS_HANDS:
        print("NOT FINISHED: a human must undo the rest. The incident stays open until the change is gone.")
    elif incident["status"] == REPAIRED and "not clean" in last["note"]:
        print("REPAIRED: the approved changes are undone. Other code still waits for a deployment.")
        return OK
    else:
        print("REPAIRED: the lab matches the code again")
        return OK
    return FAILED


def command_lab(args, settings) -> int:
    from . import lab
    if args.action == "up":
        print(lab.up(settings, args.engine))
    elif args.action == "down":
        with only_one(settings):  # not in the middle of a repair
            print(lab.down(settings))
    else:
        from .terraform import Terraform
        with only_one(settings):
            Terraform(settings).destroy()
        print("The resources of the lab are deleted")
    return OK


def command_soar(args, settings) -> int:
    from . import n8n
    if args.action == "install":
        for line in n8n.install(settings):
            print(f"  {line}")
        print("OK: n8n is ready")
        return OK
    from .incidents import Incidents
    incident = Incidents(settings).get(args.id or "")
    execution = n8n.read_execution(settings, incident["ticket"].get("ticket", ""))
    print("\n".join([f"{incident['id']}, read with the API of n8n", *n8n.describe_execution(execution)]))
    return OK


def command_dashboard(args, settings) -> int:
    from .dashboard import build
    path = build(settings)
    print(f"Dashboard written: {path}")
    if args.open:
        import webbrowser
        webbrowser.open(path.as_uri())
    return OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="driftguard", description="Scan before deploy, watch after deploy.")
    parser.add_argument("--version", action="version", version=f"driftguard {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def add(name: str, run, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text, description=text)
        command.set_defaults(run=run)
        return command

    add("scan", command_scan, "check Terraform and Ansible code before deployment").add_argument(
        "path", nargs="?", help="folder to scan (default: lab)")
    add("deploy", command_deploy, "scan the code, then deploy it on the local emulator").add_argument(
        "--undo-accepted", action="store_true", help="also undo manual changes that a human accepted before")
    add("detect", command_detect, "compare the real infrastructure with the code, once").add_argument(
        "--no-alert", action="store_true", help="do not send the alert to n8n")
    watch = add("watch", command_watch, "run detect again and again")
    watch.add_argument("--every", type=seconds, default=300, help="30s, 5m, 1h (default 5m)")
    watch.add_argument("--count", type=int, default=0, help="stop after this number of checks")
    add("incidents", command_incidents, "list the incidents, or show one").add_argument("id", nargs="?")
    approve = add("approve", command_approve, "a human accepts the repair of one incident")
    approve.add_argument("id")
    approve.add_argument("--by", help="who approves (default: the user name)")
    approve.add_argument("--yes", action="store_true", help="do not ask to confirm")
    accept = add("accept", command_accept, "a human keeps a manual change instead of repairing it")
    accept.add_argument("id")
    accept.add_argument("--reason", required=True, help="why the change is kept (saved in the incident)")
    accept.add_argument("--by", help="who accepts (default: the user name)")
    accept.add_argument("--yes", action="store_true", help="do not ask to confirm")
    add("repair", command_repair, "restore the code version of an approved incident").add_argument("id")
    add("dashboard", command_dashboard, "make a local web page from the events").add_argument(
        "--open", action="store_true", help="open it in the browser")
    soar = add("soar", command_soar, "install the workflow in n8n, or show what n8n did for an incident")
    soar.add_argument("action", choices=["install", "show"])
    soar.add_argument("id", nargs="?", help="incident, for \"show\"")
    lab = add("lab", command_lab, "start or stop the local AWS emulator, or delete the lab")
    lab.add_argument("action", choices=["up", "down", "destroy"])
    lab.add_argument("--engine", choices=["auto", "docker", "python"], default="auto")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        return args.run(args, load_settings())
    except DriftGuardError as error:
        print(wrapped(error), file=sys.stderr)
        return error.exit_code
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
