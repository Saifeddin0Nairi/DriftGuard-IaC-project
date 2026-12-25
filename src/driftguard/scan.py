"""The gate before deployment: Checkov finds unsafe settings, Gitleaks finds secrets.

The gate fails closed. If a scanner crashes, or cannot read a file, the result is an
error and never "passed".
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .rules import Change, Rules, as_list
from .settings import ScanError, Settings, read_rules

LEAKS_FOUND = 3  # our own exit code for Gitleaks, because 1 also means "it crashed"


def load_policy(root: Path) -> dict:
    policy = read_rules(root / "rules" / "gate.yml")
    return {"blocking": {rule["id"]: rule["reason"] for rule in policy["blocking"]},
            "secret_reason": policy["secrets"]["reason"]}


def checkov_command(root: Path) -> list[str]:
    folder = root / ".tools" / "checkov"
    for python in (folder / "Scripts" / "python.exe", folder / "bin" / "python"):
        if python.exists():
            return [str(python), "-m", "checkov.main"]
    if found := shutil.which("checkov"):
        return [found]
    raise ScanError("Checkov is not installed. Run: python tools/bootstrap.py")


def refuse_switches(target: Path) -> None:
    """Files that could switch a check off, or that only Terraform reads. The scan must not say "passed"."""
    for name in (".checkov.yml", ".checkov.yaml", ".gitleaksignore"):
        if (target / name).exists():
            raise ScanError(f"{name} in the scanned folder could switch checks off. Remove it.")
    if ignored := next(target.rglob("*.tf.json"), None):
        raise ScanError(f"{ignored.name}: Terraform reads this file but Checkov does not. Write it as .tf")


def ask_checkov(root: Path, folder: Path, *what: str) -> list[dict]:
    """Run Checkov in the scanned folder, with an empty home folder and without its variables.

    Checkov looks for a .checkov.yaml in the current folder and in the home folder, and reads
    CKV_... variables. Any of them could silently switch a check off.
    """
    with tempfile.TemporaryDirectory(prefix="driftguard-") as home:
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith(("CKV_", "CHECKOV_", "BC_"))}
        env.update(PYTHONUTF8="1", HOME=home, USERPROFILE=home)
        done = subprocess.run([*checkov_command(root), *what, "--skip-download", "--soft-fail", "-o", "json"],
                              capture_output=True, text=True, encoding="utf-8", env=env, cwd=folder)
    try:
        if done.returncode != 0:
            raise ValueError(f"exit code {done.returncode}")
        reports = json.loads(done.stdout)
    except ValueError as error:
        raise ScanError(f"Checkov did not finish ({error}):\n{done.stderr[-800:]}") from error
    return reports if isinstance(reports, list) else [reports]


def run_checkov(root: Path, target: Path) -> list[dict]:
    """Scan the code and return the reports of Checkov, one per language."""
    reports = ask_checkov(root, target, "-d", str(target), "--framework", "terraform", "ansible")
    unread = [name for report in reports for name in report.get("results", {}).get("parsing_errors", [])]
    if unread:
        raise ScanError("Checkov cannot read: " + ", ".join(Path(name).name for name in unread))
    if not any(report.get("results") for report in reports):
        raise ScanError(f"Checkov found no Terraform or Ansible code in {target}")
    return reports


def run_gitleaks(root: Path, target: Path, report: Path) -> list[dict]:
    """Run Gitleaks. The secret itself is hidden, also in the report."""
    program = shutil.which("gitleaks", path=os.pathsep.join([str(root / ".tools" / "bin"), os.environ.get("PATH", "")]))
    if not program:
        raise ScanError("Gitleaks is not installed. Run: python tools/bootstrap.py")
    report.unlink(missing_ok=True)
    done = subprocess.run(
        [program, "dir", str(target), "--config", str(root / "rules" / "gitleaks.toml"),
         "--gitleaks-ignore-path", str(report.parent), "--redact",
         "--ignore-gitleaks-allow", "--no-banner", "--exit-code", str(LEAKS_FOUND),
         "--report-format", "json", "--report-path", str(report)],
        capture_output=True, text=True, encoding="utf-8", cwd=root)
    if done.returncode not in (0, LEAKS_FOUND) or not report.exists():
        raise ScanError(f"Gitleaks did not finish (exit code {done.returncode}):\n{done.stderr[-800:]}")
    return json.loads(report.read_text("utf-8"))


def short_name(resource: str) -> str:
    """Checkov writes "tasks.ansible.builtin.apt.Name of the task". Keep the module and the name."""
    found = re.match(r"tasks\.(?:ansible\.builtin\.)?(\w+)\.(.+)", resource)
    return f"{found[1]}: {found[2]}" if found else resource


def sort_findings(policy: dict, reports: list[dict], leaks: list[dict], target: Path) -> dict:
    """Split the raw results in three lists: blocking, reported only, secrets."""
    blocking, reported, passed = [], [], []
    for report in reports:
        results = report.get("results", {})
        for state in ("failed_checks", "skipped_checks", "passed_checks"):
            for check in results.get(state, []):
                item = {"check": check["check_id"], "name": check["check_name"], "resource": short_name(check["resource"]),
                        "file": check["file_path"].replace("\\", "/").lstrip("/"), "line": check["file_line_range"][0]}
                reason = policy["blocking"].get(item["check"])
                if state == "passed_checks":
                    passed.append(item)
                elif reason and state == "skipped_checks":
                    # "#checkov:skip=..." in the code must not open the gate
                    blocking.append({**item, "reason": f"{reason} (a comment tried to skip this check)"})
                elif reason:
                    blocking.append({**item, "reason": reason})
                elif state == "failed_checks":
                    reported.append(item)
    secrets = []
    for leak in leaks:
        file = Path(leak["File"])
        file = file.relative_to(target) if file.is_absolute() and file.is_relative_to(target) else file
        secrets.append({"check": f"gitleaks:{leak['RuleID']}", "name": leak["Description"], "resource": "secret",
                        "file": file.as_posix(), "line": leak["StartLine"], "reason": policy["secret_reason"]})
    order = {check: number for number, check in enumerate(policy["blocking"])}
    blocking.sort(key=lambda item: (order[item["check"]], item["file"], item["line"]))
    secrets.sort(key=lambda item: (item["file"], item["line"]))
    return {"blocking": blocking, "reported": reported, "secrets": secrets, "passed": passed}


def scan(settings: Settings, target: Path) -> dict:
    """Scan one folder, save the reports, and return the result."""
    target = target.resolve()
    if not target.is_dir():
        raise ScanError(f"{target} is not a folder")
    refuse_switches(target)
    started = time.perf_counter()
    folder = settings.data / "reports"
    folder.mkdir(parents=True, exist_ok=True)
    label = target.relative_to(settings.root).as_posix() if target.is_relative_to(settings.root) else target.name
    name = "scan-" + label.replace("/", "-")
    with ThreadPoolExecutor() as pool:  # the two scanners do not depend on each other
        checkov = pool.submit(run_checkov, settings.root, target)
        gitleaks = pool.submit(run_gitleaks, settings.root, target, folder / f"{name}.gitleaks.json")
        reports, leaks = checkov.result(), gitleaks.result()
    result = {"target": label, "result": "", "seconds": 0.0,
              **sort_findings(load_policy(settings.root), reports, leaks, target)}
    result["result"] = "blocked" if result["blocking"] or result["secrets"] else "passed"
    result["seconds"] = round(time.perf_counter() - started, 1)
    result["files"] = [folder / f"{name}.json", folder / f"{name}.junit.xml"]
    summary = {**result, "passed": len(result["passed"]), "files": [file.name for file in result["files"]]}
    result["files"][0].write_text(json.dumps(summary, indent=2), encoding="utf-8")
    write_junit(result, result["files"][1])
    return result


def scan_plan(settings: Settings, plan: dict) -> list[dict]:
    """Check the final values, just before they are applied. Returns the blocking problems.

    A value can be hidden in the code, for example base64decode("MC4wLjAuMC8w") for 0.0.0.0/0.
    In the plan, Terraform has already calculated it.
    """
    with tempfile.TemporaryDirectory(prefix="driftguard-") as folder:
        file = Path(folder) / "plan.json"
        file.write_text(json.dumps(plan), encoding="utf-8")
        reports = ask_checkov(settings.root, Path(folder), "-f", str(file), "--framework", "terraform_plan")
    if not any(report.get("results") for report in reports):
        raise ScanError("Checkov could not read the plan")
    problems = sort_findings(load_policy(settings.root), reports, [], settings.root)["blocking"]
    # A second opinion: what is critical when somebody does it by hand is not allowed in the code either.
    rules = Rules(settings.root / "rules" / "severity.yml")
    for change in planned_values(plan.get("planned_values", {}).get("root_module", {})):
        if finding := rules.critical_value(change):
            problems.append({"check": finding["rule"], "resource": change.address, "reason": finding["title"]})
    return problems


def planned_values(module: dict) -> list[Change]:
    """Every final value of the plan, also inside modules, as if somebody had just written it."""
    changes = []
    for item in module.get("resources", []):
        kind, values = item["type"], dict(item["values"])
        if kind == "aws_vpc_security_group_ingress_rule" or (kind == "aws_security_group_rule" and values.get("type") == "ingress"):
            # a rule outside its group: write it like the groups do, so the same severity rules can read it
            values = {"ingress": [{"protocol": values.get("ip_protocol") or values.get("protocol"),
                                   "from_port": values.get("from_port") or 0, "to_port": values.get("to_port") or 0,
                                   "cidr_blocks": values.get("cidr_blocks") or as_list(values.get("cidr_ipv4")),
                                   "ipv6_cidr_blocks": values.get("ipv6_cidr_blocks") or as_list(values.get("cidr_ipv6"))}]}
            kind = "aws_security_group"
        changes += [Change(item["address"], kind, name, "changed", None, value) for name, value in values.items()]
    return changes + [change for child in module.get("child_modules", []) for change in planned_values(child)]


def write_junit(result: dict, path: Path) -> None:
    """JUnit is the format that GitHub, GitLab and Jenkins show as a list of tests."""
    problems = result["blocking"] + result["secrets"]
    total = len(problems) + len(result["reported"]) + len(result["passed"])
    suite = ET.Element("testsuite", name=f"driftguard scan {result['target']}", tests=str(total),
                       failures=str(len(problems)), skipped=str(len(result["reported"])), time=str(result["seconds"]))
    for kind, items in (("failure", problems), ("skipped", result["reported"]), ("", result["passed"])):
        for item in items:
            case = ET.SubElement(suite, "testcase", classname=item["check"], name=f"{item['resource']} - {item['name']}",
                                 file=item["file"], line=str(item["line"]))
            if kind:
                message = item.get("reason", "Reported only: this check does not block")
                ET.SubElement(case, kind, message=message).text = f"{item['file']}:{item['line']}"
    root = ET.Element("testsuites")
    root.append(suite)
    ET.indent(root)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)
