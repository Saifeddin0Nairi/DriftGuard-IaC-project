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
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

from .settings import DriftGuardError, Settings

LEAKS_FOUND = 3  # our own exit code for Gitleaks, because 1 also means "it crashed"


def load_policy(root: Path) -> dict:
    policy = yaml.safe_load((root / "rules" / "gate.yml").read_text("utf-8"))
    return {"blocking": {rule["id"]: rule["reason"] for rule in policy["blocking"]},
            "secret_reason": policy["secrets"]["reason"]}


def checkov_command(root: Path) -> list[str]:
    folder = root / ".tools" / "checkov"
    for python in (folder / "Scripts" / "python.exe", folder / "bin" / "python"):
        if python.exists():
            return [str(python), "-m", "checkov.main"]
    if found := shutil.which("checkov"):
        return [found]
    raise DriftGuardError("Checkov is not installed. Run: python tools/bootstrap.py")


def run_checkov(root: Path, target: Path) -> list[dict]:
    """Run Checkov and return its reports, one per language."""
    hidden = [name for name in (".checkov.yml", ".checkov.yaml") if (target / name).exists()]
    if hidden:
        raise DriftGuardError(f"{hidden[0]} in the scanned folder could switch checks off. Remove it.")
    done = subprocess.run(
        [*checkov_command(root), "-d", str(target), "--framework", "terraform", "ansible",
         "--skip-download", "--soft-fail", "-o", "json"],
        capture_output=True, text=True, encoding="utf-8", env={**os.environ, "PYTHONUTF8": "1"})
    try:
        if done.returncode != 0:
            raise ValueError(f"exit code {done.returncode}")
        reports = json.loads(done.stdout)
    except ValueError as error:
        raise DriftGuardError(f"Checkov did not finish ({error}):\n{done.stderr[-800:]}") from error
    reports = reports if isinstance(reports, list) else [reports]
    unread = [name for report in reports for name in report.get("results", {}).get("parsing_errors", [])]
    if unread:
        raise DriftGuardError("Checkov cannot read: " + ", ".join(Path(name).name for name in unread))
    if not any(report.get("results") for report in reports):
        raise DriftGuardError(f"Checkov found no Terraform or Ansible code in {target}")
    return reports


def run_gitleaks(root: Path, target: Path, report: Path) -> list[dict]:
    """Run Gitleaks. The secret itself is hidden, also in the report."""
    program = shutil.which("gitleaks", path=os.pathsep.join([str(root / ".tools" / "bin"), os.environ.get("PATH", "")]))
    if not program:
        raise DriftGuardError("Gitleaks is not installed. Run: python tools/bootstrap.py")
    report.unlink(missing_ok=True)
    done = subprocess.run(
        [program, "dir", str(target), "--config", str(root / "rules" / "gitleaks.toml"), "--redact",
         "--ignore-gitleaks-allow", "--no-banner", "--exit-code", str(LEAKS_FOUND),
         "--report-format", "json", "--report-path", str(report)],
        capture_output=True, text=True, encoding="utf-8", cwd=root)
    if done.returncode not in (0, LEAKS_FOUND) or not report.exists():
        raise DriftGuardError(f"Gitleaks did not finish (exit code {done.returncode}):\n{done.stderr[-800:]}")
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
        raise DriftGuardError(f"{target} is not a folder")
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
