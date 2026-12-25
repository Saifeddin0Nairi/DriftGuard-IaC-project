"""The gate before deployment: Checkov finds unsafe settings, Gitleaks finds secrets.

The gate fails closed. If a scanner crashes, or skips a file that it cannot read, the result is
an error and never "passed". The scanned folder is not trusted: nothing in it may change the scan.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import ansible_code
from .detector import has_true
from .hcl import plain, read_blocks, unreadable
from .rules import RULE_KINDS, Change, Rules, as_group
from .settings import ScanError, Settings, find_program, read_rules

LEAKS_FOUND = 3  # our own exit code for Gitleaks, because 1 also means "it crashed"
LARGEST = 100 * 2**20  # bytes: a larger text file is an error, not a silent hole
CHECK_NAME = re.compile(r"(CKV2?_[A-Z0-9]+_[1-9]\d*|DG-[A-Z0-9]+-\d+)")
NETWORK = {"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", "from_port", "to_port", "protocol", "ip_protocol"}


def load_policy(root: Path) -> dict:
    """What blocks: chosen checks of Checkov, our own rules for the code, and our own reading of Ansible."""
    policy, own = read_rules(root / "rules" / "gate.yml"), Rules(root / "rules" / "severity.yml")
    rules = [*(policy.get("blocking") or []), *(rule for rule in own.rules if rule.get("also_in_code")), *(policy.get("ansible") or [])]
    wrong = [rule.get("id") for rule in rules if not CHECK_NAME.fullmatch(str(rule.get("id"))) or not rule.get("reason")]
    if wrong or not policy.get("blocking") or not policy.get("ansible"):
        raise ScanError(f"gate.yml: {'the rule ' + str(wrong[0]) + ' is wrong' if wrong else 'a list of rules is empty'}")
    return {"blocking": {rule["id"]: rule["reason"] for rule in rules}, "secret_reason": policy["secrets"]["reason"],
            "same_as": {rule["id"]: set(rule.get("same_as", [])) for rule in rules}}


def refuse_unreadable(target: Path) -> None:
    """Files that could switch a check off, or that a scanner does not read. The answer must not be "passed"."""
    for name in (".checkov.yml", ".checkov.yaml", ".gitleaksignore"):
        if (target / name).exists():
            raise ScanError(f"{name} in the scanned folder could switch checks off. Remove it.")
    if ignored := next(target.rglob("*.tf.json"), None):
        raise ScanError(f"{ignored.name}: Terraform reads this file but Checkov does not. Write it as .tf")
    for file, block in read_blocks(target):
        source = plain(block.arguments.get("source"))
        if block.kind == "module" and not (source or "").startswith(("./", "../")):
            raise ScanError(f"{file.name}, line {block.line}: Checkov cannot read the module \"{' '.join(block.labels)}\",\n"
                            "because its code is not in this project. Copy it in the project.")


# ---------------------------------------------------------------- the two scanners

def checkov_command(root: Path) -> list[str]:
    folder = root / ".tools" / "checkov"
    for python in (folder / "Scripts" / "python.exe", folder / "bin" / "python"):
        if python.exists():
            return [str(python), "-P", "-m", "checkov.main"]  # -P: never load Python code from the scanned folder
    if found := find_program("checkov", root):
        return [found]
    raise ScanError("Checkov is not installed. Run: python tools/bootstrap.py")


def ask_checkov(root: Path, folder: Path, *what: str) -> list[dict]:
    """Run Checkov in the scanned folder, with an empty home folder and without the variables of the user.

    Checkov looks for a .checkov.yaml in the current folder and in the home folder, and reads
    CKV_... variables. Any of them could silently switch a check off. It also skips node_modules
    and every folder whose name starts with a dot, and it does not say so: read them too.
    """
    with tempfile.TemporaryDirectory(prefix="driftguard-") as home:
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith(("CKV_", "CHECKOV_", "BC_", "PYTHON"))}
        env.update(PYTHONUTF8="1", PYTHONSAFEPATH="1", HOME=home, USERPROFILE=home,
                   CKV_IGNORE_HIDDEN_DIRECTORIES="false", CKV_IGNORED_DIRECTORIES=".git,.terraform")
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
    reports = ask_checkov(root, target, "-d", str(target), "--framework", "terraform", "ansible",
                          "--external-checks-dir", str(root / "rules" / "checkov"))
    unread = [name for report in reports for name in report.get("results", {}).get("parsing_errors", [])]
    if unread:
        raise ScanError("Checkov cannot read: " + ", ".join(Path(name).name for name in unread))
    if not any(report.get("results", {}).get(state) for report in reports for state in ("passed_checks", "failed_checks", "skipped_checks")):
        raise ScanError(f"Checkov found no Terraform or Ansible code in {target}")
    return reports


def text_of(data: bytes) -> str | None:
    """The text of a file. PowerShell writes UTF-16 with ">", and Gitleaks finds nothing in it. Nothing for a binary file."""
    for mark, encoding in ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if data.startswith(mark):
            return data.decode(encoding, "replace")
    return None if b"\0" in data[:8000] else data.decode("utf-8", "replace")


def neutral_copy(target: Path, folder: Path) -> dict[str, Path]:
    """Copy every text file as 00001.txt, 00002.txt ... Returns {new name: real file}.

    Gitleaks skips a file because of its name: main.branch.tf looks like an archive (.br), and
    everything in node_modules is ignored. Terraform reads these files, so the names must not count.
    """
    names: dict[str, Path] = {}
    for place, folders, files in os.walk(target, onerror=unreadable):
        folders[:] = sorted(name for name in folders if name != ".git" and (name != "providers" or Path(place).name != ".terraform"))
        for file in (Path(place) / name for name in sorted(files)):
            try:
                with file.open("rb") as content:
                    text = text_of(content.read(LARGEST + 1))
                    if text is not None and content.tell() > LARGEST:
                        raise ScanError(f"{file.name} is too large to look for secrets (more than {LARGEST // 2**20} MB)")
            except OSError as error:
                raise ScanError(f"DriftGuard cannot read {file.name} ({type(error).__name__})") from error
            if text is not None:
                name = f"{len(names) + 1:05}.txt"
                (folder / name).write_text(text, encoding="utf-8", newline="")
                names[name] = file
    return names


def run_gitleaks(root: Path, target: Path) -> list[dict]:
    """Run Gitleaks. The secret itself is hidden, also in the report."""
    program = find_program("gitleaks", root)
    if not program:
        raise ScanError("Gitleaks is not installed. Run: python tools/bootstrap.py")
    with tempfile.TemporaryDirectory(prefix="driftguard-") as box:
        copy, report = Path(box) / "code", Path(box) / "report.json"
        copy.mkdir()
        names = neutral_copy(target, copy)
        done = subprocess.run(
            [program, "dir", str(copy), "--config", str(root / "rules" / "gitleaks.toml"),
             "--gitleaks-ignore-path", box, "--redact", "--ignore-gitleaks-allow", "--no-banner",
             "--exit-code", str(LEAKS_FOUND), "--report-format", "json", "--report-path", str(report)],
            capture_output=True, text=True, encoding="utf-8", cwd=root)
        leaks = json.loads(report.read_text("utf-8") or "[]") if report.exists() else None
    if done.returncode not in (0, LEAKS_FOUND) or leaks is None or bool(leaks) != (done.returncode == LEAKS_FOUND):
        raise ScanError(f"Gitleaks did not finish (exit code {done.returncode}):\n{done.stderr[-800:]}")
    return [{**leak, "File": str(names[Path(leak["File"]).name]), "Fingerprint": ""} for leak in leaks]


# ---------------------------------------------------------------- the result

def short_name(resource: str) -> str:
    """Checkov writes "tasks.ansible.builtin.apt.Name of the task". Keep the module and the name."""
    found = re.match(r"tasks\.(?:ansible\.builtin\.)?(\w+)\.(.+)", resource)
    return f"{found[1]}: {found[2]}" if found else resource


def sort_findings(policy: dict, reports: list[dict], leaks: list[dict], target: Path, own: list[dict] = ()) -> dict:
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
    for item in own:  # what DriftGuard read itself
        reason = policy["blocking"].get(item["check"])
        (blocking if reason else reported).append({**item, "reason": reason} if reason else item)
    seen = {(item["file"], item["resource"], item["check"]) for item in blocking}
    blocking = [item for item in blocking if not any(  # the same danger, already found by Checkov
        (item["file"], item["resource"], other) in seen for other in policy["same_as"].get(item["check"], ()))]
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
    started = time.perf_counter()
    refuse_unreadable(target)
    own = ansible_code.findings(target)
    folder = settings.data / "reports"
    folder.mkdir(parents=True, exist_ok=True)
    label = target.relative_to(settings.root).as_posix() if target.is_relative_to(settings.root) else target.name
    name = "scan-" + label.replace("/", "-")
    with ThreadPoolExecutor() as pool:  # the two scanners do not depend on each other
        checkov = pool.submit(run_checkov, settings.root, target)
        gitleaks = pool.submit(run_gitleaks, settings.root, target)
        reports, leaks = checkov.result(), gitleaks.result()
    (folder / f"{name}.gitleaks.json").write_text(json.dumps(leaks, indent=2), encoding="utf-8")
    result = {"target": label, "result": "", "seconds": 0.0,
              **sort_findings(load_policy(settings.root), reports, leaks, target, own)}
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
    policy = load_policy(settings.root)
    problems = sort_findings(policy, reports, [], settings.root)["blocking"]
    known = {(item["resource"], item["check"]) for item in problems}
    # A second opinion: what is critical when somebody does it by hand is not allowed in the code either.
    rules = Rules(settings.root / "rules" / "severity.yml")
    for change in planned_values(plan.get("planned_values", {}).get("root_module", {})):
        finding = rules.critical_value(change)
        if finding and not any((change.address, other) in known for other in policy["same_as"][finding["rule"]]):
            problems.append({"check": finding["rule"], "resource": change.address, "reason": finding["title"]})
    return problems


def planned_values(module: dict) -> list[Change]:
    """Every final value of the plan, also inside modules, as if somebody had just written it."""
    changes = []
    for item in module.get("resources", []):
        kind, values = as_group(item["type"], item["values"])
        changes += [Change(item["address"], kind, name, "changed", None, value) for name, value in values.items()]
    return changes + [change for child in module.get("child_modules", []) for change in planned_values(child)]


def late_values(plan: dict, rules: Rules) -> dict[str, list[str]]:
    """Values of the code that must be judged, but that Terraform only knows after the deployment.

    Example: a policy that names a bucket which does not exist yet. In the plan its whole text is
    "known after apply", so a dangerous right in it would be invisible.
    """
    written, late = written_values(plan.get("configuration", {}).get("root_module", {})), {}
    for entry in plan.get("resource_changes", []):
        kind, actions = entry["type"], entry["change"]["actions"]
        if entry.get("mode") == "data" or not {"create", "update"} & set(actions):
            continue
        address = re.sub(r'\[(?:\d+|"(?:[^"\\]|\\.)*")\]', "", entry["address"])
        names = []
        for name, unknown in (entry["change"].get("after_unknown") or {}).items():
            if name == "ingress" and isinstance(unknown, list):  # the group of a neighbour may be unknown, an address may not
                unknown = [{key: value for key, value in part.items() if key in NETWORK} if isinstance(part, dict) else part for part in unknown]
            judged = name in NETWORK if kind in RULE_KINDS else rules.judged_in_code(kind, name)
            if judged and has_true(unknown) and name in written.get(address, {name}):  # not in the code: AWS decides it
                names.append(name)
        if names:
            late[entry["address"]] = names
    return late


def written_values(module: dict, prefix: str = "") -> dict[str, set[str]]:
    """{address: names of the values that the code sets}, also inside modules."""
    found = {prefix + item["address"]: set(item.get("expressions", {})) for item in module.get("resources", [])}
    for name, call in module.get("module_calls", {}).items():
        found |= written_values(call.get("module", {}), f"{prefix}module.{name}.")
    return found


def write_junit(result: dict, path: Path) -> None:
    """JUnit is a format that many pipelines, for example GitLab and Jenkins, show as a list of tests."""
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
