"""Build the PDF report with Tectonic, and turn every page into an image to look at it.

    python tools/build_report.py

The folder report/ has everything for Overleaf (main.tex, style.tex and images/), but this was not tested there.
The measured numbers, the attacks, the severity rules and the times of the story are read from the results, the rules
and the evidence, so nobody copies them by hand.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys

from common import BIN, EXE, ROOT, TOOLS, use_project_python

REPORT = ROOT / "report"
PDF = REPORT / "DriftGuard_Report_v3.pdf"
HEAD = "% Written by tools/build_report.py. Do not edit.\n"


def evidence_log(name: str) -> str:
    return (ROOT / "evidence" / f"{name}.log").read_text("utf-8")


def tex(text: str) -> str:
    return re.sub(r"([_#%&$])", r"\\\1", text)


def save(name: str, lines: list[str]) -> None:
    (REPORT / name).write_text(HEAD + "\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def measured() -> dict:
    data = json.loads((ROOT / "results" / "metrics.json").read_text("utf-8"))
    alert, check, scan = data["change_to_alert_seconds"], data["one_check_seconds"], data["gate_scan_seconds"]
    values = {
        "AlertMedian": alert["median"], "AlertMax": alert["max"], "AlertMin": alert["min"],
        "CheckMedian": check["median"], "CheckRuns": len(check["values"]),
        "ScanMedian": scan["median"], "ScanRuns": len(scan["values"]), "WatchInterval": data["watch_interval_seconds"],
        "AlertList": ",".join(f"{run['run']}/{run['seconds']}/{run['port']}" for run in data["runs"]),
    }
    story = dict(re.findall(r"^(\d)\. .*?(\d+\.\d) s$", evidence_log("35_own_n8n_story"), re.M))
    clock = 0.0  # the story from the open port on: found, refused, approved, repaired, checked again
    for name, step in zip(("StoryA", "StoryB", "StoryC", "StoryD", "StoryTotal"), "45678"):
        clock += float(story[step])
        values[name] = f"{clock:.1f}"
    values["StoryRepair"] = story["7"]
    values["UnitTests"] = re.search(r"(\d+) passed", evidence_log("38_unit_tests"))[1]
    values["EvidenceRows"] = len(re.findall(r"^\| \d{2} \|", (ROOT / "evidence" / "INDEX.md").read_text("utf-8"), re.M))
    return values


def rules() -> dict:
    import yaml

    severity = yaml.safe_load((ROOT / "rules" / "severity.yml").read_text("utf-8"))["rules"]
    gate = yaml.safe_load((ROOT / "rules" / "gate.yml").read_text("utf-8"))
    own = sum(bool(rule.get("also_in_code")) for rule in severity)
    colour = {"critical": "danger", "high": "person", "medium": "badge", "low": "slate"}
    table = [f"{rule['id']} & \\level{{{colour[rule['severity']]}}}{{{rule['severity']}}} & {tex(rule['title'])} & "
             f"{rule.get('technique', '')} & {'\\yes' if rule.get('also_in_code') else ''}\\\\" for rule in severity]
    return {"SeverityRules": len(severity), "OwnRules": own, "CheckovChecks": len(gate["blocking"]),
            "BlockingRules": len(gate["blocking"]) + own + len(gate["ansible"]), "SeverityTable": "\n".join(table)}


def attacks() -> list[str]:
    """Each attack on the version in which it was found, and now."""
    first, second, third, now = (dict(re.findall(r"^(.+?)\s{2,}(STOPPED|FAILED)\s", evidence_log(name), re.M)) for name in (
        "06_gate_attacks_before", "37_second_review_before", "40_last_look_before", "07_gate_attacks_after"))
    before = first | second | third
    if set(before) != set(now):
        sys.exit(f"the attack logs do not have the same attacks: {set(before) ^ set(now)}")
    mark, order = {"STOPPED": "\\yes", "FAILED": "\\no"}, [*first, *second, *third]
    rows = [f"{tex(name)} & {mark[before[name]]} & {mark[now[name]]}\\\\" for name in order]
    half = (len(rows) + 1) // 2
    counts = {"AttacksTotal": len(rows), "AttacksWorked": sum(result == "FAILED" for result in before.values()),
              "SecondWorked": sum(result == "FAILED" for result in second.values()),
              "ThirdWorked": sum(result == "FAILED" for result in third.values()), "AttacksNow": sum(result == "STOPPED" for result in now.values())}
    return [f"\\newcommand{{\\{name}}}{{{value}}}" for name, value in counts.items()] + [
        "\\newcommand{\\AttacksLeft}{" + "\n".join(rows[:half]) + "}", "\\newcommand{\\AttacksRight}{" + "\n".join(rows[half:]) + "}"]


def copy_images() -> None:
    """Copy the evidence images that the report uses, so the folder is complete for Overleaf."""
    folder = REPORT / "images"
    folder.mkdir(exist_ok=True)
    wanted = set(re.findall(r"\\(?:proof|toppart)(?:\[[^\]]*\])?\{(\d\d_\w+)\}", (REPORT / "main.tex").read_text("utf-8")))
    for old in folder.glob("*.png"):
        if old.stem not in wanted:
            old.unlink()
    for name in wanted:
        shutil.copyfile(ROOT / "evidence" / f"{name}.png", folder / f"{name}.png")


def main() -> int:
    import pypdf
    import pypdfium2

    save("metrics.tex", [f"\\newcommand{{\\{name}}}{{{value}}}" for name, value in (measured() | rules()).items()])
    save("attacks.tex", attacks())
    copy_images()
    build = REPORT / "build"
    build.mkdir(exist_ok=True)
    env = {**os.environ, "TECTONIC_CACHE_DIR": str(TOOLS / "cache" / "tectonic")}
    done = subprocess.run([str(BIN / f"tectonic{EXE}"), "-X", "compile", "main.tex", "--outdir", "build", "--keep-logs"],
                          cwd=REPORT, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if done.returncode != 0:
        print(done.stderr[-3000:])
        return 1
    shutil.copyfile(build / "main.pdf", PDF)
    log = (build / "main.log").read_text("utf-8", "replace")
    for problem in re.findall(r"(?:Overfull \\hbox \(\d{2,}\.\d+pt|LaTeX Warning: (?:Reference|Citation)[^\n]*)[^\n]*", log):
        print("look at this:", problem[:140])
    pages = ROOT / "data" / "report-pages"
    shutil.rmtree(pages, ignore_errors=True)
    pages.mkdir(parents=True)
    document = pypdfium2.PdfDocument(PDF)
    for number, sheet in enumerate(document, 1):
        picture = sheet.render(scale=1.6).to_pil()
        picture.save(pages / f"page_{number:02d}.png")
        width, height = picture.size  # LaTeX does not always warn when a figure runs over the bottom of a page
        if number > 1 and picture.convert("L").crop((0, int(height * 0.945), width, height)).getextrema()[0] < 200:
            print(f"look at this: something runs over the bottom of page {number}")
    print(f"{PDF.relative_to(ROOT)}: {len(pypdf.PdfReader(PDF).pages)} pages, images of the pages in data/report-pages")
    return 0


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
