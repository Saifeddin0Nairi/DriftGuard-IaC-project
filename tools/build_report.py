"""Build the PDF report with Tectonic, and turn every page into an image to look at it.

    python tools/build_report.py

The folder report/ has everything for Overleaf (main.tex, style.tex and images/), but this was not tested there.
The measured numbers, the 26 attacks and the times of the story are read from the results and from the evidence, so
nobody copies them by hand. The illustrations are made before, by report/art/render.py.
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
PDF = REPORT / "DriftGuard_Report_v2.pdf"
HEAD = "% Written by tools/build_report.py. Do not edit.\n"


def write_metrics() -> None:
    data = json.loads((ROOT / "results" / "metrics.json").read_text("utf-8"))
    alert, check, scan = data["change_to_alert_seconds"], data["one_check_seconds"], data["gate_scan_seconds"]
    values = {
        "AlertMedian": alert["median"], "AlertMax": alert["max"], "AlertMin": alert["min"], "AlertRuns": len(alert["values"]),
        "CheckMedian": check["median"], "CheckMax": check["max"], "CheckRuns": len(check["values"]),
        "ScanMedian": scan["median"], "ScanMax": scan["max"], "ScanRuns": len(scan["values"]),
        "WatchInterval": data["watch_interval_seconds"],
        "AlertList": ",".join(f"{run['run']}/{run['seconds']}/{run['port']}" for run in data["runs"]),
    }
    story = dict(re.findall(r"^(\d)\. .*?(\d+\.\d) s$", evidence_log("35_own_n8n_story"), re.M))
    values |= {"StoryDetect": story["4"], "StoryRefuse": story["5"], "StoryApprove": story["6"], "StoryRepair": story["7"], "StoryVerify": story["8"]}
    values["StoryTotal"] = round(sum(float(story[step]) for step in "45678"), 1)
    lines = [f"\\newcommand{{\\{name}}}{{{value}}}" for name, value in values.items()]
    save("metrics.tex", "\n".join(lines))


def evidence_log(name: str) -> str:
    return (ROOT / "evidence" / f"{name}.log").read_text("utf-8")


def save(name: str, text: str) -> None:
    (REPORT / name).write_text(HEAD + text + "\n", encoding="utf-8", newline="\n")


def write_attacks() -> None:
    """The two columns of the table with the 26 attacks: the first version of the gate, and the gate now."""
    before, after = (re.findall(r"^(.+?)\s{2,}(STOPPED|FAILED)\s", evidence_log(name), re.M)
                     for name in ("06_gate_attacks_before", "07_gate_attacks_after"))
    if [name for name, _ in before] != [name for name, _ in after] or len(before) != 26:
        sys.exit("the two attack logs do not have the same 26 attacks")
    mark, rows = {"STOPPED": "\\stopped", "FAILED": "\\gotin"}, []
    for (name, old), (_, new) in zip(before, after):
        name = re.sub(r"([_#%&$])", r"\\\1", name)
        rows.append(f"{name} & {mark[old]} & {mark[new]}\\\\")
    save("attacks.tex", "\n".join([
        f"\\newcommand{{\\AttacksBefore}}{{{sum(result == 'FAILED' for _, result in before)}}}",
        f"\\newcommand{{\\AttacksNow}}{{{sum(result == 'STOPPED' for _, result in after)}}}",
        "\\newcommand{\\AttacksLeft}{" + "\n".join(rows[:13]) + "}", "\\newcommand{\\AttacksRight}{" + "\n".join(rows[13:]) + "}"]))


def write_places() -> None:
    """The places of the labels on the illustrations. The renderer calculates them with the same camera."""
    places = json.loads((REPORT / "art" / "places.json").read_text("utf-8"))
    save("places.tex", "\n".join(f"\\expandafter\\def\\csname anchors@{picture}\\endcsname{{" + "".join(
        f"\\coordinate ({name}) at ({x:.4f},{y:.4f});" for name, (x, y) in points.items()) + "}" for picture, points in places.items() if points))


def copy_images() -> None:
    """Copy the evidence images that the report uses, so the folder is complete for Overleaf."""
    folder = REPORT / "images"
    folder.mkdir(exist_ok=True)
    wanted = set(re.findall(r"\\(?:proof|canvas|toppart)(?:\[[^\]]*\])?\{(\d\d_\w+)\}", (REPORT / "main.tex").read_text("utf-8")))
    for old in folder.glob("*.png"):
        if old.stem not in wanted:
            old.unlink()
    for name in wanted:
        shutil.copyfile(ROOT / "evidence" / f"{name}.png", folder / f"{name}.png")


def main() -> int:
    import pypdf
    import pypdfium2

    write_metrics()
    write_attacks()
    write_places()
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
        picture = sheet.render(scale=1.4).to_pil()
        picture.save(pages / f"page_{number:02d}.png")
        width, height = picture.size  # LaTeX does not always warn when a figure runs over the line at the bottom of a page
        grey = picture.convert("L")
        if grey.getpixel((3, 3)) > 200 and grey.crop((0, int(height * 0.935), width, int(height * 0.953))).getextrema()[0] < 200:
            print(f"look at this: something runs into the page number of page {number}")
    print(f"{PDF.relative_to(ROOT)}: {len(pypdf.PdfReader(PDF).pages)} pages, images of the pages in data/report-pages")
    return 0


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
