"""Build the PDF report with Tectonic, and turn every page into an image to look at it.

    python tools/build_report.py

The folder report/ has everything for Overleaf (main.tex, metrics.tex and images/), but this was not tested there.
The measured numbers are read from results/metrics.json, so nobody copies them by hand.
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
PDF = REPORT / "DriftGuard_Report_v1.pdf"


def write_metrics() -> None:
    data = json.loads((ROOT / "results" / "metrics.json").read_text("utf-8"))
    alert, check, scan = data["change_to_alert_seconds"], data["one_check_seconds"], data["gate_scan_seconds"]
    values = {
        "AlertMedian": alert["median"], "AlertMax": alert["max"], "AlertMin": alert["min"], "AlertRuns": len(alert["values"]),
        "CheckMedian": check["median"], "CheckMax": check["max"], "CheckRuns": len(check["values"]),
        "ScanMedian": scan["median"], "ScanMax": scan["max"], "ScanRuns": len(scan["values"]),
        "WatchInterval": data["watch_interval_seconds"],
        "AlertBars": " ".join(f"({run['run']},{run['seconds']})" for run in data["runs"]),
    }
    lines = ["% Written by tools/build_report.py from results/metrics.json. Do not edit."]
    lines += [f"\\newcommand{{\\{name}}}{{{value}}}" for name, value in values.items()]
    (REPORT / "metrics.tex").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def copy_images() -> None:
    """Copy the evidence images that the report uses, so the folder is complete for Overleaf."""
    folder = REPORT / "images"
    folder.mkdir(exist_ok=True)
    wanted = set(re.findall(r"\\(?:evidence|canvas|toppart)(?:\[[^\]]*\])?\{(\d\d_\w+)\}", (REPORT / "main.tex").read_text("utf-8")))
    for old in folder.glob("*.png"):
        if old.stem not in wanted:
            old.unlink()
    for name in wanted:
        shutil.copyfile(ROOT / "evidence" / f"{name}.png", folder / f"{name}.png")


def main() -> int:
    import pypdf
    import pypdfium2

    write_metrics()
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
        width, height = picture.size  # LaTeX does not always warn when a figure is cut by the end of the page
        if picture.convert("L").crop((0, int(height * 0.965), width, height)).getextrema()[0] < 200:
            print(f"look at this: something runs into the bottom margin of page {number}")
    print(f"{PDF.relative_to(ROOT)}: {len(pypdf.PdfReader(PDF).pages)} pages, images of the pages in data/report-pages")
    return 0


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
