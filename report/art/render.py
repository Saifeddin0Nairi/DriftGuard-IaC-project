"""Render the illustrations of the report. The scenes are JavaScript, the graphics card does the work.

    python report/art/render.py cover lab           a quick look, in data/art/
    python report/art/render.py --final             all pictures of the report, in report/images/art/ (about 8 minutes)
    python report/art/render.py --final cover lab   only these two

engine.js is a small path tracer without any library, models.js has the objects, scenes.js has the pictures.
The places of the labels are calculated with the same camera and saved in places.json.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools"))
from common import ROOT, use_project_python  # noqa: E402

CARD = ["--use-angle=d3d11", "--enable-gpu", "--ignore-gpu-blocklist", "--force_high_performance_gpu"]
WIDTH = {  # pixels in the report
    **dict.fromkeys(["architecture", "cover"], 1800), **dict.fromkeys(["before", "lab", "bridge"], 1700), "after": 1600, "locks": 1500,
    **dict.fromkeys(["home", "door_open", "weekend", "monday", "seen", "closed", "attacks_before", "attacks_after"], 940),
    **dict.fromkeys(["i_gate", "i_crane", "i_city", "i_tower", "i_case", "i_control", "i_safe", "i_archive", "i_button", "i_padlock", "i_severity",
                     "p_devops", "p_soc", "p_ciso", "p_auditor"], 600)}


def main() -> int:
    from playwright.sync_api import sync_playwright

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("names", nargs="*")
    parser.add_argument("--final", action="store_true")
    parser.add_argument("--width", type=int, default=900)
    parser.add_argument("--samples", type=int, default=0)
    args = parser.parse_args()
    out = ROOT / "report" / "images" / "art" if args.final else ROOT / "data" / "art"
    out.mkdir(parents=True, exist_ok=True)
    places_file = HERE / "places.json"
    places = json.loads(places_file.read_text("utf-8")) if places_file.exists() else {}
    with sync_playwright() as p:
        browser = p.chromium.launch(args=CARD if sys.platform == "win32" else ["--enable-gpu", "--ignore-gpu-blocklist"])
        page = browser.new_page()
        page.set_default_timeout(0)
        page.on("console", lambda message: print("page:", message.text[:300]))
        page.set_content("<!doctype html><title>art</title>")
        for file in ("engine.js", "models.js", "scenes.js"):
            page.add_script_tag(path=str(HERE / file))
        for name in args.names or list(WIDTH):
            width, samples = (WIDTH[name], args.samples or 420) if args.final else (args.width, args.samples or 48)
            made = page.evaluate("([n, w, s]) => picture(n, w, s, 'image/jpeg', 0.9)", [name, width, samples])
            data = base64.b64decode(made["data"].split(",", 1)[1])
            (out / f"{name}.jpg").write_bytes(data)
            places[name] = {place: [round(x, 4), round(y, 4)] for place, (x, y) in made["anchors"].items()}
            print(f"{name}: {made['w']} x {made['h']}, {made['shapes']} shapes, {made['render'] + made['develop']:.0f} s, {len(data) // 1024} KB")
        browser.close()
    if args.final:
        places = {name: places[name] for name in WIDTH if name in places}
        places_file.write_text(json.dumps(places, indent=1) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
