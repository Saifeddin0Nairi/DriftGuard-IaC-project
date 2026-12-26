"""Run a real command, save its output, and turn that saved output into an image.

    python tools/evidence.py run 04_scan_safe --phase 1 --proves "Safe code passes" -- driftguard scan
    python tools/evidence.py page 30_dashboard --phase 6 --proves "The dashboard" --url http://127.0.0.1:8000
    python tools/evidence.py rename 31_metrics 28_metrics    new number, same output
    python tools/evidence.py index        rebuild evidence/INDEX.md from the logs
    python tools/evidence.py verify       check that every row has its files and correct SHA-256

The log is the source. The image is drawn from the log, never from anything else.
Nothing is edited by hand: this script only hides tokens, keys and the Windows user name.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from common import ROOT, project_env, use_project_python

FOLDER = ROOT / "evidence"
INDEX = FOLDER / "INDEX.md"
RULER = "# " + "-" * 60
COLUMNS = 100       # characters per line in an image
LINES = 54          # lines per image: longer outputs are split so the text stays readable
NAME = re.compile(r"^\d{2}_[a-z0-9_]+$")

GOOD = re.compile(r"\b(PASSED|CLEAN|REPAIRED|APPROVED|verified|ALL CHECKS PASSED|OK)\b")
BAD = re.compile(r"\b(BLOCKED|CRITICAL|DRIFT|REFUSED|FAILED|ERROR|SECRET)\b")


# ---------------------------------------------------------------- hiding private values

def private_values() -> list[tuple[str, str]]:
    """Exact values to hide: secrets of .env and of the environment, home folder, user name."""
    pairs: list[tuple[str, str]] = []
    lines = (ROOT / ".env").read_text("utf-8").splitlines() if (ROOT / ".env").exists() else []
    known = dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))
    known.update(os.environ)
    for key, value in known.items():
        if re.search(r"KEY|SECRET|TOKEN|PASSWORD", key, re.I) and len(value.strip()) >= 12:
            pairs.append((value.strip(), "<hidden>"))
    for user in {os.environ.get("USERNAME"), os.environ.get("USER"), Path.home().name}:
        if user and user.lower() not in ("root", "runner", "user"):
            pairs.append((user, "<user>"))
    for path in (str(ROOT), ROOT.as_posix()):
        pairs.append((path, "."))
    return sorted(pairs, key=lambda pair: -len(pair[0]))


PATTERNS = [
    (re.compile(r"\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}"), "<hidden>"),      # JSON web tokens
    (re.compile(r"\bhv[sb]\.[\w-]{20,}"), "<hidden>"),                          # Vault tokens
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "<hidden>"),                 # AWS key ids
    (re.compile(r"([\\/]Users[\\/])[^\\/\s\"'<>]+(?=[\\/])", re.I), r"\1<user>"),   # short names too
]


def hide(text: str) -> str:
    for value, label in private_values():
        text = re.sub(re.escape(value), lambda _: label, text, flags=re.I)
    for pattern, label in PATTERNS:
        text = pattern.sub(label, text)
    return text


# ---------------------------------------------------------------- the log

def write_log(name: str, fields: dict[str, str], output: str) -> Path:
    FOLDER.mkdir(exist_ok=True)
    head = "\n".join(f"# {key}: {hide(str(value))}" for key, value in fields.items())
    clean = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", output).replace("\r\n", "\n").replace("\r", "\n")
    path, draft = FOLDER / f"{name}.log", FOLDER / f"{name}.tmp"
    draft.write_text(f"{head}\n{RULER}\n{hide(clean).rstrip()}\n", encoding="utf-8", newline="\n")
    draft.replace(path)  # never leave half a log for another recording that runs at the same time
    return path


def read_log(path: Path) -> tuple[dict[str, str], str]:
    head, _, output = path.read_text("utf-8").partition(RULER + "\n")
    fields = dict(line[2:].split(": ", 1) for line in head.splitlines() if ": " in line)
    return fields, output.rstrip("\n")


def images_of(name: str) -> list[Path]:
    single = FOLDER / f"{name}.png"
    parts = sorted(FOLDER.glob(f"{name}_part[0-9].png"))
    return parts or ([single] if single.exists() else [])


# ---------------------------------------------------------------- the image

STYLE = """
* { box-sizing: border-box } body { margin: 0; background: #ffffff; padding: 14px }
.window { width: 1000px; border: 1px solid #cfc6ea; border-radius: 10px; overflow: hidden; background: #fcfbff }
.bar { background: #5b3fa0; color: #ffffff; font: 600 15px "Segoe UI", "DejaVu Sans", sans-serif; padding: 9px 16px;
       display: flex; justify-content: space-between }
.bar span:last-child { font-weight: 400; opacity: .9 }
pre { margin: 0; padding: 14px 18px 16px; color: #1f1a33; white-space: pre-wrap; overflow-wrap: anywhere;
      font: 16px/1.42 "Cascadia Mono", Consolas, "DejaVu Sans Mono", monospace }
.cmd { color: #5b3fa0; font-weight: 700 } .good { color: #12693a; font-weight: 600 } .bad { color: #b3261e; font-weight: 600 }
.foot { border-top: 1px solid #e4def4; color: #5d5675; padding: 7px 18px; font: 13px "Segoe UI", "DejaVu Sans", sans-serif;
        display: flex; justify-content: space-between }
"""


def split_output(command: str, output: str) -> list[list[str]]:
    """Cut the output in pages of LINES visible lines."""
    pages, page, used = [], [], 2 + len(command) // COLUMNS
    for line in output.split("\n"):
        height = 1 + max(0, len(line) - 1) // COLUMNS
        if page and used + height > LINES:
            pages.append(page)
            page, used = [], 0
        page.append(line)
        used += height
    return [*pages, page]


def paint(line: str) -> str:
    text = html.escape(line)
    return f'<span class="bad">{text}</span>' if BAD.search(line) else (
        f'<span class="good">{text}</span>' if GOOD.search(line) else text)


def render(name: str) -> list[Path]:
    """Draw the image(s) from the saved log, with headless Chromium."""
    from playwright.sync_api import sync_playwright

    fields, output = read_log(FOLDER / f"{name}.log")
    for old in [FOLDER / f"{name}.png", *FOLDER.glob(f"{name}_part[0-9].png")]:
        old.unlink(missing_ok=True)
    pages = split_output(fields["command"], output)
    files = []
    with sync_playwright() as chromium:
        browser = chromium.chromium.launch()
        tab = browser.new_page(viewport={"width": 1028, "height": 40}, device_scale_factor=1.6)
        for number, lines in enumerate(pages, 1):
            part = f"part {number} of {len(pages)}" if len(pages) > 1 else ""
            command = f'<span class="cmd">&gt; {html.escape(fields["command"])}</span>\n\n' if number == 1 else ""
            tab.set_content(
                f"<style>{STYLE}</style><div class=window><div class=bar><span>DriftGuard evidence {name}</span>"
                f"<span>{part}</span></div><pre>{command}{chr(10).join(paint(x) for x in lines)}</pre>"
                f"<div class=foot><span>exit code {fields['exit code']} &nbsp;|&nbsp; {fields['seconds']} s "
                f"&nbsp;|&nbsp; {fields['started']}</span><span>drawn from {name}.log</span></div></div>")
            target = FOLDER / (f"{name}_part{number}.png" if part else f"{name}.png")
            tab.screenshot(path=str(target), full_page=True)
            files.append(target)
        browser.close()
    return files


# ---------------------------------------------------------------- the index

def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_index() -> int:
    rows = []
    for log in sorted(FOLDER.glob("*.log")):
        fields, _ = read_log(log)
        images = images_of(log.stem)
        code = fields["exit code"]
        note = "" if code == fields.get("expected", "0") else " (not expected)"
        rows.append("| " + " | ".join([
            log.stem[:2], fields["phase"], fields["proves"].replace("|", "/"),
            f"`{fields['command'].replace('|', '/')}`", code + note,
            "<br>".join(f"[{i.name}]({i.name})" for i in images), f"[{log.name}]({log.name})",
            "<br>".join(f"`{sha256(i)}`" for i in images), f"`{sha256(log)}`"]) + " |")
    text = [
        "# Evidence index", "",
        "Every row is a real run on the author's computer. `tools/evidence.py` ran the command and saved the",
        "output and the exit code in the log file. [README.md](README.md) explains each one.", "",
        "- **Terminal images are rendered from the saved output** (the log of the same row), because the screen",
        "  was locked during the night. They are not photos of a desktop window.",
        "- Rows whose command starts with `browser` are real screenshots of a web page in headless Chromium.",
        "- Tokens, keys and the Windows user name are replaced by `<hidden>` and `<user>`, and the project folder by `.`.",
        "  Nothing else is changed.",
        "- 06, 27, 37 and 40 are useful failures: they show the state before a fix.",
        "- An exit code other than 0 can be the wanted result: a gate that blocks unsafe code must fail.", "",
        "Check the files: `python tools/evidence.py verify`", "",
        "| No | Phase | What it proves | Command | Exit code | Image | Log | SHA-256 of the image | SHA-256 of the log |",
        "|---|---|---|---|---|---|---|---|---|", *rows, ""]
    INDEX.write_text("\n".join(text), encoding="utf-8", newline="\n")
    return len(rows)


def verify() -> list[str]:
    """Compare every row of INDEX.md with the files. Returns the list of problems."""
    problems, seen = [], set()
    if not INDEX.exists():
        return ["evidence/INDEX.md is missing"]
    rows = [line for line in INDEX.read_text("utf-8").splitlines() if re.match(r"\| \d{2} \|", line)]
    for row in rows:
        cells = [cell.strip() for cell in row.strip("| ").split(" | ")]
        for files, hashes in ((cells[5], cells[7]), (cells[6], cells[8])):
            names = re.findall(r"\]\(([^)]+)\)", files)
            sums = re.findall(r"[0-9a-f]{64}", hashes)
            if not names or len(names) != len(sums):
                problems.append(f"row {cells[0]}: a file or a SHA-256 is missing")
            for name, wanted in zip(names, sums):
                seen.add(name)
                path = FOLDER / name
                if not path.exists():
                    problems.append(f"{name}: missing")
                elif sha256(path) != wanted:
                    problems.append(f"{name}: wrong SHA-256")
    extra = {p.name for p in FOLDER.iterdir() if p.suffix in (".log", ".png")} - seen
    problems += [f"{name}: not in the index" for name in sorted(extra)]
    return problems if rows else ["evidence/INDEX.md has no rows"]


# ---------------------------------------------------------------- commands

def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def run(args: argparse.Namespace) -> int:
    command = args.command
    env = project_env()
    program = shutil.which(command[0], path=env["PATH"]) or command[0]
    started, clock = now(), time.perf_counter()
    done = subprocess.run([program, *command[1:]], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=args.timeout)
    seconds = time.perf_counter() - clock
    shown = " ".join(f'"{part}"' if " " in part else part for part in command)
    write_log(args.name, {
        "evidence": args.name, "phase": args.phase, "proves": args.proves, "command": shown,
        "started": started, "seconds": f"{seconds:.1f}", "exit code": done.returncode,
        "expected": args.expect}, done.stdout.decode("utf-8", "replace"))
    files = render(args.name)
    if not args.no_index:
        build_index()
    result = "as expected" if done.returncode == args.expect else f"NOT expected (wanted {args.expect})"
    print(f"{args.name}: exit code {done.returncode} {result}, {seconds:.1f} s, {len(files)} image(s)")
    return 0 if done.returncode == args.expect else 1


def page(args: argparse.Namespace) -> int:
    """Real screenshot of a web page."""
    from playwright.sync_api import sync_playwright

    url = args.url or (ROOT / args.file).resolve().as_uri()
    width, height = (int(n) for n in args.size.split("x"))
    started, clock = now(), time.perf_counter()
    for old in FOLDER.glob(f"{args.name}*.png"):
        old.unlink()
    with sync_playwright() as chromium:
        browser = chromium.chromium.launch()
        tab = browser.new_page(viewport={"width": width, "height": height}, device_scale_factor=1.5)
        reply = tab.goto(url, wait_until="load", timeout=90_000)
        if args.n8n_workflow:  # the preview page of n8n receives the workflow in a message
            tab.wait_for_load_state("networkidle", timeout=90_000)
            tab.evaluate("workflow => window.postMessage(JSON.stringify({command: 'openWorkflow', workflow}), '*')",
                         json.loads((ROOT / args.n8n_workflow).read_text("utf-8")))
            tab.wait_for_selector(".vue-flow__node", timeout=60_000)
        if args.wait_for:
            tab.wait_for_selector(args.wait_for, timeout=90_000)
        tab.wait_for_timeout(args.settle * 1000)
        title, status = tab.title(), reply.status if reply else 0
        tab.screenshot(path=str(FOLDER / f"{args.name}.png"), full_page=args.full)
        text = tab.inner_text("body")
        browser.close()
    good = status in (0, 200)
    shown = (url if args.url else Path(args.file).as_posix()) + (f" with {args.n8n_workflow}" if args.n8n_workflow else "")
    write_log(args.name, {
        "evidence": args.name, "phase": args.phase, "proves": args.proves, "command": f"browser {shown}",
        "started": started, "seconds": f"{time.perf_counter() - clock:.1f}", "exit code": 0 if good else 1,
        "expected": 0}, f"page title: {title}\nHTTP status: {status or 'local file'}\n\nText on the page:\n{text}")
    build_index()
    print(f"{args.name}: {title!r}, HTTP {status or 'local file'}")
    return 0 if good else 1


def rename(old: str, new: str) -> int:
    """Give a recording another number. The output, the exit code and the times stay the same."""
    fields, output = read_log(FOLDER / f"{old}.log")
    images = images_of(old)
    web_page = fields["command"].startswith("browser ")
    write_log(new, {**fields, "evidence": new}, output)
    if web_page:
        images[0].rename(FOLDER / f"{new}.png")
    else:
        for image in images:
            image.unlink()
        render(new)
    (FOLDER / f"{old}.log").unlink()
    build_index()
    print(f"{old} is now {new}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("run", "page"):
        action = actions.add_parser(name)
        action.add_argument("name", help="NN_short_name")
        action.add_argument("--phase", required=True)
        action.add_argument("--proves", required=True)
        if name == "run":
            action.add_argument("--expect", type=int, default=0, help="exit code that is the wanted result")
            action.add_argument("--timeout", type=int, default=900)
            action.add_argument("--no-index", action="store_true", help="several recordings run at the same time")
        else:
            action.add_argument("--url")
            action.add_argument("--file")
            action.add_argument("--size", default="1280x800")
            action.add_argument("--wait-for", help="CSS selector to wait for")
            action.add_argument("--settle", type=float, default=1, help="seconds to wait before the picture")
            action.add_argument("--n8n-workflow", help="workflow file to show in the preview page of n8n")
            action.add_argument("--full", action="store_true", help="the whole page, not only the first screen")
    action = actions.add_parser("rename")
    action.add_argument("old")
    action.add_argument("new")
    actions.add_parser("index")
    actions.add_parser("verify")
    options, command = sys.argv[1:], []
    if "--" in options:  # everything after "--" is the command to run
        cut = options.index("--")
        options, command = options[:cut], options[cut + 1:]
    args = parser.parse_args(options)
    args.command = command
    if args.action in ("run", "page"):
        if not NAME.match(args.name):
            sys.exit("The name must look like 04_scan_safe")
        if args.action == "run" and not command:
            sys.exit("Write the command to run after --")
        return run(args) if args.action == "run" else page(args)
    if args.action == "rename":
        return rename(args.old, args.new)
    if args.action == "index":
        print(f"{build_index()} rows in evidence/INDEX.md")
        return 0
    problems = verify()
    print("\n".join(problems) or "PASSED: every row of evidence/INDEX.md has its image, its log and correct SHA-256")
    return 1 if problems else 0


if __name__ == "__main__":
    use_project_python()
    raise SystemExit(main())
