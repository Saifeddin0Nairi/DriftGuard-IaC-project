"""The last check: is the project really finished?

    python tools/final_check.py

It runs the tests, both scans, the whole story from zero, and looks at the evidence, the
report and the git history. It changes nothing in the project: it only writes in data/.
"""
from __future__ import annotations

import re
import subprocess
import sys
import textwrap
import time
from concurrent.futures import ThreadPoolExecutor

from common import ROOT, use_project_python


def run(*command: str) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace")


def last_line(text: str) -> str:
    return (text.strip().splitlines() or ["no output"])[-1]


def unit_tests():
    done = run(sys.executable, "-m", "pytest")
    return done.returncode == 0, last_line(done.stdout)


def safe_code():
    done = run("driftguard", "scan")
    return done.returncode == 0 and "PASSED" in done.stdout, last_line(done.stdout)


def unsafe_code():
    done = run("driftguard", "scan", "examples/unsafe")
    return done.returncode == 1 and "BLOCKED" in done.stdout, last_line(done.stdout)


def leaked_secret():
    done = run(sys.executable, "tools/leak_demo.py")
    found = re.search(r"BLOCKED: .*? ([1-9]\d*) secret", done.stdout)
    return done.returncode == 1 and bool(found), f"{found[1]} secrets found in the temporary copy" if found else last_line(done.stdout)


def attacks():
    done = run(sys.executable, "tools/gate_attacks.py")
    return done.returncode == 0 and "PASSED" in done.stdout, last_line(done.stdout)


STORY: dict[str, str] = {}


def story():
    done = run(sys.executable, "tools/story.py")
    STORY["text"] = done.stdout
    answer = re.search(r"(\S.*?) answered:", done.stdout)
    return done.returncode == 0, f"{last_line(done.stdout)}, alert answered by {answer[1] if answer else 'nobody'}"


def no_repair_without_approval():
    """Read in the story: the repair was refused, and the cloud itself still had the open port."""
    text = STORY.get("text", "")
    refused = re.search(r"A repair without approval is refused\s+OK\s+exit 1", text)
    unchanged = "checked in the cloud: nothing was repaired, SSH is still open" in text
    return bool(refused) and unchanged, "refused, and the open port was still there" if refused and unchanged else "NOT proven"


def git_history():
    if (ROOT / ".gitleaksignore").exists():
        return False, ".gitleaksignore could hide a secret"
    done = run("gitleaks", "git", "--no-banner", "--no-color", "--redact", "--config", "rules/gitleaks.toml",
               "--ignore-gitleaks-allow", "--log-opts=--all", ".")
    commits = re.search(r"(\d+) commits scanned", done.stdout)
    good = done.returncode == 0 and "no leaks found" in done.stdout and bool(commits) and int(commits[1]) > 0
    return good, f"{commits[1] if commits else 0} commits scanned, {'no secret' if good else last_line(done.stdout)}"


def report():
    import pypdf

    pdf = ROOT / "report" / "DriftGuard_Report_v2.pdf"
    if not pdf.exists():
        return False, "the PDF is missing"
    pages = len(pypdf.PdfReader(pdf).pages)
    return 12 <= pages <= 20, f"{pages} pages"


def evidence_index():
    import evidence

    problems = evidence.verify()
    rows = len(re.findall(r"^\| \d{2} \|", evidence.INDEX.read_text("utf-8"), re.M)) if evidence.INDEX.exists() else 0
    return not problems, problems[0] if problems else f"{rows} rows, every file and SHA-256 is correct"


def no_remote():
    remotes = run("git", "remote").stdout.split()
    return not remotes, "no remote" if not remotes else f"remote found: {', '.join(remotes)}"


def clean_status():
    changed = run("git", "status", "--porcelain").stdout.splitlines()
    return not changed, "nothing to commit" if not changed else f"{len(changed)} changed file(s), first: {changed[0]}"


CHECKS = [  # the first group runs at the same time, the second one needs its results
    [("unit tests pass", unit_tests), ("safe code passes the gate", safe_code), ("unsafe code is blocked", unsafe_code),
     ("a leaked secret is blocked", leaked_secret), ("every attack on the gate is stopped", attacks), ("the whole story runs from zero", story),
     ("no secret in the git history", git_history), ("the report has 12 to 20 pages", report),
     ("the evidence index is correct", evidence_index), ("there is no git remote", no_remote)],
    [("no repair without approval", no_repair_without_approval), ("git status is clean", clean_status)],
]


def short(detail: str) -> str:
    """The result column already says OK or FAILED: drop that word, and never cut another one in the middle."""
    return textwrap.shorten(re.sub(r"^(PASSED|BLOCKED): ", "", detail), 54, placeholder=" ...")


def safely(check) -> tuple[bool, str]:
    try:
        return check()
    except Exception as error:  # a check that crashes is a failed check
        return False, f"{type(error).__name__}: {error}"


def main() -> int:
    started, failed = time.perf_counter(), 0
    print(f"{'CHECK':<37}{'RESULT':<9}DETAIL", flush=True)
    with ThreadPoolExecutor() as pool:
        for group in CHECKS:
            for (name, _), (good, detail) in zip(group, pool.map(lambda item: safely(item[1]), group)):
                failed += not good
                print(f"{name:<37}{'OK' if good else 'FAILED':<9}{short(detail)}", flush=True)
    print(f"\n{'ALL CHECKS PASSED' if not failed else f'{failed} CHECK(S) FAILED'} ({time.perf_counter() - started:.0f} s)")
    return 1 if failed else 0


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
