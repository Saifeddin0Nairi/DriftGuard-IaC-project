"""Check this computer before a run: system, tools, internet, Docker, n8n."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

from common import ROOT, use_project_python


def answer(command: list[str]) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def http(url: str, headers: dict | None = None) -> int:
    """HTTP status, or 0 when nothing answers."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=15) as reply:
            return reply.status
    except urllib.error.HTTPError as error:
        return error.code
    except OSError:
        return 0


def memory() -> str:
    if os.name != "nt":
        return f"{os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES') / 2**30:.1f} GB in total"
    import ctypes

    class Status(ctypes.Structure):
        _fields_ = [("size", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
            (name, ctypes.c_ulonglong) for name in ("total", "free", "p1", "p2", "v1", "v2", "x")]

    status = Status(size=ctypes.sizeof(Status))
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
    return f"{status.total / 2**30:.1f} GB, {status.free / 2**30:.1f} GB free"


def main() -> int:
    from driftguard.settings import DriftGuardError, load_settings, private_channel

    settings = load_settings()
    n8n = settings.n8n_url or "http://127.0.0.1:5678"
    docker = answer(["docker", "version", "--format", "{{.Server.Version}}"])
    alive = http(f"{n8n}/healthz") == 200
    key, problem = 0, ""
    try:
        if alive:  # the key only travels with HTTPS, or inside this computer
            key = http(f"{private_channel(n8n)}/api/v1/workflows?limit=1", {"X-N8N-API-KEY": settings.n8n_api_key})
    except DriftGuardError as error:
        problem = str(error).splitlines()[0]
    rows = [
        ("System", True, f"{platform.system()} {platform.release()} build {platform.version()}"),
        ("Memory", True, memory()),
        ("Free disk", True, f"{shutil.disk_usage(ROOT).free / 2**30:.0f} GB"),
        ("git", bool(answer(["git", "--version"])), answer(["git", "--version"]) or "not found"),
        ("git identity", bool(answer(["git", "config", "user.name"])), answer(["git", "config", "user.name"]) or "not set"),
        ("Python", True, platform.python_version() + " (portable, in .tools)"),
        ("Internet", http("https://pypi.org/simple/moto/") == 200, "pypi.org"),
        ("Docker", bool(docker), docker or "does not answer: the lab uses the Python version of Moto"),
        ("n8n", alive, n8n if alive else f"{n8n} does not answer"),
        ("n8n API key", key == 200, "accepted" if key == 200 else (
            problem or ("missing in .env" if not settings.n8n_api_key else f"refused (HTTP {key})"))),
    ]
    print(f"{'CHECK':<15}{'RESULT':<9}DETAIL")
    for name, good, detail in rows:
        print(f"{name:<15}{'OK' if good else 'MISSING':<9}{detail}")
    missing = [name for name, good, _ in rows if not good]
    print("\nPREFLIGHT OK" if not missing else "\nPREFLIGHT NEEDS YOU: " + ", ".join(missing))
    return 1 if missing else 0


if __name__ == "__main__":
    use_project_python()
    sys.exit(main())
