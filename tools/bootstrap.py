"""Install every tool DriftGuard needs inside .tools/, with pinned versions.

No admin rights, nothing outside this folder. It works on Windows and Linux (x86-64).

    python tools/bootstrap.py              what the project needs to run
    python tools/bootstrap.py --dev        also what is needed for evidence images and the report
    python tools/bootstrap.py --check      verify the checksums again and print the versions
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / ".tools"
BIN = TOOLS / "bin"
DOWNLOADS = TOOLS / "downloads"
WINDOWS = os.name == "nt"
EXE = ".exe" if WINDOWS else ""
SCRIPTS = "Scripts" if WINDOWS else "bin"
PLATFORM = ("windows" if WINDOWS else "linux") + "-amd64"
PINNED = json.loads((ROOT / "tools" / "versions.json").read_text("utf-8"))


def tool_env() -> dict[str, str]:
    """Environment that keeps uv, Python and Chromium inside .tools/."""
    env = dict(os.environ)
    env.update(
        PYTHONUTF8="1",
        UV_NO_CONFIG="1",
        UV_CACHE_DIR=str(TOOLS / "cache" / "uv"),
        UV_PYTHON_INSTALL_DIR=str(TOOLS / "python"),
        UV_PYTHON_INSTALL_BIN="0",
        UV_PYTHON_INSTALL_REGISTRY="0",
        UV_PYTHON_PREFERENCE="only-managed",
        UV_PROJECT_ENVIRONMENT=str(TOOLS / "venv"),
        UV_LINK_MODE="copy",
        PLAYWRIGHT_BROWSERS_PATH=str(TOOLS / "playwright"),
    )
    env.pop("VIRTUAL_ENV", None)
    return env


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def archive_path(build: dict) -> Path:
    return DOWNLOADS / build["url"].rsplit("/", 1)[1]


def download(url: str, target: Path) -> None:
    """Save url in target. A cut connection is tried again, three times in total."""
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".part")
    for attempt in (1, 2, 3):
        try:
            with urllib.request.urlopen(url, timeout=60) as reply, partial.open("wb") as out:
                shutil.copyfileobj(reply, out)
            partial.replace(target)
            return
        except OSError as error:
            print(f"attempt {attempt} failed for {target.name}: {error}")
            time.sleep(2 * attempt)
    sys.exit(f"STOP: cannot download {url}")


def install_tool(name: str, spec: dict) -> None:
    """Download one archive, verify its checksum, keep only the executable."""
    build = spec[PLATFORM]
    archive = archive_path(build)
    target = BIN / f"{name}{EXE}"
    if not archive.exists():
        print(f"downloading {name} {spec['version']}")
        download(build["url"], archive)
    if sha256(archive) != build["sha256"]:
        archive.unlink()
        sys.exit(f"STOP: wrong checksum for {name}. The file was deleted.")
    BIN.mkdir(parents=True, exist_ok=True)
    wanted = f"{name}{EXE}"
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as box:
            member = next(m for m in box.namelist() if m.rsplit("/", 1)[-1] == wanted)
            target.write_bytes(box.read(member))
    else:
        with tarfile.open(archive) as box:
            member = next(m for m in box.getmembers() if m.name.rsplit("/", 1)[-1] == wanted)
            target.write_bytes(box.extractfile(member).read())
    target.chmod(0o755)


def uv(*args: str) -> None:
    subprocess.run([str(BIN / f"uv{EXE}"), *args], cwd=ROOT, env=tool_env(), check=True)


def install_app(dev: bool) -> None:
    """Environment of DriftGuard itself, and Chromium for the evidence images."""
    groups = ["--group", "evidence"] if dev else []
    uv("sync", "--quiet", "--frozen", "--python", PINNED["python"], *groups)
    if dev:
        playwright = str(TOOLS / "venv" / SCRIPTS / f"playwright{EXE}")
        subprocess.run([playwright, "install", "--only-shell", "chromium"],
                       env=tool_env(), check=True, stdout=subprocess.DEVNULL)


def install_checkov() -> None:
    """Checkov pins an old boto3, so it lives in its own environment."""
    folder = TOOLS / "checkov"
    if not (folder / SCRIPTS).exists():
        uv("venv", "--quiet", "--python", PINNED["python"], str(folder))
    python = str(folder / SCRIPTS / f"python{EXE}")
    uv("pip", "sync", "--quiet", "--python", python, "--require-hashes", "requirements/checkov.lock")


def first_line(command: list[str]) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=tool_env(), timeout=120)
    except OSError:
        return "not installed"
    return ((done.stdout or done.stderr).strip().splitlines() or ["no answer"])[0]


def check() -> int:
    """Print version and checksum result of every tool. Exit 1 if one is wrong."""
    python = str(TOOLS / "venv" / SCRIPTS / f"python{EXE}")
    checkov = [str(TOOLS / "checkov" / SCRIPTS / f"python{EXE}"), "-m", "checkov.main", "--version"]
    locked = (ROOT / "requirements" / "checkov.in").read_text("utf-8").strip().split("==")[1]
    rows = [("python", PINNED["python"], "by uv", [python, "--version"], True),
            ("checkov", locked, "pip hashes", checkov, True)]
    for name, spec in PINNED["tools"].items():
        archive = archive_path(spec[PLATFORM])
        needed = spec["use"] == "core"
        if archive.exists():
            result = "verified" if sha256(archive) == spec[PLATFORM]["sha256"] else "WRONG"
        else:
            result = "missing" if needed else "only --dev"
        rows.append((name, spec["version"], result, [str(BIN / f"{name}{EXE}"), *spec["version_args"]], needed))
    with ThreadPoolExecutor() as pool:
        answers = list(pool.map(first_line, [row[3] for row in rows]))
    bad = 0
    print(f"{'TOOL':<12}{'PINNED':<10}{'CHECKSUM':<12}ANSWER OF THE TOOL")
    for (name, version, result, _, needed), answer in zip(rows, answers):
        print(f"{name:<12}{version:<10}{result:<12}{answer}")
        bad += needed and (result in ("WRONG", "missing") or version not in answer)
    return 1 if bad else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dev", action="store_true", help="also install the evidence and report tools")
    parser.add_argument("--check", action="store_true", help="only verify what is installed")
    args = parser.parse_args()
    if platform.machine().lower() not in ("amd64", "x86_64") or sys.platform not in ("win32", "linux"):
        sys.exit("This script supports Windows and Linux on x86-64. "
                 "Install the versions of tools/versions.json by hand.")
    if args.check:
        return check()
    tools = PINNED["tools"]
    install_tool("uv", tools["uv"])
    uv("python", "install", "--quiet", PINNED["python"])
    with ThreadPoolExecutor() as pool:  # the downloads do not depend on each other
        jobs = [pool.submit(install_tool, name, spec) for name, spec in tools.items()
                if name != "uv" and (spec["use"] == "core" or args.dev)]
        jobs += [pool.submit(install_app, args.dev), pool.submit(install_checkov)]
        for job in jobs:
            job.result()
    return check()


if __name__ == "__main__":
    raise SystemExit(main())
