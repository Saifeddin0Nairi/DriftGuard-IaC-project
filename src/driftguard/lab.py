"""Start and stop the local AWS emulator (Moto)."""
from __future__ import annotations

import os
import subprocess
from urllib.parse import urlsplit

from .inventory import emulator_answers
from .settings import DriftGuardError, Settings, find_program, require_local


def docker_answers() -> bool:
    docker = find_program("docker")
    if not docker:
        return False
    try:
        return subprocess.run([docker, "version"], capture_output=True, timeout=20).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def compose(settings: Settings, *args: str) -> None:
    docker = find_program("docker")
    if not docker:
        raise DriftGuardError("Docker is not installed. If the emulator runs in a window, stop it there with Ctrl+C.")
    env = {**os.environ, "MOTO_PORT": str(urlsplit(require_local(settings.endpoint)).port)}
    done = subprocess.run([docker, "compose", "--project-directory", str(settings.root), *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    if done.returncode != 0:
        raise DriftGuardError(f"docker compose failed:\n{done.stderr.strip()[-800:]}")


def up(settings: Settings, engine: str) -> str:
    """Start Moto in Docker, or in this window when there is no Docker."""
    if emulator_answers(settings):
        return f"The emulator already answers on {settings.endpoint}"
    if engine == "docker" or (engine == "auto" and docker_answers()):
        compose(settings, "up", "-d", "--wait", "moto")
        return f"The emulator runs in Docker on {settings.endpoint}"
    from moto.server import main as moto_server
    os.environ["MOTO_IAM_LOAD_MANAGED_POLICIES"] = "true"
    print(f"The emulator runs in this window on {settings.endpoint}. Press Ctrl+C to stop it.", flush=True)
    moto_server(["-H", "127.0.0.1", "-p", str(urlsplit(require_local(settings.endpoint)).port)])
    return "The emulator is stopped"


def down(settings: Settings) -> str:
    compose(settings, "rm", "--stop", "--force", "moto")
    if emulator_answers(settings):
        raise DriftGuardError(f"An emulator still answers on {settings.endpoint}, but not from Docker.\nStop it in its window with Ctrl+C.")
    return "The emulator is stopped. Everything it contained is gone."
